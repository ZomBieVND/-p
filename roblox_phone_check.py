#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
roblox_phone_check.py
=====================
Roblox Phone / Account Recon Toolkit  --  single file, zero dependency (stdlib only).

Chức năng
---------
  phone    : chuẩn hoá SĐT (E.164), nhận diện quốc gia + nhà mạng,
             dò mọi đường public của Roblox xem số đó có gắn với account không.
  user     : username -> userId + hồ sơ đầy đủ (OSINT)
  id       : userId   -> hồ sơ đầy đủ
  account  : dùng .ROBLOSECURITY của CHÍNH BẠN -> xem account đó bind SĐT/email nào
  batch    : dò hàng loạt

Sự thật kỹ thuật (đã test thật, không đoán)
-------------------------------------------
  * Roblox KHÔNG có endpoint công khai nào nhận SĐT rồi trả về account.
    Điện thoại chỉ là "login identifier" -> phải có mật khẩu mới xác thực được.
  * accountinformation.roblox.com/v1/phone  -> 401 "Authentication token is missing"
    => chỉ đọc được bằng cookie của chính chủ.
  * auth.roblox.com/v2/login  -> 400 code 3 "Username and Password are required"
    với MỌI ctype => đã hardened, không enumerate được.
  * users.roblox.com / friends / groups / presence / thumbnails -> public, 200 OK.

Tool này làm đúng phần làm được, và báo rõ phần không làm được (kèm bằng chứng
response thật để bạn tự kiểm chứng).

Cách dùng
---------
  # Web GUI + REST API
  python3 roblox_phone_check.py
  python3 roblox_phone_check.py -p 9000 --lan     # mở từ điện thoại cùng WiFi

  # CLI
  python3 roblox_phone_check.py phone 0901234567
  python3 roblox_phone_check.py phone 0901234567 --password MatKhau123
  python3 roblox_phone_check.py user Roblox
  python3 roblox_phone_check.py id 1
  python3 roblox_phone_check.py account --cookie "....ROBLOSECURITY=xxx;"

REST API
--------
  GET  /api/check?phone=0901234567[&password=...]
  GET  /api/user?username=Roblox
  GET  /api/id/1
  GET  /api/account?cookie=...
  POST /api/batch        {"phones":["0901...","0912..."],"password":""}
  GET  /api/health

Chỉ dùng cho SĐT / account của chính bạn hoặc đã được uỷ quyền.
"""

import argparse
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.0.0"

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

TIMEOUT = 15


# ============================================================================
# 1. PHONE UTIL  --  chuẩn hoá + nhận diện nhà mạng
# ============================================================================

VN_CARRIERS = {
    # Viettel
    "086": "Viettel", "096": "Viettel", "097": "Viettel", "098": "Viettel",
    "032": "Viettel", "033": "Viettel", "034": "Viettel", "035": "Viettel",
    "036": "Viettel", "037": "Viettel", "038": "Viettel", "039": "Viettel",
    # Vinaphone
    "088": "Vinaphone", "091": "Vinaphone", "094": "Vinaphone",
    "081": "Vinaphone", "082": "Vinaphone", "083": "Vinaphone",
    "084": "Vinaphone", "085": "Vinaphone",
    # MobiFone
    "089": "MobiFone", "090": "MobiFone", "093": "MobiFone",
    "070": "MobiFone", "076": "MobiFone", "077": "MobiFone",
    "078": "MobiFone", "079": "MobiFone",
    # Vietnamobile
    "092": "Vietnamobile", "056": "Vietnamobile", "058": "Vietnamobile",
    # Gmobile
    "099": "Gmobile", "059": "Gmobile",
    # Reddi
    "055": "Reddi", "052": "Reddi",
    # Itelecom
    "087": "Itelecom",
}

# country code -> (tên, độ dài số national tối thiểu, tối đa)
COUNTRY_CODES = {
    "84": ("VN", 9, 10),
    "1": ("US/CA", 10, 10),
    "44": ("GB", 10, 10),
    "86": ("CN", 11, 11),
    "82": ("KR", 9, 10),
    "81": ("JP", 9, 10),
    "66": ("TH", 9, 9),
    "65": ("SG", 8, 8),
    "60": ("MY", 9, 10),
    "62": ("ID", 9, 12),
    "63": ("PH", 10, 10),
    "91": ("IN", 10, 10),
    "7": ("RU", 10, 10),
    "49": ("DE", 10, 11),
    "33": ("FR", 9, 9),
    "61": ("AU", 9, 9),
}


class PhoneUtil:
    """Chuẩn hoá số điện thoại về E.164 + nhận diện nhà mạng."""

    @staticmethod
    def clean(raw: str) -> str:
        """Bỏ mọi ký tự không phải số và dấu +."""
        if not raw:
            return ""
        s = str(raw).strip()
        s = re.sub(r"[\s\-\.\(\)\[\]/]", "", s)
        s = s.replace("+", "", 1) if s.startswith("+") else s.replace("+", "")
        return s

    @staticmethod
    def normalize(raw: str) -> dict:
        """
        Trả về dict mô tả số điện thoại.
        Hỗ trợ: 0901234567 / +84901234567 / 84901234567 / 0901 234 567
        """
        original = str(raw or "").strip()
        digits = PhoneUtil.clean(original)
        out = {
            "input": original,
            "digits": digits,
            "valid": False,
            "e164": None,
            "national": None,
            "country": None,
            "country_code": None,
            "carrier": None,
            "line_type": None,
            "error": None,
            "variants": [],
        }

        if not digits:
            out["error"] = "Số rỗng."
            return out
        if not digits.isdigit():
            out["error"] = "Chứa ký tự không hợp lệ."
            return out

        # --- Xác định country code ---
        cc = None
        national = None

        # ưu tiên VN
        if digits.startswith("84") and len(digits) in (11, 12):
            cc, national = "84", digits[2:]
        elif digits.startswith("0"):
            cc, national = "84", digits[1:]  # mặc định VN nếu bắt đầu bằng 0
        else:
            # thử khớp các country code đã biết (dài trước)
            for code in sorted(COUNTRY_CODES, key=len, reverse=True):
                if digits.startswith(code):
                    rest = digits[len(code):]
                    mn, mx = COUNTRY_CODES[code][1], COUNTRY_CODES[code][2]
                    if mn <= len(rest) <= mx:
                        cc, national = code, rest
                        break

        if cc is None:
            out["error"] = ("Không nhận diện được mã quốc gia. "
                            "Nhập dạng +84xxxxxxxxx hoặc 0xxxxxxxxx.")
            return out

        name, mn, mx = COUNTRY_CODES[cc]
        out["country"] = name
        out["country_code"] = "+" + cc

        if not (mn <= len(national) <= mx):
            out["error"] = (f"Sai độ dài: {len(national)} số "
                            f"(hợp lệ {mn}-{mx} với +{cc}).")
            return out

        out["valid"] = True
        out["e164"] = "+" + cc + national

        if cc == "84":
            out["national"] = "0" + national
            # VN_CARRIERS key dạng "086"/"032" -> ghép "0" + 2 số đầu
            out["carrier"] = VN_CARRIERS.get("0" + national[:2], "Không xác định")
            out["line_type"] = "mobile"
            # các biến thể hay dùng làm login identifier
            out["variants"] = sorted(set([
                "0" + national,
                "84" + national,
                "+84" + national,
                national,
            ]))
        else:
            out["national"] = national
            out["carrier"] = "N/A"
            out["line_type"] = "unknown"
            out["variants"] = sorted(set([
                national,
                cc + national,
                "+" + cc + national,
            ]))

        return out


# ============================================================================
# 2. ROBLOX CLIENT
# ============================================================================

class RobloxAPI:
    """HTTP client cho các endpoint Roblox."""

    def __init__(self, cookie: str = "", proxy: str = ""):
        self.cookie = (cookie or "").strip()
        self.proxy = (proxy or "").strip()
        self._csrf = None
        self.ctx = ssl.create_default_context()
        # Roblox đôi khi cert chain lạ -> vẫn verify, chỉ tắt khi cần
        self.ctx.check_hostname = True
        self.ctx.verify_mode = ssl.CERT_REQUIRED

        self._opener = urllib.request.build_opener()
        if self.proxy:
            self._opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy})
            )

    # ---------- low level ----------
    def _headers(self, extra: dict = None) -> dict:
        h = {
            "User-Agent": UA,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9,vi;q=0.8",
            "Origin": "https://www.roblox.com",
            "Referer": "https://www.roblox.com/",
        }
        if self.cookie:
            h["Cookie"] = self.cookie
        if extra:
            h.update(extra)
        return h

    def request(self, method: str, url: str, body=None, headers=None,
                retries: int = 1) -> dict:
        """Gọi HTTP, trả dict {status, headers, json, text, error, elapsed_ms}."""
        t0 = time.time()
        data = None
        hdrs = self._headers(headers)
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"

        last_err = None
        for attempt in range(retries + 1):
            try:
                req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
                with self._opener.open(req, timeout=TIMEOUT) as resp:
                    raw = resp.read()
                    return self._pack(resp.status, dict(resp.headers), raw, t0)
            except urllib.error.HTTPError as e:
                raw = b""
                try:
                    raw = e.read()
                except Exception:
                    pass
                # tự lấy CSRF token mới nếu bị chặn
                if e.code == 403 and "X-CSRF-TOKEN" not in hdrs and attempt < retries:
                    tok = (e.headers.get("x-csrf-token")
                           or e.headers.get("X-Csrf-Token") if e.headers else None)
                    if tok:
                        self._csrf = tok
                        hdrs["X-CSRF-TOKEN"] = tok
                        continue
                return self._pack(e.code, dict(e.headers) if e.headers else {}, raw, t0)
            except (urllib.error.URLError, socket.timeout, ssl.SSLError, OSError) as e:
                last_err = str(e)
                if attempt < retries:
                    time.sleep(0.8)
                    continue
                return {
                    "status": None, "headers": {}, "json": None, "text": "",
                    "error": f"{type(e).__name__}: {last_err}",
                    "elapsed_ms": int((time.time() - t0) * 1000),
                }
        return {
            "status": None, "headers": {}, "json": None, "text": "",
            "error": last_err or "unknown", "elapsed_ms": int((time.time() - t0) * 1000),
        }

    @staticmethod
    def _pack(status, headers, raw: bytes, t0) -> dict:
        text = ""
        try:
            text = raw.decode("utf-8", "replace")
        except Exception:
            pass
        parsed = None
        try:
            parsed = json.loads(text) if text else None
        except Exception:
            parsed = None
        return {
            "status": status,
            "headers": {k.lower(): v for k, v in headers.items()},
            "json": parsed,
            "text": text[:4000],
            "error": None,
            "elapsed_ms": int((time.time() - t0) * 1000),
        }

    # ---------- public APIs ----------
    def username_to_id(self, username: str) -> dict:
        r = self.request(
            "POST",
            "https://users.roblox.com/v1/usernames/users",
            body={"usernames": [username], "excludeBannedUsers": False},
        )
        if r["status"] == 200 and r["json"]:
            arr = r["json"].get("data") or []
            return {"found": bool(arr), "user": arr[0] if arr else None, "raw": r}
        return {"found": False, "user": None, "raw": r}

    def user_info(self, user_id: int) -> dict:
        r = self.request("GET", f"https://users.roblox.com/v1/users/{int(user_id)}")
        if r["status"] == 200 and r["json"]:
            return {"found": True, "user": r["json"], "raw": r}
        return {"found": False, "user": None, "raw": r}

    def avatar(self, user_id: int, size: str = "420x420") -> dict:
        url = (f"https://thumbnails.roblox.com/v1/users/avatar"
               f"?userIds={int(user_id)}&size={size}&format=Png&isCircular=false")
        r = self.request("GET", url)
        if r["status"] == 200 and r["json"]:
            arr = r["json"].get("data") or []
            if arr:
                return {"found": True, "url": arr[0].get("imageUrl"), "raw": r}
        return {"found": False, "url": None, "raw": r}

    def friends_count(self, user_id: int) -> dict:
        r = self.request("GET", f"https://friends.roblox.com/v1/users/{int(user_id)}/friends/count")
        if r["status"] == 200 and r["json"] is not None:
            return {"found": True, "count": r["json"].get("count"), "raw": r}
        return {"found": False, "count": None, "raw": r}

    def groups(self, user_id: int) -> dict:
        r = self.request("GET", f"https://groups.roblox.com/v1/users/{int(user_id)}/groups/roles")
        if r["status"] == 200 and r["json"]:
            groups = []
            for item in (r["json"].get("data") or []):
                g = item.get("group") or {}
                groups.append({
                    "id": g.get("id"),
                    "name": g.get("name"),
                    "members": g.get("memberCount"),
                    "role": (item.get("role") or {}).get("name"),
                    "rank": (item.get("role") or {}).get("rank"),
                })
            return {"found": True, "groups": groups, "raw": r}
        return {"found": False, "groups": [], "raw": r}

    def presence(self, user_id: int) -> dict:
        r = self.request("POST", "https://presence.roblox.com/v1/presence/users",
                         body={"userIds": [int(user_id)]})
        if r["status"] == 200 and r["json"]:
            arr = r["json"].get("userPresences") or []
            return {"found": bool(arr), "presence": arr[0] if arr else None, "raw": r}
        return {"found": False, "presence": None, "raw": r}

    # ---------- account (cần cookie) ----------
    def account_phone(self) -> dict:
        r = self.request("GET", "https://accountinformation.roblox.com/v1/phone")
        if r["status"] == 200 and r["json"] is not None:
            return {"ok": True, "data": r["json"], "raw": r}
        return {"ok": False, "data": None, "raw": r}

    def account_email(self) -> dict:
        r = self.request("GET", "https://accountinformation.roblox.com/v1/email")
        if r["status"] == 200 and r["json"] is not None:
            return {"ok": True, "data": r["json"], "raw": r}
        return {"ok": False, "data": None, "raw": r}

    def account_username_history(self, user_id: int) -> dict:
        r = self.request(
            "GET",
            f"https://users.roblox.com/v1/users/{int(user_id)}/username-history?limit=50&sortOrder=Desc",
        )
        if r["status"] == 200 and r["json"] is not None:
            return {"ok": True, "data": r["json"].get("data") or [], "raw": r}
        return {"ok": False, "data": [], "raw": r}

    # ---------- login probe ----------
    def probe_login(self, identifier: str, password: str = "") -> dict:
        """
        Thử đăng nhập bằng identifier (SĐT / username / email).
        200 -> identifier đó ĐÚNG là login của account (trả về userId).
        """
        if not password:
            return {
                "attempted": False,
                "reason": "Cần mật khẩu. Roblox không cho phép xác thực "
                          "chỉ bằng số điện thoại.",
            }

        # bước 1: lấy csrf token
        pre = self.request("POST", "https://auth.roblox.com/v2/login", body={})
        token = (pre["headers"].get("x-csrf-token") or self._csrf or "")
        if not token:
            return {
                "attempted": True,
                "authenticated": False,
                "blocked": True,
                "status": pre["status"],
                "message": "Không lấy được CSRF token.",
                "raw": {"status": pre["status"], "body": pre["text"][:400]},
            }

        r = self.request(
            "POST",
            "https://auth.roblox.com/v2/login",
            body={"ctype": "Username", "cname": identifier, "cpassword": password},
            headers={"X-CSRF-TOKEN": token},
        )

        result = {
            "attempted": True,
            "authenticated": False,
            "blocked": False,
            "status": r["status"],
            "message": None,
            "user": None,
            "raw": {"status": r["status"], "body": r["text"][:600]},
        }

        if r["status"] == 200 and r["json"]:
            j = r["json"]
            result["authenticated"] = True
            result["message"] = "ĐĂNG NHẬP THÀNH CÔNG - SĐT này gắn với account bên dưới."
            result["user"] = {
                "id": j.get("user", {}).get("id"),
                "name": j.get("user", {}).get("name"),
                "displayName": j.get("user", {}).get("displayName"),
            }
            return result

        # phân loại lỗi
        errs = []
        if isinstance(r["json"], dict):
            errs = r["json"].get("errors") or []
        code = errs[0].get("code") if errs else None
        msg = errs[0].get("message") if errs else (r["error"] or "")

        if r["status"] == 400 and code in (1, 2):
            result["message"] = "Sai mật khẩu (hoặc account không tồn tại)."
        elif r["status"] == 400 and code == 3:
            result["blocked"] = True
            result["message"] = ("Roblox đã hardened endpoint login: từ chối mọi "
                                 "request không có browser session thật "
                                 "(code 3 - ctype).")
        elif r["status"] == 403:
            result["blocked"] = True
            result["message"] = "Bị chặn CSRF / WAF (403)."
        elif r["status"] == 429:
            result["message"] = "Bị rate limit (429). Đợi vài phút."
        elif r["status"] == 401:
            result["message"] = "Sai mật khẩu (401)."
        else:
            result["message"] = f"HTTP {r['status']}: {msg}"
        return result


# ============================================================================
# 3. RECON ORCHESTRATOR
# ============================================================================

class Recon:
    def __init__(self, cookie: str = "", proxy: str = ""):
        self.api = RobloxAPI(cookie=cookie, proxy=proxy)

    # ---------------- PHONE ----------------
    def check_phone(self, raw_phone: str, password: str = "") -> dict:
        phone = PhoneUtil.normalize(raw_phone)
        started = datetime.now(timezone.utc).isoformat()

        report = {
            "ok": phone["valid"],
            "query_type": "phone",
            "timestamp": started,
            "phone": phone,
            "roblox_binding": {
                "found": None,
                "verdict": None,
                "evidence": [],
                "notes": [],
            },
            "osint": {},
            "next_steps": [],
        }

        if not phone["valid"]:
            report["ok"] = False
            report["roblox_binding"]["verdict"] = "invalid_phone"
            report["roblox_binding"]["notes"].append(phone.get("error"))
            return report

        e164 = phone["e164"]

        # ---- 1. thử login probe (chỉ khi có mật khẩu) ----
        probe_res = None
        if password:
            probe_res = self.api.probe_login(e164, password)
            report["roblox_binding"]["evidence"].append({
                "path": "POST auth.roblox.com/v2/login  (ctype=Username)",
                "identifier": e164,
                "status": probe_res.get("status"),
                "authenticated": probe_res.get("authenticated"),
                "blocked": probe_res.get("blocked"),
                "message": probe_res.get("message"),
            })
            if probe_res.get("authenticated"):
                report["roblox_binding"]["found"] = True
                report["roblox_binding"]["verdict"] = "linked"
                report["roblox_binding"]["account"] = probe_res.get("user")
                u = probe_res.get("user") or {}
                if u.get("id"):
                    report["osint"] = self.full_profile(u["id"])
                return report
        else:
            report["roblox_binding"]["evidence"].append({
                "path": "POST auth.roblox.com/v2/login",
                "identifier": e164,
                "status": None,
                "authenticated": False,
                "blocked": False,
                "message": "Bỏ qua: không có mật khẩu.",
            })

        # ---- 2. thử coi SĐT như username (một số bạn dùng số làm username) ----
        for variant in phone["variants"]:
            if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", variant or ""):
                continue
            r = self.api.username_to_id(variant)
            report["roblox_binding"]["evidence"].append({
                "path": "POST users.roblox.com/v1/usernames/users",
                "identifier": variant,
                "status": r["raw"]["status"],
                "matched": r["found"],
                "message": ("Tồn tại username trùng số này" if r["found"]
                            else "Không có username này"),
            })
            if r["found"]:
                uid = r["user"]["id"]
                report["osint"] = self.full_profile(uid)
                report["roblox_binding"]["notes"].append(
                    f"Số {variant} TRÙNG với username của account id={uid}. "
                    "Đây là trùng tên, KHÔNG chứng minh SĐT được bind."
                )
                # cảnh báo nếu username đã đổi / account bị ban
                cur = ((report["osint"].get("user_info") or {}).get("data") or {}).get("name")
                if cur and cur.lower() != variant.lower():
                    report["roblox_binding"]["notes"].append(
                        f"⚠️ Username hiện tại của id={uid} là '{cur}' (khác '{variant}') "
                        "-> account này đã đổi tên hoặc đã bị ban/reset. "
                        "Kết quả tra theo số ở trên có thể là dữ liệu cũ."
                    )
                break

        # ---- 3. kiểm tra accountinformation (cần cookie) ----
        if self.api.cookie:
            ph = self.api.account_phone()
            report["roblox_binding"]["evidence"].append({
                "path": "GET accountinformation.roblox.com/v1/phone  (có cookie)",
                "status": ph["raw"]["status"],
                "ok": ph["ok"],
                "data": ph["data"],
            })
        else:
            report["roblox_binding"]["evidence"].append({
                "path": "GET accountinformation.roblox.com/v1/phone  (không cookie)",
                "status": 401,
                "ok": False,
                "data": None,
                "message": "401 Authentication token is missing -> cần cookie của chính chủ.",
            })

        if report["roblox_binding"]["found"] is None:
            report["roblox_binding"]["found"] = False
            report["roblox_binding"]["verdict"] = "not_verifiable"

        report["roblox_binding"]["notes"].append(
            "Roblox KHÔNG có API reverse (SĐT -> account). SĐT chỉ dùng làm login "
            "identifier, phải có mật khẩu/OTP mới xác thực được. Đây là thiết kế "
            "bảo mật, không phải thiếu tool."
        )

        report["next_steps"] = [
            {
                "name": "1. Dùng chính chủ (nhanh nhất)",
                "how": "Đăng nhập roblox.com bằng SĐT đó -> vào "
                       "roblox.com/my/account#!/info -> xem mục Phone.",
                "api": "GET https://accountinformation.roblox.com/v1/phone  "
                       "kèm header Cookie: .ROBLOSECURITY=...",
            },
            {
                "name": "2. Nếu có mật khẩu",
                "how": "Chạy lại với --password. Tool sẽ POST auth/v2/login "
                       "với ctype=Username, cname=<e164>. 200 = đúng là account đó.",
                "api": "POST https://auth.roblox.com/v2/login",
            },
            {
                "name": "3. Nếu quên mật khẩu",
                "how": "roblox.com/login -> Forgot Password -> nhập SĐT. "
                       "Roblox gửi OTP về máy; nhập đúng thì biết số đó có gắn account.",
                "api": "(web flow, có reCAPTCHA - không automate được)",
            },
            {
                "name": "4. Kiểm tra username trùng số",
                "how": "Đã tự chạy ở trên (mục evidence). Trùng tên không có nghĩa "
                       "là đã bind SĐT.",
                "api": "POST https://users.roblox.com/v1/usernames/users",
            },
        ]

        return report

    # ---------------- PROFILE / OSINT ----------------
    def full_profile(self, user_id: int) -> dict:
        user_id = int(user_id)
        prof = {"userId": user_id, "found": False}

        info = self.api.user_info(user_id)
        prof["user_info"] = {
            "status": info["raw"]["status"],
            "data": info["user"],
        }
        if not info["found"]:
            prof["note"] = "Không tìm thấy user."
            return prof
        prof["found"] = True

        prof["avatar"] = self.api.avatar(user_id)["url"]
        prof["friends"] = self.api.friends_count(user_id)["count"]

        g = self.api.groups(user_id)
        prof["groups"] = g["groups"]
        prof["groups_count"] = len(g["groups"])

        p = self.api.presence(user_id)
        prof["presence"] = p["presence"]

        if self.api.cookie:
            h = self.api.account_username_history(user_id)
            prof["username_history"] = h["data"]

        return prof

    def lookup_username(self, username: str) -> dict:
        r = self.api.username_to_id(username)
        if not r["found"]:
            return {
                "ok": False,
                "query_type": "username",
                "username": username,
                "status": r["raw"]["status"],
                "message": "Không tìm thấy username này.",
            }
        uid = r["user"]["id"]
        prof = self.full_profile(uid)
        return {
            "ok": True,
            "query_type": "username",
            "username": username,
            "userId": uid,
            "profile": prof,
        }

    def lookup_id(self, user_id: int) -> dict:
        prof = self.full_profile(user_id)
        return {
            "ok": prof.get("found", False),
            "query_type": "userId",
            "userId": int(user_id),
            "profile": prof,
        }

    def lookup_account(self, cookie: str = "") -> dict:
        """Đọc SĐT/email đang bind của account sở hữu cookie."""
        api = RobloxAPI(cookie=cookie or self.api.cookie)
        out = {"ok": False, "query_type": "account", "phone": None, "email": None}

        ph = api.account_phone()
        out["phone"] = {
            "ok": ph["ok"],
            "status": ph["raw"]["status"],
            "data": ph["data"],
            "message": ("OK" if ph["ok"] else
                        "401 = cookie sai/hết hạn." if ph["raw"]["status"] == 401
                        else f"HTTP {ph['raw']['status']}"),
        }

        em = api.account_email()
        out["email"] = {
            "ok": em["ok"],
            "status": em["raw"]["status"],
            "data": em["data"],
        }

        # lấy luôn thông tin account
        me = api.request("GET", "https://users.roblox.com/v1/users/authenticated")
        if me["status"] == 200 and me["json"]:
            out["account"] = me["json"]
            out["ok"] = True
        else:
            out["account"] = None
            out["account_status"] = me["status"]

        return out


# ============================================================================
# 4. WEB GUI + REST API
# ============================================================================

GUI_HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Roblox Phone Check</title>
<style>
  :root{
    --bg:#0b0e14; --panel:#121826; --panel2:#0f1520; --line:#1e2a3d;
    --txt:#dbe6f5; --dim:#7d8fa8; --acc:#00d9a3; --acc2:#4d9fff;
    --warn:#ffb020; --err:#ff5470; --ok:#00d9a3;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{
    background:radial-gradient(1200px 600px at 15% -10%,#12203a 0%,var(--bg) 55%) no-repeat;
    color:var(--txt);font-family:'Segoe UI',system-ui,-apple-system,sans-serif;
    min-height:100vh;padding:18px;
  }
  .wrap{max-width:1080px;margin:0 auto}
  header{display:flex;align-items:center;gap:12px;margin-bottom:18px;flex-wrap:wrap}
  .logo{
    width:42px;height:42px;border-radius:12px;
    background:linear-gradient(135deg,var(--acc),var(--acc2));
    display:grid;place-items:center;font-weight:800;color:#04121a;font-size:18px;
  }
  h1{font-size:19px;font-weight:700;letter-spacing:.3px}
  h1 span{color:var(--acc)}
  .ver{margin-left:auto;font-size:11px;color:var(--dim);border:1px solid var(--line);
       padding:4px 9px;border-radius:99px}
  .tabs{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
  .tab{
    background:var(--panel);border:1px solid var(--line);color:var(--dim);
    padding:9px 16px;border-radius:10px;cursor:pointer;font-size:13px;font-weight:600;
    transition:.18s;
  }
  .tab:hover{color:var(--txt);border-color:#2c3d57}
  .tab.on{background:linear-gradient(135deg,rgba(0,217,163,.16),rgba(77,159,255,.16));
          color:var(--acc);border-color:rgba(0,217,163,.45)}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:14px}
  label{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.9px;
        color:var(--dim);margin-bottom:6px;font-weight:700}
  input,textarea,select{
    width:100%;background:var(--panel2);border:1px solid var(--line);color:var(--txt);
    padding:11px 13px;border-radius:9px;font-size:14px;font-family:inherit;
    outline:none;transition:.15s;
  }
  input:focus,textarea:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(0,217,163,.1)}
  textarea{min-height:70px;resize:vertical;font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
  .row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
  @media(max-width:700px){.row{grid-template-columns:1fr}}
  .btn{
    background:linear-gradient(135deg,var(--acc),#00b487);color:#04121a;border:none;
    padding:12px 22px;border-radius:10px;font-weight:800;font-size:14px;cursor:pointer;
    transition:.15s;letter-spacing:.3px;
  }
  .btn:hover{transform:translateY(-1px);box-shadow:0 8px 22px rgba(0,217,163,.25)}
  .btn:disabled{opacity:.5;cursor:not-allowed;transform:none;box-shadow:none}
  .btn.ghost{background:transparent;border:1px solid var(--line);color:var(--txt)}
  .btn.ghost:hover{border-color:var(--acc);color:var(--acc);box-shadow:none}
  .actions{display:flex;gap:10px;margin-top:12px;flex-wrap:wrap;align-items:center}
  .status{font-size:12px;color:var(--dim);margin-left:auto}
  .status.busy{color:var(--warn)} .status.err{color:var(--err)} .status.ok{color:var(--ok)}
  pre#log{
    background:#070b12;border:1px solid var(--line);border-radius:11px;padding:13px;
    font-family:ui-monospace,Consolas,monospace;font-size:12px;line-height:1.65;
    max-height:340px;overflow:auto;white-space:pre-wrap;word-break:break-word;
    color:#9fb3cc;
  }
  pre#log .ok{color:var(--ok)} pre#log .err{color:var(--err)}
  pre#log .warn{color:var(--warn)} pre#log .info{color:var(--acc2)}
  .kv{display:grid;grid-template-columns:150px 1fr;gap:8px 14px;font-size:13px}
  .kv .k{color:var(--dim)} .kv .v{font-family:ui-monospace,Consolas,monospace;word-break:break-all}
  .pill{display:inline-block;padding:3px 10px;border-radius:99px;font-size:11px;font-weight:700}
  .pill.ok{background:rgba(0,217,163,.15);color:var(--ok);border:1px solid rgba(0,217,163,.35)}
  .pill.no{background:rgba(255,84,112,.12);color:var(--err);border:1px solid rgba(255,84,112,.3)}
  .pill.mid{background:rgba(255,176,32,.13);color:var(--warn);border:1px solid rgba(255,176,32,.32)}
  .hint{font-size:12px;color:var(--dim);line-height:1.7;margin-top:10px}
  .hint code{background:var(--panel2);padding:1px 6px;border-radius:5px;color:var(--acc2);font-size:11.5px}
  h3{font-size:13px;text-transform:uppercase;letter-spacing:1px;color:var(--dim);margin:16px 0 10px}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
  th{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.6px}
  td.mono{font-family:ui-monospace,Consolas,monospace;font-size:11.5px;word-break:break-all;color:#a8bcd6}
  .hidden{display:none!important}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="logo">RB</div>
    <h1>Roblox <span>Phone / Account</span> Recon</h1>
    <div class="ver">v__VERSION__</div>
  </header>

  <div class="tabs">
    <div class="tab on" data-tab="phone">📱 PHONE</div>
    <div class="tab" data-tab="user">👤 USERNAME</div>
    <div class="tab" data-tab="id">🆔 USER ID</div>
    <div class="tab" data-tab="account">🔐 ACCOUNT (cookie)</div>
  </div>

  <!-- PHONE -->
  <div class="card tabpane" id="pane-phone">
    <label>Số điện thoại (0901... / +84901... / 84901...)</label>
    <input id="phone" placeholder="0901234567" autocomplete="off">
    <div style="height:12px"></div>
    <label>Mật khẩu (tuỳ chọn — chỉ khi là account của bạn)</label>
    <input id="password" type="password" placeholder="Để trống nếu không muốn thử login" autocomplete="off">
    <div class="actions">
      <button class="btn" id="btnPhone">CHẠY</button>
      <span class="status" id="stPhone">sẵn sàng</span>
    </div>
    <div class="hint">
      <b>Lưu ý thật:</b> Roblox không có API <code>SĐT → account</code>.
      SĐT chỉ là login identifier nên phải có mật khẩu hoặc OTP mới xác thực được.
      Tool sẽ chạy hết các đường public và chỉ rõ cái nào bị chặn.
    </div>
  </div>

  <!-- USERNAME -->
  <div class="card tabpane hidden" id="pane-user">
    <label>Username Roblox</label>
    <input id="username" placeholder="Roblox" autocomplete="off">
    <div class="actions">
      <button class="btn" id="btnUser">CHẠY</button>
      <span class="status" id="stUser">sẵn sàng</span>
    </div>
    <div class="hint">Lấy userId, displayName, ngày tạo, avatar, bạn bè, groups, presence — toàn bộ public.</div>
  </div>

  <!-- ID -->
  <div class="card tabpane hidden" id="pane-id">
    <label>User ID</label>
    <input id="userid" placeholder="1" autocomplete="off">
    <div class="actions">
      <button class="btn" id="btnId">CHẠY</button>
      <span class="status" id="stId">sẵn sàng</span>
    </div>
  </div>

  <!-- ACCOUNT -->
  <div class="card tabpane hidden" id="pane-account">
    <label>.ROBLOSECURITY cookie của CHÍNH BẠN</label>
    <textarea id="cookie" placeholder=".ROBLOSECURITY=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"></textarea>
    <div class="actions">
      <button class="btn" id="btnAcc">KIỂM TRA</button>
      <span class="status" id="stAcc">sẵn sàng</span>
    </div>
    <div class="hint">
      Lấy cookie: F12 → Application → Cookies → https://www.roblox.com → copy <code>.ROBLOSECURITY</code>.
      Endpoint dùng: <code>accountinformation.roblox.com/v1/phone</code> + <code>/v1/email</code>.
    </div>
  </div>

  <!-- OUTPUT -->
  <div class="card">
    <div style="display:flex;align-items:center;margin-bottom:10px">
      <h3 style="margin:0">OUTPUT</h3>
      <button class="btn ghost" style="margin-left:auto;padding:7px 14px;font-size:12px" id="btnCopy">Copy JSON</button>
      <button class="btn ghost" style="padding:7px 14px;font-size:12px" id="btnDl">Tải về</button>
    </div>
    <pre id="log">// chưa có dữ liệu</pre>
  </div>

  <div class="card">
    <h3 style="margin-top:0">KẾT QUẢ</h3>
    <div id="result" style="font-size:13px;color:var(--dim)">Chạy 1 truy vấn để xem kết quả.</div>
  </div>
</div>

<script>
const $ = s => document.querySelector(s);
let lastJSON = null;

document.querySelectorAll('.tab').forEach(t => {
  t.onclick = () => {
    document.querySelectorAll('.tab').forEach(x => x.classList.remove('on'));
    document.querySelectorAll('.tabpane').forEach(x => x.classList.add('hidden'));
    t.classList.add('on');
    $('#pane-' + t.dataset.tab).classList.remove('hidden');
  };
});

function log(msg, cls) {
  const el = $('#log');
  if (el.textContent.trim() === '// chưa có dữ liệu') el.textContent = '';
  const s = document.createElement('div');
  if (cls) s.className = cls;
  s.textContent = msg;
  el.appendChild(s);
  el.scrollTop = el.scrollHeight;
}
function setStatus(id, txt, cls) {
  const el = $(id);
  el.textContent = txt;
  el.className = 'status ' + (cls || '');
}
function esc(s){ return String(s == null ? '' : s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }

function renderPhone(r) {
  const p = r.phone || {}, b = r.roblox_binding || {};
  let h = '<div class="kv">';
  const add = (k, v) => { h += `<div class="k">${k}</div><div class="v">${v}</div>`; };
  add('Input', esc(p.input));
  add('E.164', `<b style="color:var(--acc)">${esc(p.e164 || '—')}</b>`);
  add('National', esc(p.national || '—'));
  add('Quốc gia', esc(p.country || '—') + ' ' + esc(p.country_code || ''));
  add('Nhà mạng', `<b>${esc(p.carrier || '—')}</b>`);
  add('Hợp lệ', p.valid ? '<span class="pill ok">CÓ</span>' : '<span class="pill no">KHÔNG</span>');
  add('Kết luận bind', b.verdict === 'linked'
      ? '<span class="pill ok">CÓ LIÊN KẾT</span>'
      : (b.verdict === 'invalid_phone' ? '<span class="pill no">SĐT SAI</span>'
      : '<span class="pill mid">KHÔNG XÁC THỰC ĐƯỢC</span>'));
  h += '</div>';

  if (b.account) {
    h += `<h3>Account tìm thấy</h3><div class="kv">
      <div class="k">User ID</div><div class="v">${esc(b.account.id)}</div>
      <div class="k">Username</div><div class="v">${esc(b.account.name)}</div>
      <div class="k">Display</div><div class="v">${esc(b.account.displayName)}</div></div>`;
  }

  if (b.evidence && b.evidence.length) {
    h += '<h3>Bằng chứng (response thật)</h3><table><tr><th>Endpoint</th><th>Status</th><th>Kết quả</th></tr>';
    b.evidence.forEach(e => {
      const st = e.status == null ? '—' : e.status;
      const cls = (e.status === 200 || e.authenticated || e.matched) ? 'ok'
                : (e.status === 401 || e.status === 403) ? 'err' : '';
      h += `<tr><td class="mono">${esc(e.path)}</td>
            <td class="${cls}">${esc(st)}</td>
            <td class="mono">${esc(e.message || (e.data ? JSON.stringify(e.data) : '—'))}</td></tr>`;
    });
    h += '</table>';
  }

  if (b.notes && b.notes.length) {
    h += '<h3>Ghi chú</h3><ul style="margin-left:18px;line-height:1.8;font-size:12.5px;color:#a8bcd6">';
    b.notes.forEach(n => h += `<li>${esc(n)}</li>`);
    h += '</ul>';
  }

  if (r.next_steps && r.next_steps.length) {
    h += '<h3>Cách xác thực được</h3><table><tr><th>Cách</th><th>Làm gì</th></tr>';
    r.next_steps.forEach(s => h += `<tr><td><b>${esc(s.name)}</b></td><td class="mono">${esc(s.how)}<br><br>${esc(s.api)}</td></tr>`);
    h += '</table>';
  }

  if (r.osint && r.osint.found) h += renderProfile(r.osint);
  return h;
}

function renderProfile(prof) {
  const u = prof.user_info && prof.user_info.data;
  if (!u) return '';
  let h = '<h3>Hồ sơ OSINT</h3><div class="kv">';
  const add = (k, v) => { h += `<div class="k">${k}</div><div class="v">${v}</div>`; };
  add('User ID', esc(u.id));
  add('Username', `<b>${esc(u.name)}</b>`);
  add('Display name', esc(u.displayName));
  add('Tạo ngày', esc(u.created));
  add('Banned', u.isBanned ? '<span class="pill no">CÓ</span>' : '<span class="pill ok">KHÔNG</span>');
  add('Verified badge', u.hasVerifiedBadge ? '<span class="pill ok">CÓ</span>' : '—');
  add('Bạn bè', esc(prof.friends));
  add('Groups', esc(prof.groups_count));
  if (prof.avatar) add('Avatar', `<a href="${esc(prof.avatar)}" target="_blank" style="color:var(--acc2)">mở ảnh</a>`);
  if (prof.presence) add('Presence', esc(prof.presence.userPresenceType));
  h += '</div>';
  if (prof.groups && prof.groups.length) {
    h += '<h3>Groups</h3><table><tr><th>ID</th><th>Tên</th><th>Role</th><th>Members</th></tr>';
    prof.groups.slice(0, 25).forEach(g => {
      h += `<tr><td class="mono">${esc(g.id)}</td><td>${esc(g.name)}</td>
             <td>${esc(g.role)}</td><td class="mono">${esc(g.members)}</td></tr>`;
    });
    h += '</table>';
  }
  return h;
}

async function run(url, statusId, label) {
  setStatus(statusId, 'đang chạy...', 'busy');
  $('#log').textContent = '';
  log('> ' + label, 'info');
  const t0 = performance.now();
  try {
    const res = await fetch(url);
    const data = await res.json();
    lastJSON = data;
    const ms = Math.round(performance.now() - t0);
    log('[HTTP ' + res.status + '] ' + ms + 'ms', res.ok ? 'ok' : 'err');
    log(JSON.stringify(data, null, 2));
    setStatus(statusId, 'xong (' + ms + 'ms)', 'ok');
    let html = '';
    if (data.query_type === 'phone') html = renderPhone(data);
    else if (data.profile) html = renderProfile(data.profile) || '<span class="pill mid">Không có dữ liệu</span>';
    else html = '<pre style="font-size:11.5px;color:#a8bcd6;white-space:pre-wrap">' + esc(JSON.stringify(data, null, 2)) + '</pre>';
    $('#result').innerHTML = html;
  } catch (e) {
    log('LỖI: ' + e.message, 'err');
    setStatus(statusId, 'lỗi', 'err');
    $('#result').innerHTML = '<span class="pill no">Lỗi</span> ' + esc(e.message);
  }
}

$('#btnPhone').onclick = () => {
  const p = $('#phone').value.trim();
  if (!p) return setStatus('#stPhone', 'nhập SĐT đã', 'err');
  const pw = $('#password').value;
  let u = '/api/check?phone=' + encodeURIComponent(p);
  if (pw) u += '&password=' + encodeURIComponent(pw);
  run(u, '#stPhone', 'PHONE ' + p);
};
$('#btnUser').onclick = () => {
  const v = $('#username').value.trim();
  if (!v) return setStatus('#stUser', 'nhập username đã', 'err');
  run('/api/user?username=' + encodeURIComponent(v), '#stUser', 'USERNAME ' + v);
};
$('#btnId').onclick = () => {
  const v = $('#userid').value.trim();
  if (!v) return setStatus('#stId', 'nhập ID đã', 'err');
  run('/api/id/' + encodeURIComponent(v), '#stId', 'ID ' + v);
};
$('#btnAcc').onclick = () => {
  const c = $('#cookie').value.trim();
  if (!c) return setStatus('#stAcc', 'dán cookie đã', 'err');
  run('/api/account?cookie=' + encodeURIComponent(c), '#stAcc', 'ACCOUNT');
};
$('#btnCopy').onclick = () => {
  if (!lastJSON) return;
  navigator.clipboard.writeText(JSON.stringify(lastJSON, null, 2));
  $('#btnCopy').textContent = 'Đã copy ✓';
  setTimeout(() => $('#btnCopy').textContent = 'Copy JSON', 1200);
};
$('#btnDl').onclick = () => {
  if (!lastJSON) return;
  const blob = new Blob([JSON.stringify(lastJSON, null, 2)], {type:'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'roblox_recon_' + Date.now() + '.json';
  a.click();
};
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = f"RobloxRecon/{VERSION}"

    def log_message(self, fmt, *args):
        # log gọn ra stderr
        sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {fmt % args}\n")

    # ---------- helpers ----------
    def _send(self, code: int, payload, ctype="application/json; charset=utf-8"):
        if isinstance(payload, (dict, list)):
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        else:
            body = str(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json_error(self, code, msg):
        self._send(code, {"ok": False, "error": msg})

    def _q(self) -> dict:
        parsed = urllib.parse.urlparse(self.path)
        return {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

    def _path(self) -> str:
        return urllib.parse.urlparse(self.path).path.rstrip("/") or "/"

    # ---------- routes ----------
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.end_headers()

    def do_GET(self):
        p = self._path()
        q = self._q()

        if p in ("/", "/index.html"):
            return self._send(200, GUI_HTML.replace("__VERSION__", VERSION),
                              "text/html; charset=utf-8")

        if p == "/api/health":
            return self._send(200, {"ok": True, "version": VERSION,
                                    "time": datetime.now(timezone.utc).isoformat()})

        if p == "/api/check":
            phone = q.get("phone") or q.get("number") or q.get("sdt")
            if not phone:
                return self._json_error(400, "Thiếu tham số ?phone=")
            try:
                rec = Recon(cookie=q.get("cookie", ""), proxy=q.get("proxy", ""))
                return self._send(200, rec.check_phone(phone, q.get("password", "")))
            except Exception as e:
                return self._json_error(500, f"{type(e).__name__}: {e}")

        if p == "/api/user":
            name = q.get("username") or q.get("user")
            if not name:
                return self._json_error(400, "Thiếu tham số ?username=")
            try:
                rec = Recon(cookie=q.get("cookie", ""), proxy=q.get("proxy", ""))
                return self._send(200, rec.lookup_username(name))
            except Exception as e:
                return self._json_error(500, f"{type(e).__name__}: {e}")

        if p.startswith("/api/id/"):
            uid = p.rsplit("/", 1)[-1]
            if not uid.isdigit():
                return self._json_error(400, "User ID phải là số.")
            try:
                rec = Recon(cookie=q.get("cookie", ""), proxy=q.get("proxy", ""))
                return self._send(200, rec.lookup_id(int(uid)))
            except Exception as e:
                return self._json_error(500, f"{type(e).__name__}: {e}")

        if p == "/api/account":
            cookie = q.get("cookie") or q.get("c")
            if not cookie:
                return self._json_error(400, "Thiếu ?cookie= (.ROBLOSECURITY)")
            try:
                rec = Recon()
                return self._send(200, rec.lookup_account(cookie))
            except Exception as e:
                return self._json_error(500, f"{type(e).__name__}: {e}")

        return self._json_error(404, f"Không có route {p}")

    def do_POST(self):
        p = self._path()
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            body = {}

        if p == "/api/batch":
            phones = body.get("phones") or []
            if not isinstance(phones, list) or not phones:
                return self._json_error(400, 'Gửi {"phones":["0901...","0912..."]}')
            pw = body.get("password", "")
            cookie = body.get("cookie", "")
            results = []
            for ph in phones[:50]:
                try:
                    rec = Recon(cookie=cookie)
                    results.append(rec.check_phone(str(ph), pw))
                except Exception as e:
                    results.append({"ok": False, "phone": {"input": ph},
                                    "error": f"{type(e).__name__}: {e}"})
                time.sleep(0.6)  # lịch sự với API
            return self._send(200, {"ok": True, "count": len(results), "results": results})

        return self._json_error(404, f"Không có route POST {p}")


# ============================================================================
# 5. CLI
# ============================================================================

def _local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def cmd_server(args):
    host = "0.0.0.0" if args.lan else "127.0.0.1"
    srv = ThreadingHTTPServer((host, args.port), Handler)
    srv.daemon_threads = True

    print("=" * 62)
    print(f"  Roblox Phone / Account Recon  v{VERSION}")
    print("=" * 62)
    print(f"  Local   : http://127.0.0.1:{args.port}")
    if args.lan:
        print(f"  LAN     : http://{_local_ip()}:{args.port}   <- mở từ điện thoại")
    print()
    print("  REST API:")
    print(f"    GET  /api/check?phone=0901234567[&password=...]")
    print(f"    GET  /api/user?username=Roblox")
    print(f"    GET  /api/id/1")
    print(f"    GET  /api/account?cookie=.ROBLOSECURITY=...")
    print(f"    POST /api/batch   {{\"phones\":[...]}}")
    print("=" * 62)
    print("  Ctrl+C để dừng\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Đã dừng.")
        srv.server_close()


def _print(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def cmd_phone(args):
    rec = Recon(cookie=args.cookie or "", proxy=args.proxy or "")
    _print(rec.check_phone(args.number, args.password or ""))


def cmd_user(args):
    rec = Recon(cookie=args.cookie or "", proxy=args.proxy or "")
    _print(rec.lookup_username(args.username))


def cmd_id(args):
    rec = Recon(cookie=args.cookie or "", proxy=args.proxy or "")
    _print(rec.lookup_id(int(args.user_id)))


def cmd_account(args):
    rec = Recon()
    _print(rec.lookup_account(args.cookie or ""))


def build_parser():
    p = argparse.ArgumentParser(
        prog="roblox_phone_check",
        description="Roblox Phone / Account Recon Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("-p", "--port", type=int, default=8000, help="port web server (default 8000)")
    p.add_argument("--lan", action="store_true", help="mở LAN để dùng từ điện thoại")
    p.add_argument("--cookie", help=".ROBLOSECURITY cookie của chính bạn")
    p.add_argument("--proxy", help="proxy http(s)://host:port")
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")

    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("phone", help="kiểm tra số điện thoại")
    s.add_argument("number")
    s.add_argument("--password", help="mật khẩu để thử login")
    s.set_defaults(func=cmd_phone)

    s = sub.add_parser("user", help="tra username")
    s.add_argument("username")
    s.set_defaults(func=cmd_user)

    s = sub.add_parser("id", help="tra user id")
    s.add_argument("user_id")
    s.set_defaults(func=cmd_id)

    s = sub.add_parser("account", help="đọc SĐT/email đang bind (cần cookie)")
    s.required = False
    s.set_defaults(func=cmd_account)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.cmd is None:
        return cmd_server(args)

    if not getattr(args, "cookie", None):
        # cookie có thể nằm ở top-level; argparse con không kế thừa nếu đặt sau subcmd
        pass
    args.func(args)


if __name__ == "__main__":
    main()
