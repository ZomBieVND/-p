#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
recon.py - Thu thập thông tin (recon) cho một website bạn được phép kiểm thử.
Không gửi payload phá hoại. Chỉ GET/HEAD + đọc file công khai.

Dùng:
  python3 recon.py --base https://shop247vn.com
  python3 recon.py --base https://shop247vn.com --threads 20 --out recon_result.json
"""
import argparse
import concurrent.futures
import json
import re
import ssl
import sys
import urllib.parse

try:
    import requests
    from requests.adapters import HTTPAdapter
except ImportError:
    sys.exit("Thiếu requests. Cài: pip install requests")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

# Đường dẫn hay lộ đồ trong CMS / shop VN
PATHS = [
    # admin / panel
    "admin", "admin/", "administrator", "quantri", "quan-tri", "cp", "cpanel",
    "admincp", "manage", "dashboard", "admin/login", "admin/index.php",
    # api
    "api", "api/", "api/v1", "api/v2", "api/v1/", "graphql", "api/graphql",
    "api-docs", "v2/api-docs", "v3/api-docs", "swagger", "swagger-ui.html",
    "swagger-ui/", "openapi.json", "api/swagger.json", "docs",
    "api/user", "api/users", "api/auth", "api/login", "api/admin", "api/admin/users",
    "api/order", "api/orders", "api/cart", "api/wallet", "api/balance",
    "api/payment", "api/products", "api/product", "api/promo", "api/coupon",
    # file cấu hình / backup sót
    ".env", ".env.local", ".env.production", ".git/config", ".git/HEAD",
    ".svn/entries", ".DS_Store", "backup.zip", "backup.sql", "db.sql", "dump.sql",
    "database.sql", "shop.sql", "backup.rar", "www.zip", "public_html.zip",
    "config.php.bak", "config.php~", "wp-config.php.bak", "composer.json",
    "package.json", "yarn.lock", "composer.lock",
    # server info
    "phpinfo.php", "info.php", "server-status", "server-info",
    "actuator", "actuator/env", "actuator/health", "actuator/heapdump",
    "adminer.php", "phpmyadmin/", "pma/", "myadmin/",
    # vn-specific
    "dang-nhap", "dang-ky", "gio-hang", "thanh-toan", "tai-khoan",
    "robots.txt", "sitemap.xml", "sitemap_index.xml", "feed", "rss",
    "crossdomain.xml", "security.txt", ".well-known/security.txt",
    # misc
    "login", "register", "upload", "uploads/", "files/", "test", "test.php",
    "debug", "console", "shell.php", "ws", "socket.io/", "health", "status",
]

# Endpoint API trích từ JS bundle
JS_API_RE = re.compile(
    r"""["'`](/?(?:api|v\d|graphql|rest|ajax|services?)[A-Za-z0-9_\-/{}.$:]{2,80})["'`]""")
JS_URL_RE = re.compile(r"""["'`](https?://[A-Za-z0-9._\-]+\.[A-Za-z]{2,}[^"'`\s<>]{0,120})["'`]""")
SECRET_RE = re.compile(
    r"""(?i)\b(api[_-]?key|apikey|secret|token|password|passwd|access[_-]?key|private[_-]?key)\b
        \s*[:=]\s*["']([A-Za-z0-9_\-./+]{8,120})["']""", re.X)


def session():
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept": "*/*"})
    adapter = HTTPAdapter(pool_connections=40, pool_maxsize=40, max_retries=1)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    s.verify = True
    return s


def get(s, url, method="GET", timeout=12, allow_redirects=True, **kw):
    try:
        r = s.request(method, url, timeout=timeout, allow_redirects=allow_redirects, **kw)
        return r
    except requests.exceptions.SSLError:
        try:
            s.verify = False
            import urllib3
            urllib3.disable_warnings()
            return s.request(method, url, timeout=timeout, allow_redirects=allow_redirects, **kw)
        except Exception as e:
            return None
    except Exception:
        return None


def fingerprint(r, base, out):
    h = {k.lower(): v for k, v in r.headers.items()}
    out["headers"] = h
    out["status"] = r.status_code
    out["final_url"] = r.url
    tech = []
    if "server" in h:
        tech.append("server:" + h["server"])
    if "x-powered-by" in h:
        tech.append("x-powered-by:" + h["x-powered-by"])
    for hk in ("x-generator", "x-aspnet-version", "x-drupal-cache", "x-litespeed-cache",
               "cf-ray", "x-vercel-id", "x-amz-cf-id", "x-cache", "via"):
        if hk in h:
            tech.append(hk + ":" + str(h[hk]))
    cookies = r.headers.get("set-cookie", "")
    for sig, name in [("PHPSESSID", "PHP"), ("laravel_session", "Laravel"),
                      ("ci_session", "CodeIgniter"), ("wordpress", "WordPress"),
                      ("wp-", "WordPress"), ("ASP.NET", "ASP.NET"),
                      ("JSESSIONID", "Java"), ("csrftoken", "Django"),
                      ("_shopify", "Shopify"), ("__cf_bm", "Cloudflare")]:
        if sig.lower() in cookies.lower():
            tech.append(name)
    body = r.text[:200000] if r.text else ""
    for sig, name in [("wp-content", "WordPress"), ("wp-includes", "WordPress"),
                      ("/sites/default/files", "Drupal"), ("cdn.shopify.com", "Shopify"),
                      ("__NEXT_DATA__", "Next.js"), ("_nuxt", "Nuxt"),
                      ("ng-version", "Angular"), ("data-reactroot", "React"),
                      ("laravel", "Laravel"), ("csrf-token", "Laravel"),
                      ("haravan", "Haravan"), ("sapo", "Sapo"), ("bizweb", "Bizweb"),
                      ("magento", "Magento"), ("woocommerce", "WooCommerce")]:
        if sig.lower() in body.lower():
            tech.append(name)
    out["tech"] = sorted(set(tech))
    out["title"] = (re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I).group(1).strip()
                    if re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I) else "")
    out["generator"] = (re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
                                  body, re.I).group(1)
                        if re.search(r'<meta[^>]+name=["\']generator["\']', body, re.I) else "")
    # forms / login
    out["has_login_form"] = bool(re.search(r"type=[\"']password[\"']", body, re.I))
    return body


def crawl_js(s, base, body, out):
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body, re.I)
    srcs = [urllib.parse.urljoin(base, u) for u in srcs][:60]
    apis, maps, secrets, bundles = set(), [], [], []
    for u in srcs:
        r = get(s, u)
        if r is None or r.status_code >= 400 or not r.text:
            continue
        bundles.append({"url": u, "size": len(r.text), "status": r.status_code})
        for m in JS_API_RE.findall(r.text):
            apis.add(m.rstrip("/"))
        for m in JS_URL_RE.findall(r.text):
            apis.add(m)
        for m in SECRET_RE.finditer(r.text):
            secrets.append({"file": u, "key": m.group(1), "value": m.group(2)[:8] + "***"})
        if "sourceMappingURL=" in r.text:
            mm = re.findall(r"sourceMappingURL=([^\s*\"']+)", r.text)
            for x in mm[:3]:
                mu = urllib.parse.urljoin(u, x.strip())
                mr = get(s, mu, method="HEAD")
                maps.append({"bundle": u, "map": mu,
                             "status": mr.status_code if mr is not None else "err"})
    out["js_bundles"] = bundles
    out["api_candidates"] = sorted(a for a in apis if len(a) < 200)[:400]
    out["source_maps"] = maps
    out["secrets_in_js"] = secrets[:50]


def scan_paths(s, base, threads=15):
    hits = []

    def one(p):
        url = base.rstrip("/") + "/" + p
        r = get(s, url, method="GET", allow_redirects=False, timeout=10)
        if r is None:
            return None
        code = r.status_code
        ln = len(r.content or b"")
        # coi 200/401/403/500 khác biệt là có gì đó; 404/301 mặc định bỏ (trừ file nhạy cảm)
        interesting = code in (200, 201, 401, 403, 500, 502)
        if code in (301, 302) and r.headers.get("location"):
            interesting = True
        if not interesting:
            return None
        return {"path": p, "url": url, "code": code, "len": ln,
                "ctype": r.headers.get("content-type", ""),
                "loc": r.headers.get("location", "")}

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(one, PATHS):
            if res:
                hits.append(res)
    hits.sort(key=lambda x: (x["code"] != 200, x["path"]))
    return hits


def parse_robots_sitemap(s, base, out):
    r = get(s, base.rstrip("/") + "/robots.txt")
    if r is not None and r.status_code == 200 and "text" in (r.headers.get("content-type") or "text"):
        out["robots"] = r.text[:5000]
        out["robots_disallow"] = re.findall(r"(?i)disallow:\s*(\S+)", r.text)
    r = get(s, base.rstrip("/") + "/sitemap.xml")
    if r is not None and r.status_code == 200:
        out["sitemap_urls"] = re.findall(r"<loc>(.*?)</loc>", r.text)[:200]


def tls_info(base):
    u = urllib.parse.urlparse(base)
    if u.scheme != "https":
        return {}
    host = u.hostname
    port = u.port or 443
    info = {}
    try:
        ctx = ssl.create_default_context()
        with socket_create(host, port, ctx) as ss:
            cert = ss.getpeercert()
            info["subject"] = dict(x[0] for x in cert.get("subject", []))
            info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
            info["not_after"] = cert.get("notAfter")
            info["san"] = [v for k, v in cert.get("subjectAltName", [])]
    except Exception as e:
        info["error"] = str(e)[:200]
    return info


def socket_create(host, port, ctx):
    import socket
    raw = socket.create_connection((host, port), timeout=8)
    return ctx.wrap_socket(raw, server_hostname=host)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="https://shop247vn.com")
    ap.add_argument("--threads", type=int, default=15)
    ap.add_argument("--out", default="recon_result.json")
    ap.add_argument("--no-js", action="store_true", help="bỏ qua crawl JS bundle")
    a = ap.parse_args()

    base = a.base if a.base.startswith("http") else "https://" + a.base
    s = session()
    out = {"base": base}
    print("[*] GET trang chủ ...")
    r = get(s, base)
    if r is None:
        sys.exit("[-] Không kết nối được " + base)
    body = fingerprint(r, base, out)
    print("[+] HTTP", out["status"], "| tech:", ", ".join(out["tech"]) or "?")
    if out["title"]:
        print("[+] Title:", out["title"][:120])

    print("[*] robots.txt / sitemap.xml ...")
    parse_robots_sitemap(s, base, out)
    if out.get("robots_disallow"):
        print("[+] robots Disallow:", out["robots_disallow"][:10])

    if not a.no_js:
        print("[*] Crawl JS bundle, tìm endpoint API + sourcemap + secret ...")
        crawl_js(s, base, body, out)
        print("[+] API candidate:", len(out["api_candidates"]),
              "| sourcemap lộ:", sum(1 for m in out["source_maps"] if m["status"] == 200))

    print("[*] Quét", len(PATHS), "đường dẫn nhạy cảm ...")
    out["path_hits"] = scan_paths(s, base, a.threads)
    print("[+] Hit:", len(out["path_hits"]))
    for h in out["path_hits"][:40]:
        print("    %-6s %-45s %s" % (h["code"], h["path"], h["ctype"][:30]))

    out["tls"] = tls_info(base)

    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print("\n[OK] Lưu:", a.out)


if __name__ == "__main__":
    main()
