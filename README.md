# Bộ công cụ kiểm thử shop247vn.com

Dùng cho shop **bạn sở hữu hoặc đã được uỷ quyền kiểm thử bằng văn bản**.
Chạy trên máy/VPS của bạn. Cần Python 3.8+ và `requests`.

```bash
pip install requests
```

## Thứ tự chạy

### 1. Recon trước (bắt buộc, đừng nhảy cóc)

```bash
python3 recon.py --base https://shop247vn.com --out recon_result.json
```

Cho ra: tech stack, header, cookie framework, robots.txt, sitemap,
~120 đường dẫn nhạy cảm (.env, .git, backup.sql, /api/admin...),
danh sách endpoint API trích từ JS bundle, sourcemap còn public, secret lộ trong JS.

Mở `recon_result.json` xem 3 mục quan trọng nhất:
- `path_hits` — cái gì trả 200/401/403
- `api_candidates` — danh sách API thật của site
- `source_maps` — nếu status 200 là còn nguyên code frontend, tải về đọc

### 2. Tìm panel admin

```bash
python3 admin_hunt.py --base https://shop247vn.com --subs --paths
python3 admin_hunt.py --base https://shop247vn.com --login /api/login --user admin
```

- `--subs` lấy subdomain qua crt.sh (admin., cms., dev., staging. hay quên mật khẩu)
- `--paths` dò ~45 đường dẫn admin
- `--login` so sánh response giữa user có/không tồn tại → lộ user enumeration

Có token ở đâu đó thì:

```bash
python3 admin_hunt.py --jwt "eyJhbGciOiJIUzI1NiIs..."
```

Nó decode payload, thử `alg:none`, và brute secret yếu bằng wordlist ~50 từ
(secret kiểu `shop247vn`, `laravel_key`, `secret` là dính ngay).

### 3. Test logic tiền

Xem trước (không gửi request):

```bash
python3 money_test.py --base https://shop247vn.com
```

Chạy thật, cần cookie đăng nhập một tài khoản test:

```bash
python3 money_test.py --base https://shop247vn.com --yes \
  --cookie "PHPSESSID=abc; laravel_session=xyz" \
  --product 123 --qty 1
```

Chia 5 nhóm, chạy riêng bằng `--only ep|price|idor|callback|wallet`:

| nhóm | test gì | dấu hiệu dính |
|---|---|---|
| `ep` | endpoint giỏ/đơn/ví/callback có sống | 200/401 khác 404 |
| `price` | gửi `price=1`, `price=0`, `price=-1000`, `qty=-5`, `price=1e308` | 200 + trả `order_id` → server tin giá client |
| `idor` | đọc `/api/orders/1..15`, `/api/user/1..15` | 200 + JSON có dữ liệu người khác |
| `callback` | POST `ipn`/`webhook` với `status=success` không chữ ký | 200 → cộng tiền khống |
| `wallet` | `/api/wallet/add` với `amount=999999` | 200 → ví nhận tiền từ client |

**Test `price` là quan trọng nhất.** Shop VN rất hay tính tiền ở client rồi mới gửi
`total` lên. Nếu sửa `total=500000` thành `total=1000` mà đơn vẫn tạo được → đó là lỗi thật,
chụp ảnh đơn hàng + request/response làm bằng chứng.

## Quy tắc khi test

- Luôn dùng **1 tài khoản test riêng**, không dùng acc thật của khách.
- Test IDOR: chuẩn bị **2 account** (A và B). Lấy token A đọc đơn của B mới chứng minh được.
- Test tiền: tạo đơn giá 1đ rồi **huỷ, không thanh toán, không nhận hàng**.
- Ghi lại mọi thứ: `curl -v` hoặc Burp → lưu request + response + timestamp.
- Đừng chạy `--yes` vào giờ cao điểm, dễ bị WAF chặn và ảnh hưởng khách thật.

## Cái gì thường ăn được ở shop kiểu này

**Ăn cao:**
- `total`/`price` client-side trust → đơn 500k thành 1k
- Callback thanh toán không verify chữ ký HMAC
- `/api/wallet/add` nhận amount từ client
- IDOR đọc đơn người khác (lộ tên/SĐT/địa chỉ khách)
- JWT `alg:none` hoặc secret yếu → tự phong admin
- `.env` / `backup.sql` còn public → có luôn DB + mật khẩu admin

**Ăn trung bình:**
- Coupon/promo apply nhiều lần, không giới hạn
- Số lượng âm trong giỏ làm tổng đơn âm
- Race condition: bấm "dùng mã" 2 request cùng lúc

**Gần như không ăn:**
- Sửa số dư ví khi server giữ balance riêng và đối soát
- Cổng thanh toán thật (Momo/VNPay) — chữ ký ở phía họ, không giả được
- SQLi trên site có ORM chuẩn — vẫn thử nhưng đừng kỳ vọng

## Lưu ý pháp lý

Chỉ chạy trên hệ thống bạn có quyền. Với shop247vn.com mà không phải của bạn thì
đây là truy cập trái phép — rủi ro pháp lý nằm ở người chạy script, không phải ở script.
