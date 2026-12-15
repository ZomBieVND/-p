#!/usr/bin/env bash
# run_all.sh - chạy tuần tự recon -> admin -> xem kế hoạch test tiền
# Dùng: ./run_all.sh https://shop247vn.com
set -u
BASE="${1:-https://shop247vn.com}"
OUT="recon_result.json"
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1

echo "==================== 1) RECON ===================="
python3 recon.py --base "$BASE" --out "$OUT" || echo "[!] recon lỗi"

echo
echo "==================== 2) ADMIN ===================="
python3 admin_hunt.py --base "$BASE" --subs --paths || echo "[!] admin_hunt lỗi"

echo
echo "==================== 3) KẾ HOẠCH TEST TIỀN (dry-run) ===================="
python3 money_test.py --base "$BASE" || echo "[!] money_test lỗi"

echo
echo "==================== XONG ===================="
echo "Đọc $OUT rồi chạy test thật:"
echo "  python3 money_test.py --base $BASE --yes --cookie \"<cookie acc test>\" --product <id>"
