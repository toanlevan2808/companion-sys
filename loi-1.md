# Bằng chứng kiểm thử — Lỗi 1: trẻ tự gỡ luật qua Local API

Ngày kiểm thử: 09/12/2026 · Máy: MacBook (server + agent chạy cục bộ)
Agent chạy với: OGK_DEMO_MODE=false, OGK_ADMIN_TOKEN để trống

## Trước khi sửa (code gốc)
- Màn hình trẻ hiện khung "Mô phỏng nhanh kịch bản kiểm thử"; bấm "Còn 10p" là tự mở khóa, không cần bố mẹ duyệt.
- pytest trên code gốc: các lệnh demo/simulate, enforcement/restore, wipe đều trả **200 (thành công)** với token của trẻ.

## Sau khi sửa

### 1. Trẻ thử tự cộng giờ
```
$ curl -s -X POST http://127.0.0.1:17890/api/v1/agent/demo/simulate \
    -H "X-OGK-Local-Token: token-may-tre-bi-mat" -H "Content-Type: application/json" \
    -d '{"action":"set_remaining_seconds","value":7200}'
{"detail":"Công cụ mô phỏng đã bị tắt (OGK_DEMO_MODE=false). Chỉ bật trong phòng lab, không bật trên máy thật của trẻ."}
```
→ Bị từ chối (403).

### 2. Trẻ thử tắt lọc web
```
$ curl -s -X POST http://127.0.0.1:17890/api/v1/agent/enforcement/restore \
    -H "X-OGK-Local-Token: token-may-tre-bi-mat"
{"detail":"Thao tác này chỉ dành cho phụ huynh/quản trị viên (cần header X-OGK-Admin-Token hợp lệ)."}
```
→ Bị từ chối (403).

### 3. Trẻ xem trạng thái (thao tác được phép)
```
$ curl -s http://127.0.0.1:17890/api/v1/agent/status -H "X-OGK-Local-Token: token-may-tre-bi-mat" | grep -o '"demoMode":[a-z]*'
"demoMode":false
```
→ Vẫn hoạt động bình thường.

### 4. Giao diện
Khung "Mô phỏng nhanh kịch bản kiểm thử" không còn hiện trên màn hình của trẻ.

### 5. Kiểm thử tự động
`pytest tests/test_local_privilege_separation.py -v` → 7 passed.