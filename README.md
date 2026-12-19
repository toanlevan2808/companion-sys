# Người Bạn Đồng Hành (OGK) — Kiến trúc Hệ thống & Đặc tả Backend/Agent

Hệ thống kiểm soát máy tính cho trẻ theo triết lý **minh bạch & đồng thuận** gồm 3 thành phần chính:

1. **Frontend Web (`React + Vite + TypeScript`)**: Hai giao diện tách biệt rõ luồng kết nối:
   - **App Phụ huynh**: Kết nối **HTTPS + Bearer JWT + WebSocket** tới `OGK-Server` (bắt buộc đăng nhập để vào dashboard).
   - **Máy của Trẻ (Agent)**: Kết nối trực tiếp tới dịch vụ cục bộ qua **HTTP `http://127.0.0.1:<port>`** kèm header **`X-OGK-Local-Token`** (không qua màn hình đăng nhập Phụ huynh).
2. **`OGK-Server` (`Python 3.11+ / FastAPI / SQLAlchemy / SQLite WAL / Uvicorn`)**: Trung tâm điều phối chính sách, ghép đôi thiết bị, đồng bộ heartbeat/batch idempotent và phát lệnh khẩn WebSocket `< 5s`.
3. **`OGK-Agent` (`Windows Service SYSTEM / pywin32 / psutil / SQLite WAL ProgramData`)**: Dịch vụ nền chạy đặc quyền `LocalSystem` trên máy trẻ, lưu bộ nhớ đệm policy tại `%ProgramData%\OGK-Agent\agent_cache.db`, giám sát tiến trình bằng `psutil`, thực thi chính sách **fail-open sau `N = 3` ngày mất mạng**, và mở Local HTTP API chỉ bind `127.0.0.1`.

> 📘 **Tài liệu chi tiết luồng Quản lý Thời gian Sử dụng (7 yêu cầu cốt lõi):** Xem [`README_SCREEN_TIME.md`](./README_SCREEN_TIME.md) để hiểu rõ luồng hoạt động của hạn mức ngày thường/cuối tuần, ma trận lịch tuần 7×48 (`≤5s`), đếm giờ thực loại bỏ idle `>5p`, cảnh báo `10/5/1p` + ân hạn `60s`, chống lùi đồng hồ `-3h`, ngân sách độc lập theo nhóm ứng dụng và cơ chế thưởng giờ theo nhiệm vụ.
>
> 🛡️ **Tài liệu chi tiết luồng Lọc & Kiểm soát Ứng dụng/Website theo Độ tuổi (5 yêu cầu cốt lõi):** Xem [`README_CONTENT_FILTERING.md`](./README_CONTENT_FILTERING.md) để hiểu rõ kiểm soát tiến trình theo tên + **mã băm SHA-256** (chống đổi tên tệp thực thi), cửa sổ giải thích không im lặng, **DNS Proxy cục bộ `127.0.0.1:53`**, bảng phân loại **6 nhóm (276 mục an toàn, xuất ra [`docs/bang-phan-loai-ten-mien.csv`](./docs/bang-phan-loai-ten-mien.csv))** cho trẻ 6–11 tuổi, cưỡng chế **SafeSearch (`CNAME` + `A`)**, và bộ kiểm thử an toàn `50/20` tên miền (tuyệt đối không sử dụng tên miền người lớn).

---

## 0. Chạy nhanh (khuyên dùng)

| Máy | Lệnh | Ghi chú |
|---|---|---|
| **Máy phụ huynh** (Mac/Linux) | `./scripts/start-parent.sh` | Tự tạo chứng chỉ TLS theo IP hiện tại, chạy `OGK-Server` (HTTPS `8443`) + giao diện React (`3000`). Lần đầu mở `https://127.0.0.1:8443/health` để chấp nhận chứng chỉ |
| **Máy của trẻ** (Windows, PowerShell **Administrator**) | `.\scripts\start-child-agent.ps1 -ServerUrl "https://<IP-may-phu-huynh>:8443" -PairCode "<MA-8-KY-TU>" -ChildUiUrl "http://<IP-may-phu-huynh>:3000"` | Lần đầu cần `-PairCode`; các lần sau bỏ đi. Agent tự bật **biểu tượng khay** |
| Máy của trẻ bị mất mạng do agent tắt đột ngột | `powershell -ExecutionPolicy Bypass -File .\scripts\khoi-phuc-mang.ps1` | Đưa DNS IPv4 + IPv6 về tự động, bỏ chính sách DoH của trình duyệt |
| Kiểm thử | `cd backend && pytest -q` | **141 test** |
| Video demo | https://youtu.be/2CZTJC8LLnE | 9 phút 29 giây, quay từng tiêu chí nghiệm thu trên máy thật |

Cài thật dưới dạng Windows Service (không có cửa sổ console): `backend/scripts/install_child_agent_windows.ps1` — tạo token cục bộ + **token quản trị** ngẫu nhiên, ACL thư mục, Service Recovery của SCM và lối tắt `OGK-Tray.lnk` trong thư mục Startup chung để biểu tượng khay tự bật khi trẻ đăng nhập (xem lỗi M).

---

## 1. Sơ đồ kiến trúc tổng thể

```text
+-----------------------------------+          HTTPS + Bearer JWT           +------------------------------------+
|       App Phụ huynh (React)       | <-----------------------------------> |     OGK-Server (FastAPI/Uvicorn)   |
|  - Đăng nhập / JWT                |          WSS /ws (Realtime)           |  - SQLite (WAL mode)               |
|  - Hồ sơ A-G, App, Lọc web, duyệt |   (remote:command, request:created)   |  - Enrollment (8 ký tự / 10 phút)  |
+-----------------------------------+                                       |  - Heartbeat 60s + Policy Version  |
                                                                            |  - Batch Idempotency + Audit Logs  |
                                                                            +-----------------+------------------+
                                                                                              ^
                                              HTTPS Heartbeat (60s) / Batch Sync              |
                                              WSS /ws/agent/{device_id} (<5s ACK)             |
                                                                                              v
+-----------------------------------+    HTTP 127.0.0.1:17890               +------------------------------------+
|     Máy của Trẻ - UI (React)      | <-----------------------------------> |  OGK-Agent (Windows Service SYSTEM)|
|  - Hiển thị giờ còn lại, lý do    |    Header: X-OGK-Local-Token          |  - pywin32 ServiceFramework        |
|  - Nút "Xin thêm giờ"             |    (Loopback-only 127.0.0.1)          |  - SQLite WAL (ProgramData)        |
+-----------------------------------+                                       |  - psutil process monitor          |
                                                                            |  - Fail-open sau OFFLINE_GRACE_DAYS|
                                                                            |  - DNS proxy 127.0.0.1:53 + [::1]:53|
                                                                            +-----------------+------------------+
                                                                                              ^
                                                     HTTP 127.0.0.1:17890 (status + nhịp tim) |
                                                                                              v
                                                                            +------------------------------------+
                                                                            |  OGK Tray (phiên đăng nhập của trẻ)|
                                                                            |  - Biểu tượng khay luôn hiển thị   |
                                                                            |  - LockWorkStation() khi khóa máy  |
                                                                            |  - Cảnh báo 10/5/1p, lý do bị chặn |
                                                                            +------------------------------------+
```

> Vì sao cần **OGK Tray** riêng: Windows Service chạy dưới `SYSTEM` ở *session 0* — không có màn hình, nên không thể hiện biểu tượng, thông báo hay khóa màn hình của trẻ. Tray chạy dưới quyền của chính tài khoản trẻ, nói chuyện với agent qua `127.0.0.1` kèm token (đúng mục 2.1–2.2 của đề). Agent tự bật lại tray nếu bị tắt, và **tự dừng** nếu lúc khởi động không hiển thị được biểu tượng (không có chế độ ẩn).

---

## 2. Chính sách hết hạn ngoại tuyến mặc định (`Fail-Open` sau `N = 3` ngày)

### Cấu hình mặc định
- `OFFLINE_GRACE_DAYS=3` (cấu hình được qua biến môi trường trên cả `OGK-Server` và `OGK-Agent`).
- `OFFLINE_GRACE_MODE=fail_open` (có thể đổi sang `fail_closed` nếu môi trường đặc biệt yêu cầu).

### Hành vi theo dòng thời gian mất kết nối liên tục
1. **Trong `N = 3` ngày đầu (`0 <= elapsed < 3 ngày`)**:
   - Agent tiếp tục **thực thi nghiêm ngặt** bộ nhớ đệm policy trong SQLite WAL (`%ProgramData%\OGK-Agent\agent_cache.db`).
   - Đếm thời lượng dùng máy, kiểm soát app đang chạy qua `psutil`, và đệm mọi sự kiện phát sinh vào bảng `buffered_events` kèm `idempotency_key`.
   - Ngăn chặn hành vi rút dây mạng / tắt Wi-Fi tạm thời trong ngày hoặc cuối tuần để lách giới hạn.
2. **Sau `N = 3` ngày mất kết nối liên tục (`elapsed >= 3 ngày`)**:
   - Agent tự động chuyển sang trạng thái **nới lỏng (`fail_open`)**: `graceExpired = true`, tạm ngừng giới hạn thời gian và không khóa cứng app học tập/làm việc (`serviceStatus = "paused"`, `limitPausedToday = true`).
   - Ghi nhận sự kiện audit `grace_fail_open` (kèm `idempotencyKey`, số ngày ngoại tuyến, thời điểm kích hoạt) vào hàng đợi SQLite WAL để gửi về `OGK-Server` (`GET /api/v1/devices/{deviceId}/audit-logs`) ngay khi có mạng lại.
   - Khi nhận lại được heartbeat thành công từ `OGK-Server`, Agent khôi phục bộ đếm `last_server_contact_at`, tắt `grace_expired`, ghi sự kiện `grace_recovered`, và đẩy toàn bộ log lên server.

### Lý do bảo vệ lựa chọn `Fail-Open sau N = 3 ngày`
1. **An toàn giáo dục & học tập là ưu tiên cao nhất (Tránh khóa cứng thiết bị vĩnh viễn)**: Nếu gia đình đi du lịch, đổi nhà mạng, mất kết nối hoặc `OGK-Server` bảo trì dài ngày mà Agent dùng `fail_closed` vô thời hạn, trẻ có thể bị khóa máy hoàn toàn và không làm được bài tập/thi trực tuyến.
2. **Ngưỡng `3 ngày` cân bằng giữa chống lách luật và trải nghiệm thực tế**: Trẻ khó có thể tắt mạng liên tục 72 giờ chỉ để lách giới hạn một buổi chơi game (trong 72 giờ đó chính sách cục bộ vẫn khóa chặt và ghi log). Ngược lại, 3 ngày đủ dài để phụ huynh nhận biết thiết bị đã offline trên Dashboard và xử lý sự cố mạng nếu có.
3. **Minh bạch tuyệt đối bằng Audit Log**: Dù nới lỏng sau 3 ngày, mọi sự kiện nới lỏng đều được đánh dấu rõ trên giao diện và đồng bộ vào `audit_logs` khi có mạng lại — phù hợp triết lý *"đồng thuận & đối thoại"* thay vì khóa mù quáng.

---

## 3. Đặc tả các vòng đời & giao thức bắt buộc

### A. Ghép đôi thiết bị (Enrollment)
1. **Phụ huynh tạo mã 8 ký tự (hạn 10 phút)** trên Dashboard:
   - `POST /api/v1/enrollment/codes` (`Authorization: Bearer <parent_jwt>`)
   - Trả về: `{ "code": "K9M4P7Q2", "expiresAt": "...", "expiresInSeconds": 600 }`
2. **Agent gửi mã kèm `device_fingerprint`**:
   - `POST /api/v1/enrollment/pair`
   - Body: `{ "code": "K9M4P7Q2", "deviceFingerprint": "...", "deviceName": "PC-Phòng-học", "osVersion": "Windows 11" }`
   - Server kiểm tra: tồn tại (404), chưa dùng (409), chưa quá 10 phút (410). Hợp lệ -> cấp `deviceId`, `accessToken` JWT ngắn hạn (`15 phút`) và `refreshToken` dài hạn (`30 ngày`).
3. **Làm mới token (Refresh Token Rotation)**:
   - `POST /api/v1/enrollment/refresh` với `{ "deviceId": "...", "refreshToken": "..." }`.
   - Token cũ bị thu hồi ngay sau khi cấp cặp token mới (chống replay).

### B. Nhịp tim 60 giây (Heartbeat) & Đồng bộ Policy
- Mỗi `60 giây` (`OGK_HEARTBEAT_INTERVAL_SEC=60`), Agent gọi:
  - `POST /api/v1/agent-sync/heartbeat` (`Authorization: Bearer <agent_access_token>`)
  - Gửi kèm: `deviceId`, `status`, `usedMinutesToday`, `entertainmentRemaining`, `policyVersion`, `offlineBufferedCount`, `graceExpired`, `activeProcesses`.
- Server trả về:
  - `{ "serverTime": "...", "latestPolicyVersion": 5, "policyOutdated": true, "pendingCommands": [...] }`
- Nếu `policyOutdated == true` (lệch `policy_version`), Agent lập tức gọi `GET /api/v1/agent-sync/policy` và cập nhật bộ nhớ đệm SQLite WAL cục bộ (`agent_cache.db`).

### C. Lệnh khẩn qua WebSocket (`< 5s` + ACK)
- Phụ huynh gửi lệnh qua `POST /api/v1/devices/{deviceId}/remote-commands` với `type`:
  - Lệnh khẩn: `lock_now` (khóa ngay), `unlock` (mở khóa), `add_minutes_15` (cộng thêm 15 phút).
  - Lệnh từ UI hiện có: `break_15` (cho nghỉ 15 phút), `pause_today` (tạm dừng giới hạn hôm nay), `lock_now`.
- Server lưu lệnh vào DB, đẩy khung JSON `{"type": "emergency:command", "payload": ...}` ngay qua kênh WebSocket `/ws/agent/{deviceId}` tới Agent (mục tiêu độ trễ `< 5 giây`).
- Agent áp dụng tức thì vào SQLite cache (`locked_by_parent`, `bonusMinutes`, `active_notice_json`), phản hồi `{"type": "command:ack", ...}` về Server và Server đẩy `remote:command`, `command:ack`, `device:snapshot` lên WebSocket `/ws` của App Phụ huynh.

### D. Chế độ ngoại tuyến & Idempotency
- Khi mất mạng, Agent ghi từng sự kiện (`usage_tick`, `app_blocked`, `web_blocked`, `grace_fail_open`, `grace_recovered`) vào bảng SQLite `buffered_events` với `idempotency_key` duy nhất (`UNIQUE`).
- Khi có mạng trở lại, Agent gửi theo lô tới `POST /api/v1/agent-sync/events/batch`.
- `OGK-Server` ràng buộc `UniqueConstraint("device_id", "idempotency_key")` trên bảng `usage_events`: nếu lô bị gửi trùng do rớt mạng giữa chừng, Server bỏ qua khóa trùng (`duplicateCount`), tuyệt đối **không cộng trùng thời gian sử dụng**.

### E. Local HTTP cho Agent UI (`127.0.0.1` + `X-OGK-Local-Token`)
- `OGK-Agent` bind **duy nhất** tới `127.0.0.1:17890` (`OGK_AGENT_HOST=127.0.0.1`), từ chối mọi IP ngoài loopback và kiểm tra header `X-OGK-Local-Token` bằng `hmac.compare_digest`.
- Endpoints khớp 100% với `src/client/httpClient.ts`:
  - `GET /api/v1/agent/status` -> `AgentStatusResponse`
  - `GET /api/v1/agent/state` -> `OgkStateSnapshot`
  - `POST /api/v1/agent/requests` -> lưu cục bộ và chuyển lên `OGK-Server` (hoặc đệm khi mất mạng)
  - `POST /api/v1/agent/notices/{noticeId}/ack` -> xác nhận đóng thông báo từ phụ huynh
  - `POST /api/v1/agent/tray/heartbeat` -> nhịp tim của biểu tượng khay
- **Tách quyền cục bộ**: token cục bộ chỉ đủ để *xem* và *xin*. Các thao tác làm yếu luật (`enforcement/restore`, `agent/wipe`, ghép đôi lại) cần thêm header **`X-OGK-Admin-Token`**; công cụ mô phỏng `demo/simulate` bị tắt trừ khi `OGK_DEMO_MODE=true` (chỉ dùng trong phòng lab).

### F. Bảng ánh xạ chức năng A–G trên giao diện React
| Mã | Chức năng trên React UI | Endpoint Backend (`OGK-Server` / `OGK-Agent`) |
|----|------------------------|-----------------------------------------------|
| A  | Hồ sơ & Độ tuổi        | `PUT /api/v1/devices/{deviceId}/age-profile` |
| B  | Ứng dụng × Khung giờ   | `PATCH /api/v1/devices/{deviceId}/apps/{appId}` |
| C  | Thời gian máy          | `GET /api/v1/devices/{deviceId}/state`, `POST /api/v1/agent-sync/events/batch` |
| D  | Lọc web & SafeSearch   | `PATCH /api/v1/devices/{deviceId}/web-categories/{categoryId}`, `PATCH .../safesearch` |
| E  | Báo cáo tổng hợp       | `GET /api/v1/devices/{deviceId}/state` (`reports`, `weeklyUsage`) |
| F  | Xin – Duyệt            | `POST /api/v1/agent/requests` -> `POST /api/v1/agent-sync/requests` -> `POST /api/v1/devices/{deviceId}/requests/{requestId}` |
| G  | Điều khiển từ xa       | `POST /api/v1/devices/{deviceId}/remote-commands` + WSS `/ws/agent/{deviceId}` & `/ws` |

---

## 4. TypeScript Client & Types tương thích nối trực tiếp vào Frontend

Frontend React hiện có trong `src/types.ts`, `src/client/types.ts`, `src/client/httpClient.ts` và `src/client/wsClient.ts` đã bám sát các schema JSON của backend:

```ts
// Khớp với src/client/types.ts & backend/ogk_shared/schemas.py
export type RemoteCommandType =
  | 'break_15'
  | 'pause_today'
  | 'lock_now'
  | 'unlock'
  | 'add_minutes_15';

export interface AgentStatusResponse {
  childName: string;
  deviceName: string;
  dateLabel: string;
  usedMinutesToday: number;
  dailyLimitMinutes: number;
  remainingMinutesToday: number;
  entertainmentRemaining: number;
  limitPausedToday: boolean;
  profileTier: '6-8' | '9-11' | '12-14';
  profileLabel: string;
  serviceStatus: 'running' | 'paused' | 'locked' | 'offline';
  serviceStatusLabel: string;
  allowedCategories: Array<{
    id: string;
    name: string;
    subtitle: string;
    statusLabel: string;
    statusTone: 'open' | 'warning' | 'closed';
    iconType: 'math' | 'browser' | 'video' | 'game' | 'chat';
  }>;
  blockReasons: Array<{
    kind: 'app' | 'web';
    targetName: string;
    reason: string;
    unlockHint?: string;
  }>;
  apps: AppRule[];
  remoteNotice: RemoteCommandNotice | null;
  syncedAt: string;
  // Metadata mở rộng từ backend (tùy chọn)
  policyVersion?: number;
  offlineGraceDays?: number;
  offlineGraceMode?: 'fail_open' | 'fail_closed';
  graceExpired?: boolean;
  bufferedEventCount?: number;
}

// Kết nối Parent HTTPS + Bearer JWT
// GET  ${serverUrl}/api/v1/devices/${deviceId}/state
// POST ${serverUrl}/api/v1/devices/${deviceId}/remote-commands
// WSS  ${wsUrl}?deviceId=${deviceId} (handshake: { type: 'auth:subscribe', payload: { token, deviceId } })

// Kết nối Agent Local HTTP (không qua login Phụ huynh)
// GET  http://127.0.0.1:${agentPort}/api/v1/agent/status   (header: X-OGK-Local-Token)
// POST http://127.0.0.1:${agentPort}/api/v1/agent/requests (header: X-OGK-Local-Token)
```

---

## 5. Danh sách các file Backend & Tài liệu đã tạo

### Backend Shared & OGK-Server (`/backend/`)
- `backend/requirements.txt` & `backend/pyproject.toml` — Khai báo phụ thuộc Python 3.11+, FastAPI, Uvicorn, SQLAlchemy, PyJWT, psutil, pytest, pywin32 (Windows).
- `backend/.env.example` — Mẫu biến môi trường (`OFFLINE_GRACE_DAYS=3`, `OFFLINE_GRACE_MODE=fail_open`, JWT, Local Token, SQLite WAL).
- `backend/ogk_shared/schemas.py` — Toàn bộ Pydantic v2 schemas khớp Payload JSON với React UI và giao thức đồng bộ.
- `backend/ogk_server/config.py` — Cấu hình `ServerSettings`.
- `backend/ogk_server/database.py` — Kết nối SQLAlchemy + SQLite bật `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;`.
- `backend/ogk_server/models.py` — ORM models (`ParentUser`, `EnrollmentCode`, `Device`, `DeviceRefreshToken`, `DeviceAppRule`, `DeviceWebCategory`, `ChildRequestModel`, `RemoteCommandModel`, `UsageEventModel` với unique constraint `idempotency_key`, `AuditLogModel`).
- `backend/ogk_server/security.py` — Hash mật khẩu Argon2id (dự phòng scrypt), sinh mã ghép đôi 8 ký tự, cấp & xác thực JWT.
- `backend/ogk_server/seed.py` — Khởi tạo dữ liệu mẫu (`phuhuynh@ogk.local`, thiết bị `pc-phong-hoc`) khớp với dữ liệu ban đầu trên React UI.
- `backend/ogk_server/ws_hub.py` — Quản lý WebSocket `/ws` (Parent UI) và `/ws/agent/{device_id}` (đẩy lệnh khẩn `< 5s` + chờ ACK).
- `backend/ogk_server/services.py` — Xử lý snapshot, policy bundle, áp dụng lệnh khẩn, audit log, và `ingest_telemetry_batch` chống trùng `idempotency_key`.
- `backend/ogk_server/main.py` — Ứng dụng FastAPI `OGK-Server` đầy đủ REST + WebSocket.

### OGK-Agent & Windows Service (`/backend/ogk_agent/`)
- `backend/ogk_agent/config.py` — Cấu hình `AgentSettings` (`127.0.0.1`, `ProgramData\OGK-Agent`, `OFFLINE_GRACE_DAYS=3`).
- `backend/ogk_agent/local_store.py` — Bộ nhớ đệm SQLite WAL cục bộ (`agent_state`, `buffered_events`, `local_requests`).
- `backend/ogk_agent/grace_policy.py` — Động cơ đánh giá `fail-open` sau `N = 3` ngày mất mạng + ghi nhận audit event.
- `backend/ogk_agent/process_monitor.py` — Quét tiến trình chạy thật bằng `psutil`, sinh `device_fingerprint`, tạo projection cho Agent UI.
- `backend/ogk_agent/sync_worker.py` — Vòng lặp ghép đôi, làm mới token, heartbeat 60s, tải `/policy` khi lệch version, batch sync idempotent, và lắng nghe WebSocket lệnh khẩn.
- `backend/ogk_agent/local_api.py` — Local HTTP API chỉ bind `127.0.0.1` xác thực `X-OGK-Local-Token`.
- `backend/ogk_agent/windows_service.py` — Dịch vụ Windows `pywin32` chạy dưới tài khoản `SYSTEM` (`OGKAgentService`) và chế độ chạy trực tiếp `run-local` (tự tắt QuickEdit của console; Ctrl+C luôn trả DNS về như cũ).
- `backend/ogk_agent/tray_app.py` — Biểu tượng khay (pystray): khóa máy thật bằng `LockWorkStation`, cảnh báo, giải thích lý do chặn app/web, nút "Xin thêm giờ".
- `backend/ogk_agent/tray_presence.py` — Theo dõi nhịp tim của khay, tự bật lại khay, tự dừng agent nếu không hiển thị được biểu tượng.
- `backend/ogk_agent/dns_proxy.py` — DNS proxy cục bộ (IPv4 `127.0.0.1:53` + IPv6 `[::1]:53`), SafeSearch, chặn DoH, bài đo `50/20`.
- `backend/ogk_agent/system_enforcer.py` — Trỏ DNS **cả IPv4 lẫn IPv6** của card mạng về proxy, tắt DoH trên trình duyệt, khôi phục khi dừng.

### Kiểm thử tự động (`/backend/tests/`)
- `backend/tests/conftest.py` — Fixture SQLite WAL tách biệt cho Server & Agent.
- `backend/tests/test_enrollment.py` — Test mã ghép đôi 8 ký tự hợp lệ, hết hạn sau 10 phút (`410`), dùng lại bị chặn (`409`), và xoay vòng `refresh_token`.
- `backend/tests/test_heartbeat_and_policy.py` — Test heartbeat 60s phát hiện lệch `policy_version`, tự gọi `GET /policy` và cập nhật SQLite WAL cache.
- `backend/tests/test_websocket_commands.py` — Test lệnh khẩn `lock_now`, `unlock`, `add_minutes_15` qua WebSocket live `< 5s` kèm ACK và đẩy sự kiện về Parent UI.
- `backend/tests/test_offline_idempotency_and_grace.py` — Test đệm sự kiện offline, batch sync trùng `idempotency_key` không cộng đúp, và cơ chế `fail-open` sau `N = 3` ngày + đồng bộ audit log khi có mạng lại.
- `backend/tests/test_local_agent_api.py` — Test `127.0.0.1` + `X-OGK-Local-Token` (`401` khi thiếu/sai token, `200` khi hợp lệ) và lưu yêu cầu xin thêm giờ khi offline.
- `backend/tests/test_local_privilege_separation.py` — Trẻ không tự mở khóa / xóa dữ liệu / ghép đôi lại được nếu thiếu token quản trị.
- `backend/tests/test_tray.py` — Biểu tượng khay: khóa thật, cảnh báo 10/5/1p, giải thích chặn web/app, tự bật lại, tự dừng khi không có biểu tượng.
- `backend/tests/test_ipv6_and_hygiene.py` — DNS qua IPv6, dịch vụ hệ thống không bị chặn, không có SDK bên thứ ba, Service Recovery.
- `backend/tests/test_robustness_real_world.py` — Các lỗi phát hiện khi kiểm thử thật: Ctrl+C, QuickEdit, lưu cấu hình sau F5.
- `backend/tests/test_daily_rollover.py` — Server tự đặt lại bộ đếm khi sang ngày mới (không mang 120/120 phút của hôm qua sang hôm nay).
- `backend/tests/test_child_ui_cors.py` — Trang của con mở từ máy phụ huynh vẫn gọi được agent cục bộ; trang lạ vẫn bị từ chối.
- `backend/tests/test_locked_screen_not_counted.py` — Màn hình khóa thì không trừ quota.
- `backend/tests/test_windows_service_bootstrap.py` — Dịch vụ Windows tìm thấy code khi chạy từ System32, có nhật ký lỗi; script cài kiểm tra dịch vụ chạy thật.
- `backend/tests/test_service_user_idle.py` — Chế độ Service dùng số giây chưa thao tác do biểu tượng khay báo về.
- `backend/tests/test_child_ui_launch_link.py` — Biểu tượng khay mở trang của con kèm token cấp trẻ, không cần nhập tay.
- `backend/tests/test_reset_clears_bonus.py` — "Đặt lại thời gian đã dùng hôm nay" bỏ cả phút cộng thêm, để hạn mức mới đúng như phụ huynh đặt.
- `backend/tests/test_late_usage_events.py` — Sự kiện cộng giờ đến muộn (trước lần "Đặt lại") không làm máy nhảy sang hết giờ; một tên miền bị chặn liên tục chỉ ghi 1 sự kiện mỗi phút.
- `backend/tests/test_locked_screen_not_counted.py` (bổ sung) — Khi máy khóa, kiểm tra khóa máy thắng số liệu khay báo, để thời gian khóa không bị trừ ở chế độ Windows Service.
- Các bộ còn lại: `test_app_and_dns_filtering.py`, `test_screen_time_management.py`, `test_security_privacy_audit.py`, `test_safety_invariants.py`, `test_parent_auth.py`, `test_profile_consent_and_reports.py`, `test_agent_runtime_startup.py`, `test_dev_cert.py`.

---

## 6. Hướng dẫn chạy Dev, Windows Service (`pywin32`) & Kiểm thử

### A. Chạy Frontend React (cổng `3000`)
```bash
npm install
npm run dev
```

### B. Cài đặt môi trường Python 3.11+ & Chạy `OGK-Server` (Dev)
```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env

# Khởi chạy OGK-Server (FastAPI + Uvicorn) — HTTPS bắt buộc
uvicorn ogk_server.main:app --host 0.0.0.0 --port 8443 --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem
```
*(Đơn giản nhất là dùng `./scripts/start-parent.sh` ở mục 0: script tự tạo lại chứng chỉ khi IP máy thay đổi.)*

### C. Chạy `OGK-Agent` trên máy dev (cục bộ `127.0.0.1:17890`)
```bash
cd backend
# Đặt OGK_LOCAL_TOKEN khớp với token nhập trong giao diện "Máy của Trẻ (Agent)" (PowerShell)
$env:OGK_LOCAL_TOKEN = "your-local-agent-token"
python -m ogk_agent.windows_service run-local
# Đơn giản hơn: .\scripts\start-child-agent.ps1 (mục 0)
```

### D. Cài đặt & chạy Windows Service dưới quyền `SYSTEM` (`pywin32`)
Chạy **Command Prompt / PowerShell với quyền Administrator** trên Windows 10/11:
```powershell
cd C:\path\to\repo\backend
.venv\Scripts\activate

# 1. Cài đặt service với chế độ khởi động tự động (chạy mặc định dưới LocalSystem / NT AUTHORITY\SYSTEM)
python -m ogk_agent.windows_service --startup auto install

# 2. Khởi động dịch vụ
python -m ogk_agent.windows_service start

# Kiểm tra trạng thái / dừng / gỡ bỏ khi cần:
sc query OGKAgentService
python -m ogk_agent.windows_service stop
python -m ogk_agent.windows_service remove
```

### E. Chạy bộ kiểm thử `pytest` cho toàn bộ vòng đời
```bash
cd backend
pytest -v
```
Chạy riêng từng nhóm kịch bản:
```bash
# 1. Enrollment hợp lệ / hết hạn 10 phút / refresh token
pytest -v tests/test_enrollment.py

# 2. Heartbeat 60s & phát hiện lệch policy_version
pytest -v tests/test_heartbeat_and_policy.py

# 3. Lệnh khẩn WebSocket < 5s (lock_now, unlock, add_minutes_15) + ACK
pytest -v tests/test_websocket_commands.py

# 4. Batch sync trùng idempotency_key & Fail-open sau N = 3 ngày
pytest -v tests/test_offline_idempotency_and_grace.py

# 5. Local HTTP 127.0.0.1 + X-OGK-Local-Token cho Agent UI
pytest -v tests/test_local_agent_api.py
```

---

## 7. Ghi nhận hoạt động, Mô hình `1:n:m`, Bảo mật & Quyền riêng tư (`PRIVACY.md`)

### A. Lược đồ 7 trường tối giản & Đồng bộ Phụ huynh ↔ Trẻ
- **Lược đồ sự kiện duy nhất**: `{ ts, device_id, child_id, type, subject, duration_sec, policy_id }` với `type ∈ { app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted }`.
- Trường `subject` được chuẩn hóa về **tên ứng dụng** hoặc **tên miền gốc cấp hai (`eTLD+1`)** — tuyệt đối không lưu URL đầy đủ, path hay query string.
- **Đồng bộ 2 phía**:
  - Tab **Báo cáo** trên App Phụ huynh và khu vực **“Hôm nay em đã dùng gì”** trên máy Trẻ đọc cùng một nguồn tổng hợp: thời lượng theo ngày & tuần, Top 10 ứng dụng, Top 10 tên miền, số lần bị chặn, và danh sách yêu cầu của trẻ.
  - Dữ liệu lưu trữ tối đa **90 ngày** (`OGK_RETENTION_DAYS=90`) với tác vụ tự động dọn dẹp trên cả Server và Agent; nút **“Xóa toàn bộ dữ liệu của con tôi”** (`DELETE /api/v1/children/{child_id}/data`) xóa sạch dữ liệu trên Server và gửi ngay lệnh khẩn `wipe_child_data` để Agent xóa bộ đệm cục bộ.

### B. Mô hình `1 phụ huynh : n trẻ : m thiết bị`, SLA đồng bộ & Toàn vẹn HMAC
- Hỗ trợ tạo/chuyển nhiều hồ sơ trẻ (`/api/v1/children`) và ghép đôi nhiều thiết bị trên từng trẻ, kèm nút gỡ & thu hồi thiết bị tức thì (`DELETE /api/v1/devices/{device_id}` + `revoked_devices`).
- **Cam kết đồng bộ**:
  - Thay đổi chính sách trên Dashboard có hiệu lực trên máy trẻ qua `AgentSyncWorker` / WebSocket trong vòng **≤ 60 giây**.
  - Lệnh khẩn (`lock_now`, `unlock`, `add_minutes_15`, `pause_today`, `wipe_child_data`) được đẩy qua WebSocket trong vòng **< 5 giây** kèm ACK.
- **Chống giả mạo chính sách**: Mỗi bản chính sách mang `policyVersion` tăng đơn điệu và chữ ký **HMAC-SHA256 (`policySignature`)**; Agent kiểm chứng chữ ký trước khi lưu hoặc áp dụng và từ chối mọi gói chính sách bị sửa đổi.
- **Nhật ký kiểm toán đầy đủ**: Mọi thay đổi đều ghi nhận `actor`, `createdAt`, `actorIp`, `oldValue`, `newValue` — trẻ được quyền xem minh bạch toàn bộ nhật ký này.

### C. Ma trận bảo mật 8 lớp & Cam kết Anti-Stalkerware
Xem chi tiết từng trường dữ liệu tại [`PRIVACY.md`](./PRIVACY.md) và script triển khai đặc quyền Windows tại [`backend/scripts/install_child_agent_windows.ps1`](./backend/scripts/install_child_agent_windows.ps1):
1. **Xác thực phụ huynh**: Hash mật khẩu Argon2id / scrypt (`passlib`), tối thiểu 10 ký tự, khóa tạm 15 phút sau 5 lần sai, giới hạn tần suất theo IP, hỗ trợ TOTP 2FA.
2. **Phiên làm việc**: Cookie `HttpOnly`, `Secure`, `SameSite=Lax` (hạn 12 giờ), hủy phiên phía máy chủ khi đăng xuất (`POST /api/v1/auth/logout`), chống CSRF (`X-CSRF-Token` + `Origin`/`Host`).
3. **Kênh truyền**: TLS 1.2+ bắt buộc; Agent ghim chứng chỉ/SPKI SHA-256 (`OGK_SERVER_CERT_SHA256`) và từ chối nếu không khớp.
4. **Định danh thiết bị**: Access token 15 phút + refresh token xoay vòng gắn `device_id` + danh sách thu hồi `revoked_devices`.
5. **Dữ liệu lưu trữ**: Mã hóa trường nhạy cảm bằng AES-256-GCM (kèm DPAPI trên Windows), băm SHA-256 bí mật thiết bị, không hardcode khóa.
6. **Phân quyền RBAC**: 3 vai trò `parent`, `child-view`, `admin`; kiểm tra quyền sở hữu ngay tại tầng truy vấn DB chống IDOR.
7. **Đặc quyền cục bộ**: Tài khoản trẻ không nằm trong `Administrators`; ACL thư mục Agent chỉ cho `SYSTEM` và `Administrators` ghi.
8. **Chống lạm dụng**: Không có chế độ ẩn — biểu tượng khay `OGK Tray` luôn hiển thị, không có nút "Thoát"; nếu lúc khởi động không hiển thị được biểu tượng (`OGK_REQUIRE_VISIBLE_INDICATOR=true`), Agent tự dừng dịch vụ. Trẻ tắt biểu tượng thì agent bật lại sau vài giây.

---

## 8. Kiểm thử thực tế trên Windows

Ngoài 141 test tự động, hệ thống đã chạy thật trên 1 máy Mac (phụ huynh) + 1 máy Windows 11 (trẻ). Kết quả đo và ảnh chụp nằm trong báo cáo đồ án và video demo https://youtu.be/2CZTJC8LLnE. Các lỗi **chỉ lộ ra khi chạy thật** và đã được sửa:

| Lỗi phát hiện | Cách sửa |
|---|---|
| Danh sách cho phép quên tên miền hệ thống của Windows → Windows bị chặn dịch vụ của chính nó, trẻ bị dội thông báo | Danh sách `SYSTEM_SERVICE_DOMAINS`; chỉ báo khi trẻ thật sự mở trang |
| Click chuột vào cửa sổ agent (QuickEdit) làm agent treo → mất mạng, ngừng khóa máy | Agent tự tắt QuickEdit khi khởi động |
| Bấm Ctrl+C nhiều lần cắt ngang bước trả DNS → máy mất mạng | Bỏ qua Ctrl+C khi đang dọn dẹp; lệnh trả DNS chạy ở nhóm tiến trình riêng; script `khoi-phuc-mang.ps1` |
| Một lần chỉnh đồng hồ bị đếm thành hàng chục cảnh báo | Ghi nhớ độ lệch đồng hồ, mỗi lần chỉnh chỉ đếm 1 lần |
| Script demo tắt kiểm tra TLS, không ghim chứng chỉ (mỗi lần đổi mạng chứng chỉ tự ký đổi khóa) | Giữ khóa riêng khi cấp lại chứng chỉ → mã ghim SPKI ổn định; `start-parent.sh` in mã ghim, `start-child-agent.ps1 -ServerPin` ghi nhớ; ghim sai → agent từ chối server, vẫn giữ luật đã lưu |
| Bố mẹ "Cho phép" Mạng xã hội nhưng Zalo chỉ nhận chữ, không tải ảnh (tên miền phụ `zdn.vn`, `zadn.vn` ở nhóm "Chưa phân loại"); tương tự video YouTube (`googlevideo.com`) | Thêm tên miền CDN của Zalo, Facebook, Instagram, TikTok, YouTube, Netflix, Spotify… vào cùng nhóm với ứng dụng chính |
| Sáng hôm sau bật máy, trẻ bị khóa liên tục vì máy vẫn báo đã dùng 120/120 phút của hôm qua: agent tự qua ngày nhưng server không, rồi agent lấy số lớn hơn của server | Server tự đặt lại bộ đếm trong ngày (số phút, cộng giờ, tạm dừng) khi sang ngày mới, ở mọi chỗ gửi số liệu cho agent và phụ huynh (`roll_over_device_day`) |
| Chạy 2 máy: trang của con (mở từ máy phụ huynh `http://192.168.1.12:3000`) luôn báo "Chưa kết nối được tới OGK-Agent" vì API cục bộ của agent chỉ cho trang `localhost` gọi (CORS) | Agent cho phép thêm đúng nguồn `OGK_CHILD_UI_URL`, trả lời đồng ý cho yêu cầu "truy cập mạng cục bộ" của Chrome; token cục bộ vẫn bắt buộc |
| Khóa máy (Win+L) 3 phút mà quota vẫn bị trừ đủ 3 phút: agent chỉ dừng đếm khi không đụng chuột/phím quá 5 phút, không biết màn hình đang khóa | Nhận biết màn hình khóa (tiến trình `LogonUI.exe`) và dừng đếm ngay |
| Cài dạng Windows Service: Windows báo "service did not respond in a timely fashion", dịch vụ không chạy mà script vẫn báo thành công | Dịch vụ tự thêm thư mục `backend` vào đường dẫn và đọc đúng `.env`; ghi nhật ký `ProgramData\OGK-Agent\service.log`, lỗi thì tự dừng để Windows khởi động lại; script cài đặt kiểm tra dịch vụ chạy thật; chép `python3XX.dll` cạnh `pythonservice.exe` vì tài khoản SYSTEM không thấy thư mục cài Python của người dùng (sự kiện 7009) |
| Đăng nhập tài khoản thường của trẻ thì không có biểu tượng khay: Python được cài riêng trong thư mục của tài khoản phụ huynh, tài khoản trẻ bị "Access is denied" | Script cài đặt cấp quyền đọc/chạy thư mục Python cho nhóm Users (khuyên cài Python "for all users") |
| Trẻ đăng nhập mà biểu tượng khay không tự bật: tác vụ OGK-Tray (đăng ký cho nhóm Users) bị Windows từ chối, mã 0x800710E0 | Chỉ dùng lối tắt biểu tượng trong thư mục Startup chung của mọi tài khoản (chỉ admin sửa được); bỏ tác vụ cũ để không có 2 biểu tượng |
| Chế độ Service không nhận luật mới từ phụ huynh (không heartbeat, không báo lỗi): file `.env` của dịch vụ bật kiểm tra chứng chỉ theo CA, mà server phòng lab dùng chứng chỉ tự ký | Khi có mã ghim thì xác minh bằng mã ghim SPKI (chặt hơn CA); lỗi heartbeat được ghi rõ vào nhật ký |
| Chế độ Service không bao giờ trừ quota (dùng máy liên tục 2 phút vẫn còn 7200 giây): dịch vụ chạy ở session 0, không thấy chuột/phím của trẻ | Biểu tượng khay (chạy trong phiên của trẻ) đo số giây chưa thao tác và trạng thái khóa màn hình, báo về agent mỗi 5 giây |
| Dừng dịch vụ (`Stop-Service`) xong DNS của Windows vẫn là 127.0.0.1 → máy mất mạng | Dịch vụ trả DNS về như cũ ngay trong bước dừng, trước khi báo "đã dừng" |
| Trẻ bấm "Hôm nay em đã dùng gì" trên biểu tượng khay, trình duyệt mới mở trang nhưng báo "Chưa kết nối (HTTP 401)" vì chưa có token cục bộ | Biểu tượng khay mở trang kèm token cấp trẻ trong phần `#` của địa chỉ (không gửi lên server); trang tự lưu token, tự vào chế độ "Máy của Trẻ" và xóa token khỏi thanh địa chỉ |
| Mở facebook.com thì góc màn hình hiện nhiều thông báo chặn với tên miền phụ khó hiểu (`fbcdn.net`, `facebook.net`…) | Gộp các lần chặn cùng nhóm thành một thông báo mang tên trang chính trẻ vừa mở, kèm "và N tên miền liên quan"; mỗi nhóm tối đa 1 thông báo/phút |
| Phụ huynh bấm "Khóa ngay" nhưng máy không khóa vì hôm đó đang "Tạm dừng giới hạn" | Lệnh khóa khẩn của phụ huynh luôn được thực hiện; tạm dừng chỉ bỏ khóa theo hạn mức/lịch |
| Đã duyệt xin thêm giờ, sau đó phụ huynh đặt hạn mức 11 phút và tích "Đặt lại thời gian đã dùng hôm nay" nhưng trang của con hiện tổng 56 phút (11 + phút cộng thêm cũ) | "Đặt lại…" bỏ luôn số phút cộng thêm của hôm nay; không tích thì phút cộng thêm vẫn giữ |
| Quay cảnh hạn mức 11 phút: mới dùng khoảng 2 phút thì máy nhảy thẳng sang "hết giờ, còn 60 giây ân hạn". Một chương trình nền hỏi liên tục một tên miền bị chặn → ~100 sự kiện chặn/phút, bằng đúng số sự kiện agent gửi mỗi heartbeat → hàng đợi kẹt, sự kiện "đã dùng thêm 1 phút" của lần trước tới server sau khi phụ huynh đặt lại về 0 → server cộng vào, máy con lấy số lớn hơn | Server bỏ qua sự kiện cộng giờ xảy ra trước lần "Đặt lại" gần nhất hoặc thuộc ngày khác (`is_stale_usage_event`); agent chỉ ghi 1 sự kiện chặn cho mỗi tên miền mỗi phút và gửi tới 10 lô mỗi heartbeat để hàng đợi tồn đọng hết dần |
| Chạy dạng Windows Service: khóa máy (Start → Lock) 1 phút vẫn bị trừ gần hết (94 giây trôi qua, trừ 87 giây). Nhật ký từng 5 giây cho thấy LogonUI đang chạy (`khoa=1`) nhưng khay vẫn báo "mới thao tác 4–53 giây", và con số của khay được ưu tiên hơn bước kiểm tra khóa máy | Kiểm tra khóa máy (LogonUI) đứng trước số liệu khay báo; khay nhận biết khóa máy bằng `SwitchDesktop` (trên Windows 11, `OpenInputDesktop` vẫn thành công khi máy khóa) |

