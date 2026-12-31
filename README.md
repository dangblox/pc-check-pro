# 🛡️ PC Check Pro v2.6.0 — Tournament Edition (Open Source)

**PC Check Pro** là phần mềm mã nguồn mở viết bằng **Rust (`eframe`/`egui` + Win32/NT API)** dành cho giải đấu và cộng đồng game thủ để kiểm tra minh bạch hệ thống thời gian thực trên Windows — **siêu nhẹ (~2.42 MB), 0% quét ổ cứng gây tụt FPS, chống giả dạng app legit, tích hợp Roblox Active Guard, bắt Macro 9 lớp, chống chỉnh sửa/bypass và khóa gửi Bằng Chứng Phiên về Discord Webhook.**

---

## 📦 Tải về & Xác thực Bản Gốc

1. **Tải trực tiếp `PC-Check-Pro.exe` (v2.6.0):**  
   https://github.com/dangblox/pc-check-pro/releases/download/v2.6.0/PC-Check-Pro.exe
2. **Trang phát hành (Releases):**  
   https://github.com/dangblox/pc-check-pro/releases/latest
3. **Xác thực Build gốc (dành cho Trọng tài đối chiếu trên Discord):**
   - **Build SHA-256 (16 ký tự hiện trên app & mọi tin Discord):** `7D6BF625738AEA11`
   - **SHA-256 đầy đủ:** `7D6BF625738AEA11C7415BB93FBC969CE5008454B80CA17871569CCA7689099D`
4. Nhấp đúp `PC-Check-Pro.exe` → chọn **Yes** (Admin UAC) → nhập **Tên người chơi** và dán **Link Discord Webhook giải đấu** để bắt đầu giám sát.

---

## ✨ Tính năng nổi bật (v2.6.0 Tournament Edition)

### 1. Cổng Xác Thực Giải Đấu & Khóa Báo Cáo Discord
- **Bắt buộc nhập Tên người chơi & Link Discord Webhook sống** (xác thực trực tiếp tới Discord) mới mở khóa vào giao diện giám sát.
- **Khóa chống tắt cảnh báo:** không cho xóa Webhook, không cho xóa tên, không cho xóa nhật ký gửi và không thể tắt lẻ thông báo (kể cả khi sửa tay `config.json`).
- **Tự động chốt Bằng Chứng Phiên mỗi 3 phút** kèm `PROOF-XXXX-XXXX-XXXX`, `Build SHA-256`, `HWID`, Uptime, Risk Score hiện tại & Đỉnh phiên (Peak) và trạng thái mở/đóng PC Check Pro.

### 2. Roblox Active Guard (Chạy Song Song — Không Tiêm Vào Game)
- Tự động kích hoạt khi phát hiện `RobloxPlayerBeta.exe` (an toàn tuyệt đối với Hyperion vì không tiêm bất kỳ mã nào vào Roblox).
- Theo dõi danh sách DLL gốc của Roblox để bắt **DLL tiêm lạ thời gian thực**, tự động chặn & đóng ngay tiến trình ngoài mở quyền ghi/can thiệp RAM (`VM_WRITE` / `VM_OPERATION` / `CREATE_THREAD`) hoặc chạy **Lua Executor / DLL Injector**.
- Tương thích sạch hoàn toàn với bộ gõ tiếng Việt (`EVKey`, `UniKeyNT`), `RobloxCrashHandler`, Discord, OBS, NVIDIA.

### 3. Phát Hiện Macro & Tổ Hợp Phím Thông Minh 9 Lớp (Raw Input • Không Cần Focus)
- Bắt ngay khi phím/chuột được tung ra ở bất kỳ cửa sổ/game nào qua **Windows Raw Input (`RIDEV_INPUTSINK`)** — **không dùng `SetWindowsHookEx`** và không lưu văn bản/mật khẩu.
- Bắt tức thì **`SendInput` / AHK / Python (`hDevice == NULL`)**, vượt tốc độ con người, nhịp đều máy móc (StdDev/MAD/Shannon Entropy), xung giữ phím siêu ngắn (`≤ 12–14ms`), **khoảng nghỉ `Sleep(X)` cố định** (phá macro random thời gian giữ), **nhịp luân phiên 2 pha**, **spam kéo dài không suy giảm mỏi tay**, **click lặp tọa độ `(x, y)`** và **nhịp tổ hợp Combo đa phím** (có lọc sạch bộ gõ tiếng Việt `EVKey`/`UniKey`).

### 4. Quét Cực Sâu & Chống Cheat Giả Dạng App Legit (0% Quét Ổ Đĩa)
- **Đọc CommandLine từ Kernel (`NtQueryInformationProcess`)**: lật tẩy script cheat chạy dưới `pythonw.exe`, `powershell.exe`, `rundll32.exe`, `node.exe`, `AutoHotkey`.
- **Chống đổi tên, nhái thông tin & Soi Icon/Logo**: đối chiếu `OriginalFilename`, `ProductName`, `CompanyName`, **Debug PDB**, **Nhà phát hành chữ ký số Authenticode** và bóc tách toàn bộ Icon `.ico` / Logo `.png`/`.bmp`.
- **Chống Cheat mua chứng chỉ ký số thật (OV/EV Cert công ty ma)**: cảnh báo mạnh khi app ký số từ hãng lạ mang mã Sửa RAM / Tiêm Code / Chống quay màn hình hoặc chạy di động từ `Temp`/`Downloads`/`Desktop`.
- **Chống DLL Side-Loading / Hijacking**: quét 25 Proxy DLL hệ thống (`version.dll`, `dinput8.dll`, `dxgi.dll`, `d3d11.dll`, `winmm.dll`, `dbghelp.dll`...) chưa ký số nạp ngoài `System32` và các module hack/macro nạp sống trong RAM (`interception`, `minhook`, `autohotkey.dll`, `solara`, `kmnet`, `pydirectinput`, `pymem`...).
- **Lá chắn Kernel, Phần cứng DMA/KMBox & Dấu vết Registry**: kiểm tra **Secure Boot**, **HVCI**, **Vulnerable Driver Blocklist**, **Test-Signing**, **PCIe DMA/FPGA**, **KMBox/Makcu/USB Serial COM**, **Event 7045 (Driver nạp trong 24h)**, **BAM (app vừa đóng/tự xóa)** và **PCA Registry**.

### 5. Tự Bảo Vệ Chống Bypass & Chống Chỉnh Sửa
- **Build SHA-256 tự băm** gắn vào mọi mã Proof & Discord embed để chống biên dịch/chỉnh sửa mã nguồn lách luật.
- **Anti-Clock-Tampering**: phát hiện chỉnh lùi hoặc tua đồng hồ Windows bất thường (`+75 Risk`).
- **Process DACL Hardening** + **FileLock chống xóa/đổi tên file `.exe` khi đang chạy** + **Single-Instance Mutex** (chống mở trùng 2 cửa sổ) + **kiểm tra toàn vẹn vùng mã `.text` (CRC32/SHA-256)** + **chống Debugger / Hardware Breakpoint `Dr0–Dr3`** + **Dual Watchdog chống đóng băng luồng**.
- **Giao diện 3 tab tối giản** (`Tổng Quan`, `Ứng Dụng & Icon`, `Discord Webhook`), mặc định bật **Chế độ Chơi Game** (`0%` GPU khi thu nhỏ).

---

## 🛠️ Tự biên dịch từ mã nguồn (Build from Source)

Yêu cầu: **Rust toolchain** (`x86_64-pc-windows-gnu` kèm MinGW-w64 `gcc`, hoặc `x86_64-pc-windows-msvc`).

```powershell
git clone https://github.com/dangblox/pc-check-pro.git
cd pc-check-pro
cargo build --release
```

File đầu ra nằm tại `target/release/pc-check-pro.exe`.

---

## 📂 Cấu trúc mã nguồn

| File | Vai trò |
|---|---|
| `src/main.rs` | Khởi chạy, tự nâng quyền Admin UAC, Single-Instance Mutex & CLI kiểm thử (`--test-macro-algo`, `--test-detection-accuracy`, `--test-anticheat`, `--dump-json`, `--check-pe`, `--check-assets`, `--check-mouse`, `--check-webhook`) |
| `src/ui.rs` & `src/ui_widgets.rs` | Giao diện 3 tab gọn sạch + Cổng xác thực giải đấu bắt buộc (Tên + Webhook) & Chế độ Chơi Game 0% GPU nền |
| `src/macro_detector.rs` | Bộ bắt Macro & tổ hợp Combo 9 lớp thời gian thực qua Windows Raw Input (0 cần focus, lọc sạch EVKey/UniKey) |
| `src/roblox_guard.rs` | Roblox Active Guard chạy song song: theo dõi baseline DLL, chặn & đóng Lua Executor / DLL Injector |
| `src/anticheat_guard.rs` | Lõi Anti-Cheat: Risk Score `0–100`, HWID SHA-256, Build SHA-256, chống chỉnh giờ, DACL + FileLock, toàn vẹn `.text`, Inline Hook, Anti-Debug & Dual Watchdog |
| `src/kernel_hw_audit.rs` | Kiểm tra Secure Boot / HVCI / Blocklist, Event 7045, BAM, PCA Registry & thiết bị phần cứng PCIe DMA / KMBox / COM |
| `src/scanner.rs` | Quét tiến trình, CommandLine Kernel, chống đổi tên, giả mạo hãng lớn, cheat mua cert hãng lạ & cửa sổ ẩn/Overlay/Stream-Proof |
| `src/deep_scanner.rs` | Quét Handle Kernel, Kernel Driver BYOVD, DLL Side-Loading / Proxy Hijacking, module hack/macro trong RAM & vùng nhớ `VirtualQueryEx` |
| `src/pe_analyzer.rs` & `src/pe_assets.rs` | Phân tích PE tĩnh (FNV-1a), Ahk2Exe/PyInstaller, bóc tách toàn bộ Icon `.ico`, Logo `.png`/`.bmp`, VersionInfo & Debug PDB |
| `src/mouse_monitor.rs` | Soi 45+ phần mềm chuột/macro, driver chuột ảo & USB/HID Raw Input |
| `src/webhook.rs` | Client Discord Webhook WinHTTP native, kiểm tra sống/chết liên tục & gửi Bằng Chứng Phiên kèm Build SHA-256 |
| `src/win_api.rs`, `src/config.rs`, `src/models.rs` | Wrapper Win32/NT API, khóa cấu hình chống tắt cảnh báo & mô hình dữ liệu |

---

## 📄 Giấy phép (License)

Phát hành theo giấy phép **MIT License** — xem chi tiết tại file [LICENSE](LICENSE).
Mã nguồn hoàn toàn công khai, minh bạch, phục vụ kiểm tra công bằng trong game và giải đấu.
