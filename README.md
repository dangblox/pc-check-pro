# 🛡️ PC Check Pro v2.4.0 (Open Source)

**PC Check Pro** là phần mềm mã nguồn mở viết bằng **Rust (`eframe`/`egui` + Win32/NT API)** dành cho cộng đồng game thủ và trọng tài giải đấu để kiểm tra minh bạch các ứng dụng đang chạy trên Windows — **siêu nhẹ (~2.26 MB), không quét ổ cứng gây lag game, tích hợp lõi Anti-Cheat / Risk Score (0–100) / HWID, bắt Macro spam phím & chuột thời gian thực và gửi cảnh báo tự động về Discord Webhook.**

---

## ✨ Tính năng nổi bật

### 1. Phát hiện Macro Spam Phím & Chuột Thời Gian Thực (Raw Input • 0% lag)
- **Bắt spam phím (`R`, `Space`, `E`, `Q`, `F`, click chuột, combo đa phím...)** chạy nền ngay cả khi đang ở trong game toàn màn hình, dùng **Windows Raw Input (`RIDEV_INPUTSINK`)** — **không dùng `SetWindowsHookEx` tránh báo nhầm Keylogger** và không lưu văn bản/mật khẩu.
- **5 lớp phát hiện chuyên sâu:**
  - **Quá giới hạn con người (`SuperhumanSpeed`):** Spam phím đơn **≥ 16–20 lần/giây** hoặc click chuột **≥ 18–22 CPS** liên tục.
  - **Nhịp đều bất thường kiểu máy (`RoboticRegularity`):** Đo **StdDev**, **MAD (chống nhiễu lag)** và **Shannon Timing Entropy (bit)** — bắt cả macro chỉnh tốc độ chậm kiểu người (`8–15 phím/s`).
  - **Xung nhấn-thả siêu ngắn (`UltraShortMacroPulse`):** Phát hiện thời gian giữ phím `≤ 14 ms` đều tăm tắp.
  - **Phím giả lập phần mềm (`SoftwareInjected`):** Kiểm tra `RAWINPUTHEADER.hDevice == NULL` — bắt tức thì **AutoHotkey / Python / `SendInput` / TinyTask** kể cả khi có randomizer.
  - **Click lặp tọa độ điểm ảnh cố định `(x, y)` (`FixedCoordinateClick`)** và **Combo đa phím lặp đều (`MultiKeyComboMacro`)**.
- **Biểu đồ cột nhịp bấm trực tiếp (ms)** kèm vạch tham chiếu `50ms (20/s)` và tự động lọc bỏ việc giữ lì phím (Windows auto-repeat).

### 2. Lõi Anti-Cheat, Risk Score (0–100), HWID & Tự Bảo Vệ Chống Vượt Mặt
- **Thang Điểm Rủi Ro Tổng Hợp (`0–100`) chuẩn 4 ngưỡng:** `0–29` An toàn • `30–60` Cảnh báo ngầm (tránh báo nhầm) • `61–89` Nghi vấn cao • `≥ 90` Nguy hiểm nghiêm trọng.
- **Định danh phần cứng (`HWID SHA-256`):** Băm từ SMBIOS Mainboard UUID + Disk Serial + thông số máy, tự động đính kèm trong báo cáo Desktop và mọi cảnh báo Discord.
- **Tự bảo vệ Anti-Bypass:**
  - Khóa chuẩn toàn vẹn vùng mã **`.text` (CRC32 + SHA-256)** chống Byte Patching / NOPing.
  - Quét Inline Hook prologue trên `LoadLibraryA`, `LoadLibraryW`, `LdrLoadDll` + `LdrRegisterDllNotification` (ngoài Loader Lock).
  - **Anti-Debugging:** Kiểm tra `IsDebuggerPresent`, `CheckRemoteDebuggerPresent` và thanh ghi **Hardware Breakpoints `Dr0–Dr3`**.
  - **Dual Watchdog Thread (`A ↔ B`):** Giám sát chéo chống đóng băng (Suspend) luồng quét bằng tool ngoài.

### 3. Soi sâu ứng dụng đang chạy, Chống đổi tên & Soi Icon/Logo
- **Phân tích PE tĩnh (không chạy mã đích):** đọc bảng Import (IAT + Delay-Import), Export, Entropy section, Packer (`.vmp`, `.themida`, `UPX`...) và phát hiện ứng dụng chưa ký số có khả năng **ghi/sửa bộ nhớ (Memory Rewrite)** hoặc **tiêm DLL / Shellcode**.
- **Chống đổi tên file giả dạng:** đối chiếu tên đang chạy với `OriginalFilename`, `InternalName`, `ProductName`, `CompanyName`, **Debug PDB Path (`RSDS`)**, Manifest và **Nhà phát hành chữ ký số Authenticode (`Signer`)**.
- **Soi toàn bộ Icon (`.ico`) & Logo (`.png` / `.bmp`)** bên trong tệp thực thi với chế độ phóng to đổi nền tối/sáng.
- **Phát hiện Self-Destruct:** cảnh báo ngay nếu file `.exe` bị xóa khỏi ổ đĩa trong khi vẫn chạy trong RAM.

### 4. Phần mềm Chuột Hãng, Driver Ảo & USB/HID (0% quét ổ cứng)
- **Nhận diện 45+ phần mềm chuột & Macro** đang chạy (kể cả khi đổi tên): `AutoHotkey`, `reWASD`, `X-Mouse`, `TinyTask`, `AutoClicker`, `Bloody 7/Oscar`, `Logitech G HUB / LGS`, `Razer Synapse`, `SteelSeries GG`, `Corsair iCUE`, `Glorious`, `VXE / VGN / ATK`, `Attack Shark`, `Darmoshark`, `Ajazz`, `MCHOSE`, `RawAccel`...
- **Driver chuột ảo & USB/HID Spoof:** phát hiện `Interception`, `DD Virtual`, `reWASD`, `ViGEmBus`, `HidHide`, `vJoy`, chuột Bloody (chip nhớ Core 3/4) và phần cứng giả lập (`Arduino`, `Teensy`, `Pico`, `ESP32`), kèm ô test CPS & No-Recoil.

### 5. Soi Sâu Hệ Thống Trực Tiếp, Cửa Sổ Ẩn & Discord Webhook
- **Bảng Handle Kernel (`NtQuerySystemInformation`), Kernel Driver BYOVD, Test-Signing / Debug Mode, Overlay ESP & Stream-Proof (`WDA_EXCLUDEFROMCAPTURE`)**, kèm nút kéo tất cả cửa sổ ẩn ra màn hình.
- **Discord Webhook chỉnh trực tiếp:** kiểm tra sống/chết liên tục (`HTTP GET`, không spam), tự gửi cảnh báo kèm HWID khi mở/đóng app, phát hiện sửa RAM, đổi tên hay **Macro spam ngay cả khi thu nhỏ app lúc chơi game**.
- **Chế độ Chơi Game (mặc định BẬT):** không quét ổ đĩa, 0% GPU khi thu nhỏ cửa sổ, tự động yêu cầu quyền **Administrator (UAC)** khi mở.

---

## 📦 Tải về & Sử dụng

1. Tải file `PC-Check-Pro.exe` mới nhất tại: **[Releases v2.4.0](https://github.com/dangblox/pc-check-pro/releases/latest)**  
   Hoặc tải trực tiếp: https://github.com/dangblox/pc-check-pro/releases/download/v2.4.0/PC-Check-Pro.exe
2. Nhấp đúp `PC-Check-Pro.exe` và chọn **Yes** ở hộp thoại cấp quyền Administrator (UAC).
3. *(Tùy chọn)* Vào mục **Discord Webhook** → dán link Webhook kênh Discord của bạn để bật giám sát trực tiếp.

---

## 🛠️ Tự biên dịch từ mã nguồn (Build from Source)

Yêu cầu: **Rust toolchain** (`x86_64-pc-windows-gnu` kèm MinGW-w64 `gcc`/`windres`, hoặc `x86_64-pc-windows-msvc`).

```powershell
# Clone repository
git clone https://github.com/dangblox/pc-check-pro.git
cd pc-check-pro

# Biên dịch bản release tối ưu kích thước
cargo build --release
```

File đầu ra nằm tại `target/release/pc-check-pro.exe`.

---

## 📂 Cấu trúc mã nguồn

| File | Vai trò |
|---|---|
| `src/main.rs` | Điểm khởi chạy, tự nâng quyền Admin & CLI kiểm thử (`--dump-json`, `--check-pe`, `--check-assets`, `--check-mouse`, `--test-macro-algo`, `--test-anticheat`, `--check-webhook`) |
| `src/ui.rs` & `src/ui_widgets.rs` | Giao diện Dark Mode tiếng Việt (`eframe`/`egui`), thanh Risk Score, biểu đồ nhịp bấm & Chế độ Chơi Game 0% GPU nền |
| `src/macro_detector.rs` | Bộ bắt Macro spam phím/chuột/combo thời gian thực qua Windows Raw Input (StdDev, MAD, Shannon Entropy, Fixed-XY, `hDevice == NULL`) |
| `src/anticheat_guard.rs` | Lõi Anti-Cheat cục bộ: Risk Score `0–100`, HWID SHA-256, toàn vẹn `.text` (CRC32/SHA-256), Inline Hook, `LdrRegisterDllNotification`, Anti-Debug (`Dr0–Dr3`) & Dual Watchdog |
| `src/scanner.rs` | Quét tiến trình, cửa sổ ẩn/Overlay/Stream-Proof, chống đổi tên & phát hiện mở/đóng app |
| `src/pe_analyzer.rs` | Phân tích PE32/PE32+ tĩnh (IAT, Export, Entropy, Packer, khả năng sửa RAM) dùng mã băm FNV-1a |
| `src/pe_assets.rs` | Bóc tách toàn bộ Icon `.ico`, Bitmap, Logo `.png`, `VS_VERSION_INFO`, Manifest & Debug PDB Path |
| `src/deep_scanner.rs` | Quét Handle Kernel, Kernel Driver BYOVD, Test-Signing, DLL Inject & RAM `VirtualQueryEx` |
| `src/mouse_monitor.rs` | Soi phần mềm chuột hãng, tool Macro, Driver chuột ảo & thiết bị USB/HID Raw Input |
| `src/webhook.rs` | Client Discord Webhook bằng Windows WinHTTP native, kiểm tra sống/chết liên tục & đính kèm HWID |
| `src/win_api.rs` | Wrapper Win32/NT API, xác thực chữ ký số (`WinVerifyTrust`), lấy tên nhà phát hành (`CryptQueryObject`) |
| `src/config.rs` & `src/models.rs` | Lưu cấu hình JSON và định nghĩa mô hình dữ liệu |

---

## 📄 Giấy phép (License)

Phát hành theo giấy phép **MIT License** — xem chi tiết tại file [LICENSE](LICENSE).
Mã nguồn hoàn toàn công khai, minh bạch, chỉ đọc trạng thái hệ thống phục vụ kiểm tra công bằng trong game.
