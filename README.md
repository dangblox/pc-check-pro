# 🛡️ PC Check Pro (Open Source)

**PC Check Pro** là phần mềm mã nguồn mở viết bằng **Rust (`eframe`/`egui` + Win32/NT API)** dành cho cộng đồng game thủ và trọng tài giải đấu để kiểm tra minh bạch các ứng dụng đang chạy trên Windows — **siêu nhẹ (~2.15 MB), không quét ổ cứng gây lag game, giám sát trực tiếp theo thời gian thực và gửi cảnh báo tự động về Discord Webhook.**

---

## ✨ Tính năng nổi bật

### 1. Soi sâu ứng dụng đang chạy & Chống đổi tên giả dạng
- **Phân tích PE tĩnh (không chạy mã đích)**: đọc bảng Import (IAT + Delay-Import), Export, Entropy section, Packer (`.vmp`, `.themida`, `UPX`...) và phát hiện ứng dụng chưa ký số có khả năng **ghi/sửa bộ nhớ tiến trình khác (Memory Rewrite)** hoặc **tiêm DLL / Shellcode**.
- **Chống đổi tên file giả dạng**: đối chiếu trực tiếp tên đang chạy với `OriginalFilename`, `InternalName`, `ProductName`, `FileDescription`, `CompanyName`, **Debug PDB Path (CodeView `RSDS`)**, Manifest và **Nhà phát hành chữ ký số Authenticode (`Signer`)**.
- **Bắt giả mạo tiến trình**: phát hiện file giả danh tiến trình Windows (`svchost.exe`, `dwm.exe`...) hoặc ứng dụng phổ biến (`chrome.exe`, `discord.exe`, `notepad.exe`...) nhưng không có chữ ký số hợp lệ.
- **Phát hiện Self-Destruct**: cảnh báo ngay nếu file `.exe` đã bị xóa khỏi ổ đĩa trong khi vẫn đang chạy trong RAM.

### 2. Soi toàn bộ Icon (`.ico`) & Logo (`.png` / `.bmp`) bên trong app
- Hiển thị trực tiếp icon `.ico` ngay trên từng dòng tiến trình.
- Mục **Soi Icon & Logo** bóc tách toàn bộ tài nguyên ảnh bên trong tệp thực thi (`RT_ICON`, `RT_BITMAP`, `RT_RCDATA`, PNG nhúng trong mã) ở chế độ chỉ đọc an toàn, có hộp thoại **phóng to kèm chuyển nền tối/sáng** để kiểm tra logo ẩn.

### 3. Soi chuyên sâu Phần mềm Chuột, Macro & Input Ảo (0% quét file ổ cứng)
- **Nhận diện 45+ phần mềm chuột & công cụ Macro** đang chạy (kể cả khi đổi tên): `AutoHotkey`, `reWASD`, `X-Mouse Button Control`, `TinyTask`, `AutoClicker`, `Keyran`, `BotMek`, `Bloody 7/6/Oscar`, `Logitech G HUB / LGS`, `Razer Synapse`, `SteelSeries GG`, `Corsair iCUE`, `Glorious`, `VXE / VGN / ATK`, `Attack Shark`, `Darmoshark`, `Ajazz`, `MCHOSE`, `DareU`, `Fantech`, `Redragon`, `Pulsar`, `RawAccel`...
- **Driver chuột ảo & Kernel Input**: phát hiện `Interception` (`mouse.sys` / `keyboard.sys`), `DD Virtual Driver`, `reWASD`, `ViGEmBus`, `HidHide`, `vJoy`, `RawAccel`, driver ảo của Logitech/Razer.
- **Thiết bị Chuột USB / HID (`Windows Raw Input`)**: hiển thị hãng chuột (`VID:PID`), phát hiện chuột ảo, chuột Bloody (có chip nhớ Core 3/4) và cảnh báo thiết bị HID giả lập phần cứng (`Arduino`, `Teensy`, `Raspberry Pi Pico`, `ESP32`).
- **Ô Test trực tiếp Macro lưu trong chip nhớ chuột**: đo CPS, độ lệch chuẩn nhịp click (`StdDev ms`) và phát hiện chuột tự kéo thẳng xuống khi bấm giữ (No-Recoil).

### 4. Soi Sâu Hệ Thống Trực Tiếp & Cửa Sổ Ẩn
- **Bảng Handle Kernel (`NtQuerySystemInformation`)**: bắt sống tiến trình lạ đang mở Handle đọc/ghi RAM (`VM_WRITE` / `VM_READ` / `CREATE_THREAD`) trực tiếp vào Game.
- **Kernel Driver & Toàn vẹn Windows**: kiểm tra driver chưa ký số, driver BYOVD dễ bị lợi dụng, kiểm tra trạng thái **Test-Signing Mode** và **Kernel Debug Mode**.
- **Cửa sổ ẩn, Overlay ESP & Chống quay màn hình (`Stream-Proof`)**: phát hiện `WDA_EXCLUDEFROMCAPTURE`, cửa sổ trong suốt click-through topmost, cửa sổ đẩy ra ngoài màn hình hoặc `Alpha = 0`, kèm nút **Kéo tất cả cửa sổ ẩn ra màn hình / Thu gọn lại**.

### 5. Discord Webhook chỉnh trực tiếp & Kiểm tra sống/chết liên tục
- Dán/chỉnh link Webhook ngay trong ứng dụng (tự lưu vào `%APPDATA%\pc-check-rust\config.json`, có nút Ẩn/Hiện link tránh lộ token khi screenshare).
- Tự động ping kiểm tra trạng thái Webhook liên tục (`HTTP GET`, không spam kênh) kèm tên Bot, ping ms và nhật ký gửi.
- Gửi thông báo tự động khi **mở thêm app mới**, **đóng app**, **phát hiện app đổi tên / sửa RAM / Macro**, hoặc khi người dùng **mở/tắt PC Check Pro**.

### 6. Ưu tiên độ mượt tối đa khi chơi game
- **Chế độ Chơi Game (mặc định BẬT)**: mọi luồng quét chạy ở mức ưu tiên thấp (`THREAD_PRIORITY_BELOW_NORMAL` / `IDLE`), không quét ổ đĩa, cache O(1) giúp vòng quét chỉ mất **~15 ms** và giảm tải GPU về **0% khi thu nhỏ cửa sổ**.
- Tự động yêu cầu quyền **Administrator** qua UAC khi mở để đọc đủ tiến trình, DLL, RAM và Handle hệ thống.

---

## 📦 Tải về & Sử dụng

1. Tải file `PC-Check-Pro.exe` mới nhất tại mục **[Releases](../../releases)**.
2. Nhấp đúp `PC-Check-Pro.exe` và chọn **Yes** ở hộp thoại cấp quyền Administrator (UAC).
3. *(Tùy chọn)* Vào mục **Discord Webhook** → dán link Webhook kênh Discord của bạn để bật giám sát trực tiếp.

---

## 🛠️ Tự biên dịch từ mã nguồn (Build from Source)

Yêu cầu: **Rust toolchain** (`x86_64-pc-windows-gnu` kèm MinGW-w64 `gcc`/`windres`, hoặc `x86_64-pc-windows-msvc`).

```powershell
# Clone repository
git clone https://github.com/huynhhaidang2407-spec/pc-check-pro.git
cd pc-check-pro

# Biên dịch bản release tối ưu kích thước
cargo build --release
```

File đầu ra nằm tại `target/release/pc-check-pro.exe`.

---

## 📂 Cấu trúc mã nguồn

| File | Vai trò |
|---|---|
| `src/main.rs` | Điểm khởi chạy, tự nâng quyền Admin & hỗ trợ CLI kiểm thử (`--dump-json`, `--check-pe`, `--check-assets`, `--check-mouse`, `--check-webhook`) |
| `src/ui.rs` & `src/ui_widgets.rs` | Giao diện Dark Mode tiếng Việt (`eframe`/`egui`), Chế độ Chơi Game 0% GPU nền |
| `src/scanner.rs` | Quét tiến trình, cửa sổ ẩn/Overlay/Stream-Proof, chống đổi tên & phát hiện mở/đóng app |
| `src/pe_analyzer.rs` | Phân tích PE32/PE32+ tĩnh (IAT, Export, Entropy, Packer, khả năng sửa RAM) dùng mã băm FNV-1a |
| `src/pe_assets.rs` | Bóc tách toàn bộ Icon `.ico`, Bitmap, Logo `.png`, `VS_VERSION_INFO`, Manifest & Debug PDB Path |
| `src/deep_scanner.rs` | Quét Handle Kernel, Kernel Driver BYOVD, Test-Signing, DLL Inject & RAM `VirtualQueryEx` |
| `src/mouse_monitor.rs` | Soi phần mềm chuột hãng, tool Macro, Driver chuột ảo & thiết bị USB/HID Raw Input |
| `src/webhook.rs` | Client Discord Webhook bằng Windows WinHTTP native, kiểm tra sống/chết liên tục & hàng đợi chống spam |
| `src/win_api.rs` | Wrapper Win32/NT API, xác thực chữ ký số (`WinVerifyTrust`), lấy tên nhà phát hành (`CryptQueryObject`) |
| `src/config.rs` & `src/models.rs` | Lưu cấu hình JSON và định nghĩa mô hình dữ liệu |

---

## 📄 Giấy phép (License)

Phát hành theo giấy phép **MIT License** — xem chi tiết tại file [LICENSE](LICENSE).
Mã nguồn hoàn toàn công khai, minh bạch, chỉ đọc trạng thái hệ thống phục vụ kiểm tra công bằng trong game.
