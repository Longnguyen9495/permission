# Permission Lab — Lab điều tra chứng cứ số

PoC (Python standard library, không cần thư viện ngoài) hỗ trợ **dữ liệu giả lập** và **nội dung được công khai, có liên kết trực tiếp trên website**. Không phải công cụ xâm nhập, không tự động tìm tài liệu mật hay khai thác lỗ hổng.

## Thành phần

- `permission_lab/core.py`: tạo 5 tài liệu giả lập; kiểm tra giới hạn phân quyền điều tra và bản sao lưu mô phỏng.
- `permission_lab/public_crawler.py`: lấy HTML và tài liệu PDF/Office/CSV/TXT được **liên kết công khai**, HTTPS/443, chỉ cùng hostname, có robots.txt, giới hạn số trang/tài liệu/dung lượng/tốc độ. Không đăng nhập, không quét thư mục, không truy cập private network, không chạy JavaScript.
- `permission_lab/evidence.py`: lưu byte gốc trong `objects/<sha256>`, SQLite index theo `(URL, sha256)` để giữ phiên bản thay đổi, UTC acquisition, nhật ký custody liên kết hash; tùy chọn HMAC bằng secret lưu ngoài repo.
- `permission_lab/dashboard.py`: giao diện HTML và API **chỉ đọc** tại `127.0.0.1`, có danh sách, tìm kiếm, lịch sử và trạng thái xác minh.
- `tests/`: unit/integration tests chạy offline, fake transport (không gọi website thực).

## Chạy thử toàn bộ trên máy cục bộ

Yêu cầu Python 3.10+.

```bash
python -m permission_lab.cli generate fixture
python -m permission_lab.cli collect fixture vault --role public
python -m permission_lab.cli collect fixture vault --role investigator --include-backup
python -m permission_lab.cli verify vault
python -m permission_lab.cli dashboard vault --port 8765
```

Mở **http://127.0.0.1:8765** trên chính máy đang chạy. Không đưa dashboard này trực tiếp lên Internet vì chưa có đăng nhập và RBAC cho người dùng thật.

## Quick start on Windows (one click)

1. Clone/download this repository and extract it locally (for example, `C:\permission`).
2. Double-click `start_windows.bat` **inside the extracted project folder**.
3. The script checks Python 3.10+, creates **synthetic demo records** in `demo_fixture/` and `demo_vault/`, starts an HTTP server **on your own Windows machine** and opens the browser at `http://127.0.0.1:8765`.
4. **Keep the terminal window open** while browsing; close it or press Ctrl+C to stop the server.

Alternative in PowerShell from the repository root:

```powershell
py -m permission_lab.cli demo
```

Or, if the Python launcher `py` is unavailable:

```powershell
python -m permission_lab.cli demo
```

If port 8765 is already occupied, run `py -m permission_lab.cli demo --port 8766` and use the URL printed in PowerShell.
If the browser displays `ERR_CONNECTION_REFUSED`, check that the Python command is **still running on the same machine as the browser**. GitHub does not host a localhost web service; the dashboard must be started locally. The server prints its URL only after binding successfully. If a command fails, copy the full terminal error.

The quick-start sample has **no external connections, real personal data or hidden documents**. The existing advanced commands below remain available.

## Thu thập nguồn web công khai

Chỉ thực hiện khi bạn có căn cứ được phép khảo sát nguồn đó, tuân thủ quy định và điều khoản sử dụng:

```bash
python -m permission_lab.cli crawl https://example.org/ vault --actor "case-001" --max-pages 5 --max-documents 10 --delay 1
python -m permission_lab.cli verify vault
```

Đầu vào là **URL trang công khai**, không có tài khoản/mật khẩu. `robots.txt` lỗi (khác 200 hoặc 404) => dừng. Redirect sang hostname khác => chặn. Trình crawler bỏ qua URL `/admin`, `/login`, `/internal`, `/private`, `/api` và các đường dẫn tương tự. Không tự đoán tên file, không brute-force thư mục, không thử XSS/SQLi, không lấy dữ liệu sau xác thực. Chính sách chỉ cho HTTPS/443 tới public DNS + IP, và nối socket tới IP đã kiểm chứng nhằm giảm nguy cơ SSRF/rebinding. Có giới hạn 12 trang, 25 tài liệu, 3 MiB/tài liệu, 20 MiB tổng, tối thiểu 1 giây giữa các lần gọi.

Nếu website chuyển từ `example.org` sang `www.example.org`, hãy dùng hostname đích đúng làm URL đầu vào thay vì tự động bỏ giới hạn cùng hostname.

## Chuỗi quản lý chứng cứ (chain of custody)

Khi nhập một tài liệu, hệ thống ghi `source`, `sha256`, `actor`, UTC, MIME, classification và một sự kiện `ACQUIRE`. Mọi lần xem xét/bàn giao có thể ghi nhận bằng:

```bash
python -m permission_lab.cli custody-note vault --actor "investigator-01" --action REVIEW --note "Đối chiếu điều khoản công khai"
python -m permission_lab.cli custody-note vault --actor "investigator-01" --action HANDOFF --note "Chuyển bộ chứng cứ cho bộ phận pháp chế"
python -m permission_lab.cli verify vault
```

Các sự kiện liên kết SHA-256 theo thứ tự; `verify` phát hiện sửa byte chứng cứ và nhiều kiểu sửa nhật ký. Để tăng khả năng phát hiện chỉnh sửa, có thể thiết lập **secret riêng** trong biến môi trường `PERMISSION_LAB_AUDIT_KEY` trước khi thu thập và luôn cung cấp lại cùng secret lúc xác minh. Không commit key vào GitHub. Nếu secret mất, sự kiện có chữ ký HMAC sẽ không còn xác minh được.

**Giới hạn pháp chứng:** Hash chain và HMAC không tự chứng minh nguồn gốc pháp lý; không bảo vệ khỏi xóa toàn bộ vault, thay thế snapshot hoặc cắt phần đuôi nhật ký khi không có checkpoint độc lập. Muốn vận hành thực tế cần storage bất biến/WORM, cơ chế ký và timestamp tin cậy bên ngoài, phân quyền, kiểm soát operator, quy định bảo quản, giám sát log và quy trình tố tụng được pháp chế phê duyệt.

## Kiểm thử

```bash
python -m unittest discover -s tests -v
```

CI chạy test trên Python 3.11, 3.12. Test web dùng FakeTransport nên không có request ra website ngoài. Đầu ra thực nghiệm trong thư mục `vault/` không được commit.

## Nguyên tắc sử dụng

**Không liên quan tới F88 hoặc tổ chức nào cụ thể.** Dữ liệu giả lập không phản ánh hành vi thực tế. PoC không hỗ trợ cài mã độc, vượt đăng nhập/quyền hạn, lấy tài liệu ẩn hoặc thực hiện điều tra ngầm. Nếu có dữ liệu nội bộ được cấp quyền, hãy dùng kênh bàn giao/bản sao chứng cứ được xác thực thay vì sử dụng crawler công khai.

## Windows với XAMPP

Tại `C:\xampp\htdocs\permission`, nhấp đúp `start_windows.bat`. Python 3.10+ có SQLite và SSL là đủ, không cần cài package ngoài. Giữ cửa sổ chạy để Dashboard tiếp tục phục vụ. Bộ khởi động tự tạo 5 chứng cứ mẫu và SQLite trong `demo_vault/`, đồng thời mở trình duyệt. Chạy lại demo giữ nguyên 5 bản ghi và chuỗi custody hiện có.

Dashboard trực tiếp ở <http://127.0.0.1:8765/>. Có thể truyền tùy chọn, ví dụ `start_windows.bat --port 8766` hoặc `start_windows.bat --no-browser`. Khi đổi cổng, sửa cổng tương ứng trong cấu hình proxy nếu sử dụng XAMPP.

Để truy cập <http://localhost/permission/>, bật `proxy_module` và `proxy_http_module` trong Apache. Include `C:/xampp/htdocs/permission/deploy/apache/permission.conf` bên trong virtual host đang phục vụ localhost, rồi kiểm tra bằng `C:\xampp\apache\bin\httpd.exe -t` và khởi động lại Apache qua XAMPP Control Panel. Sao lưu cấu hình trước khi sửa. File mẫu giới hạn proxy ở `/permission/` và chỉ cho phép truy cập từ máy cục bộ. Các đường dẫn website khác tiếp tục dùng cấu hình hiện tại. Nếu cài ở thư mục khác, sửa đường dẫn Directory trong file cấu hình.

Apache và Dashboard cần chạy đồng thời. Apache không tự khởi động Python. Khi Python dừng, proxy sẽ báo lỗi kết nối. `.htaccess` chặn truy cập trực tiếp vào source và vault qua ánh xạ thư mục Apache, Dashboard chỉ phục vụ HTML và API chỉ đọc.

## Tự khởi động khi đăng nhập Windows

Chạy một lần từ thư mục dự án bằng PowerShell

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install_autostart.ps1
```

Trình cài tạo shortcut `Permission Lab Dashboard.lnk` trong thư mục Startup của tài khoản hiện tại, sử dụng đường dẫn tuyệt đối tới `pythonw.exe` và thư mục dự án. Mỗi lần đăng nhập Windows, Dashboard tự chạy ẩn tại cổng 8765, khởi tạo demo nếu cần và ghi log vào `%LOCALAPPDATA%\PermissionLab\dashboard.log`. Mở <http://localhost/permission/> khi Apache đang chạy.

Để bỏ tự khởi động, mở `shell:startup` trong hộp thoại Run và xóa shortcut `Permission Lab Dashboard`. Sau khi di chuyển dự án hoặc thay Python, chạy lại trình cài. Có thể chạy `start_background.py --port 8766` để kiểm tra trên cổng riêng. Nếu cổng đã có dịch vụ, tiến trình mới ghi lỗi vào log rồi thoát.
