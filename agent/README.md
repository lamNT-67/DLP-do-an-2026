DLP Agent

Agent Windows của hệ thống DLP trong đồ án, viết bằng Python. Agent lấy policy từ máy chủ DLP, kiểm soát các kênh dữ liệu ra khỏi máy và gửi log về máy chủ.
1. Yêu cầu trước khi cài đặt

Trước khi cài đặt, cần chuẩn bị:

- Máy tính chạy Windows.
- Windows x64 và Windows PowerShell 5.1 64-bit. Bộ cài tìm Python 3.10–3.14 cài cho mọi người dùng trong Program Files hoặc tự tải bản PSF đã ghim phiên bản và kiểm tra chữ ký. Xem [kiểm tra và xử lý lỗi bộ cài](docs/INSTALLER_PYTHON.md).
- Mở PowerShell bằng quyền Administrator.
- Máy chủ DLP đã chạy trên XAMPP. Máy cài Agent không cần cài XAMPP.
- Máy cài Agent có kết nối mạng trong lúc cài để tải Python khi cần, thư viện Python và công cụ NSSM.

2. Lấy Enrollment Key

Trên máy chủ DLP, mở trình duyệt và truy cập:

http://IP-MAY-XAMPP/dlp_server/admin/settings.php

Trong mục Settings, sao chép **Enrollment Key** để sử dụng ở bước cài đặt.

## 3. Cài đặt DLP Agent

Mở PowerShell bằng quyền Administrator, sau đó chạy lần lượt các lệnh sau để tải mã nguồn về máy:

powershell
git clone https://github.com/lamNT-67/DLP-do-an-2026.git
cd DLP-do-an-2026\agent\service


Sau khi vào thư mục `service`, nhấp đúp vào file `install.bat`. Khi Windows hỏi quyền quản trị, chọn **Yes** để tiếp tục.

Bộ cài sẽ yêu cầu nhập các thông tin sau:

- Server URL:Địa chỉ API của máy chủ DLP.
- Hostname:Tên máy tính cần cài Agent. Có thể nhấn Enter để sử dụng tên máy mặc định.
- Enrollment Key:Khóa đã lấy ở bước 2.

Sau khi nhập đủ thông tin, chờ bộ cài chạy xong. Chương trình sẽ tự động sao chép các file cần thiết vào `C:\DLP`, cài những thư viện Python còn thiếu, Service và  tác vụ (Scheduled Task)** để Agent chạy nền.

Ba service được cài đặt là:

- DLPNetworkAgent: Theo dõi hoạt động mạng web theo cấu hình của hệ thống DLP.
- DLPSftpScpAgent: Theo dõi hoạt động SCP/SFTP/FTP.
- DLPBrowserAgent: Nhận file từ extension trình duyệt (qua `127.0.0.1:18765`) để kiểm tra nội dung trước khi upload.

Ba tác vụ chạy khi người dùng đăng nhập:

- DLPClipboardAgent: Chặn sao chép dữ liệu nhạy cảm (clipboard) và chụp màn hình. Chạy trong phiên của người dùng vì service không nhìn thấy clipboard và màn hình.
- DLPNotifier: Hiện thông báo trên máy khi một thao tác bị chặn.
- DLPCurlAgent: Theo dõi upload HTTP(S) qua `curl.exe` trong phiên đăng nhập tương tác với quyền người dùng. Agent ghi nhật ký riêng theo tài khoản Windows.

Ngoài ra bộ cài còn:

- Cấp cho nhóm Users quyền đọc và nối dữ liệu vào hai tệp nhật ký dành cho agent clipboard trong `C:\ProgramData\DLP\logs`.
- Đặt chính sách của Edge WebCaptureEnabled=0 để tắt công cụ Screenshot riêng của Edge. Chính sách này áp dụng cho cả máy.

Trong lần chạy đầu tiên, Agent mạng đăng ký với máy chủ và lưu token vào `C:\DLP\agent\config.ini`. Khi cài lại, bộ cài xác thực và giữ token, hostname và các tùy chọn được hỗ trợ. Nếu bản cũ có ACL không an toàn, hãy xác nhận URL của máy chủ để bộ cài kiểm tra thiết bị trước khi chuyển đổi. Xem [hướng dẫn chuyển đổi và phục hồi](docs/INSTALLER_PYTHON.md#legacy-migration-and-recovery).

4. Bật extension trình duyệt (Edge / Chrome)

Extension **không tự bật** sau khi cài, vì trình duyệt không cho cài extension ngầm trên máy không thuộc domain. Sau khi cài xong, làm một lần trong Edge:

1. Mở edge://extensions và bật Chế độ nhà phát triển.
2. Bấm Tải tiện ích đã giải nén.
3. Chọn thư mục C:\DLP\agent\browser_extension.

Lưu ý:

- Extension kiểm tra mỗi file tối đa 2 MiB; file lớn hơn bị chặn.

### Curl Agent V1

Bộ cài đăng ký Curl Agent để chạy khi người dùng đăng nhập tương tác lần tiếp theo. Chọn exit point `CLIENT_CURL` trong policy của thiết bị đã đăng ký. Cơ chế dò tiến trình có thể phát hiện sau khi dữ liệu đã đến đích. Bộ cài cần Python cài cho mọi người dùng trong Program Files. Khi cần, truyền `-CurlPython` với đường dẫn đến `python.exe` cho `install.ps1`. [Triển khai, chạy thủ công và kiểm thử Curl Agent](docs/CURL_AGENT.md)

### Kiểm tra đích USB

Công cụ chẩn đoán đọc metadata của thư mục đích và kiểm tra serial của thiết bị USB theo whitelist. [Cách chạy, quyền truy cập và kiểm thử](docs/USB_PREFLIGHT.md)

Lệnh sao chép USB theo yêu cầu mặc định chỉ mô phỏng. Thêm `--execute` để thực hiện một yêu cầu, ghi nhật ký cục bộ và gửi các kết quả phù hợp với API hiện tại. [Cách chạy, đọc kết quả và kiểm thử trong lab](docs/USB_MANAGED_COPY.md)

5. Các chức năng của Agent

 Chặn truy cập web: Luật tường lửa Windows chặn domain/IP 
 SCP / SFTP / FTP  Quét file rồi dừng tiến trình; hoặc chặn cổng 22/21/990 nếu chặn cả kênh 
Upload qua trình duyệt Extension gửi file cho agent quét, chặn nếu vi phạm 
Clipboard  Xóa nội dung clipboard chứa dữ liệu nhạy cảm 
Chụp màn hình  Chặn phím PrtSc, Win+Shift+S; tắt Snipping Tool; tắt Screenshot của Edge

Cách policy BLOCK quyết định phạm vi chặn:

- Không chọn loại file và không gán luật nội dung: chặn cả kênh.
- Chỉ chọn loại file: chặn các loại file đó.
- Chỉ gán luật nội dung: quét mọi file.
- Chọn cả hai: chỉ quét các loại file đã chọn.
- Policy REPORT_ONLY chỉ ghi nhận, không chặn.

Agent làm mới policy mỗi 60 giây. 

6. Hạn chế đã biết

- SFTP/FTP gõ lệnh trong phiên hoặc dùng giao diện (WinSCP, FileZilla): tên file không nằm trên dòng lệnh nên agent không biết trước. Đã đo: `put` file 1 KB, 50 KB, 500 KB, 2 MB **lọt hoàn toàn**; file 32 MB bị dừng giữa chừng nhưng khoảng 200 KB đầu đã sang máy đích. Giảm chu kỳ quét từ 0,25 xuống 0,05 giây không thay đổi kết quả. Muốn chắc chắn thì chặn cả kênh.
- File lệnh (`sftp -b`, `ftp -s:`): một file vi phạm làm cả phiên bị dừng, kể cả các file sạch đi cùng.
- Cổng 22 dùng chung** cho SCP, SFTP và SSH: chặn cả kênh là chặn cả ba. Tiến trình được nhận diện theo tên.
- Trình duyệt: extension ở chế độ nhà phát triển có thể bị người dùng tắt; file trên 2 MiB bị chặn dù sạch; upload tạo bằng Blob/script chưa được quét; code trong trang không phải ranh giới bảo mật.
- Chụp màn hình: ảnh chụp không được quét nội dung (chưa có OCR) nên policy BLOCK chặn mọi ảnh; không chặn OBS, ShareX hay chụp bằng điện thoại.
- Clipboard: dữ liệu còn trong bộ nhớ vài mili giây trước khi bị xóa; kéo thả file không đi qua clipboard.
- Nhóm `Users` có quyền đọc và nối bản ghi vào hai tệp nhật ký dùng chung được cấp sẵn. Máy chủ giữ các bản ghi đã nhận. Nhật ký Curl được giữ riêng theo tài khoản.
- Quản trị viên máy luôn có thể tắt agent. Đây là giới hạn chung của giải pháp chạy ở user-mode.


7. Gỡ cài đặt

Trong thư mục bộ cài tin cậy, nhấp đúp `uninstall.bat` và chấp nhận UAC. Bộ gỡ cài đặt xác minh và dừng các service, tác vụ DLP trước khi gỡ đăng ký. Với `-RemoveFiles`, hai thư mục `C:\DLP` và `C:\ProgramData\DLP` được chuyển vào thư mục phục hồi được báo trên màn hình. Nhật ký Curl theo tài khoản được giữ lại.
