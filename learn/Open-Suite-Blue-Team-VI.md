# Open Suite cho Blue Team

**Hướng dẫn trực ca • Đọc log F5 BIG-IP ASM / Advanced WAF và đối chiếu HTTP**

Một cảnh báo có `request_status="passed"`, `response_code="200"` và ba địa chỉ IP khác nhau. Sự kiện này cho biết WAF đã xử lý request ra sao. Để kết luận ai gửi, dịch vụ nào nhận và nghiệp vụ có thành công hay không, cần đối chiếu thêm đường đi qua proxy, nội dung phản hồi và log ứng dụng.

Hướng dẫn dành cho **bản custom có F5 WAF Raw Log** trên nhánh `feat/f5-raw-log`, phát triển từ [Open Suite e51d2dd2](https://github.com/open-web-security/open-suite/tree/e51d2dd20948f6ffea368f1f5638bb21dc0087ca). Các ví dụ dùng tên miền `.test` và IP dành cho tài liệu. Các nút tải bản chính thức của upstream trong README trỏ đến một bản khác.

## Mục lục

1. [Đọc một cảnh báo F5](#doc-log)
2. [Chọn tab và cách làm việc](#chon-tab)
3. [Xác định client, domain và đích kết nối](#dia-chi)
4. [Đọc HTTP request](#request)
5. [Đọc HTTP response](#response)
6. [Tra cứu trường log F5](#truong-f5)
7. [Kiểm tra dữ liệu còn đủ hay đã bị biến đổi](#kiem-tra)
8. [Ghi nhận case và bàn giao](#ban-giao)
9. [Tài liệu tra cứu](#nguon)

<a id="doc-log"></a>

## 1. Đọc một cảnh báo F5

### Bắt đầu trong vài phút

1. **Chọn môi trường làm việc.** Kiểm tra SHA-256 trong `SHA256SUMS`. Trên Windows x64, giải nén toàn bộ ZIP portable rồi mở `OpenSuite\OpenSuite.exe`. Trên Linux x64, chạy `chmod +x opensuite-linux-x64.appimage && ./opensuite-linux-x64.appimage`. Chọn **Temporary project in memory** rồi **Next**. Đọc log không cần cài CA vào trình duyệt.
2. **Giữ lại bản gốc.** Lấy raw event từ F5 hoặc SIEM ở chế độ giữ nguyên ký tự. Ghi múi giờ, nguồn thu thập, thời điểm, policy, support ID. Làm việc trên bản sao được phép dùng. Không chụp màn hình thay cho xuất text nếu cần so sánh dấu cách hoặc xuống dòng.
3. **Mở bản xem.** Vào **Repeater** (mặc định Ctrl+Shift+R trên Windows/Linux). Nếu thấy trang giới thiệu, bấm dấu × **Close this page**. Dùng tab trống số 1 hoặc chọn **+ → New HTTP tab**. Tại **Request → Raw Log**, bấm **Paste** hoặc Ctrl+V. Khi thấy **SELECT_EVENT**, chọn **Choose event** theo số thứ tự và vị trí trong bản dán. Xác minh thời gian và ID trong **Event fields** trước khi kết luận.
4. **Đối chiếu.** Xem Raw để đọc nguyên văn, Pretty để hiểu cấu trúc và Hex để kiểm tra ký tự khó thấy. Kiểm tra tên miền quan sát được, VIP, chuỗi proxy và nội dung còn thiếu. Xem log không cần bấm Send.
5. **Xác nhận kết quả.** Tra cùng khoảng thời gian ở CDN, load balancer, API gateway, ứng dụng hoặc hệ thống xác thực. Dùng request ID nếu biết thành phần nào tạo ID. Chỉ ghi nhận kết quả nghiệp vụ khi có bằng chứng.

### Một log thực hành

Dòng dưới dùng quy ước `\r\n` của lớp log để biểu diễn CRLF. Các địa chỉ, số ID và tên máy đều là dữ liệu minh họa.

```text
<134>Dec 30 07:15:02 waf-lab ASM:support_id="18205860747014045721",request_status="passed",response_code="200",ip_client="192.0.2.20",dest_ip="198.51.100.20",dest_port="443",protocol="HTTPS",request="GET /report?tag=a%2Bb&tag=c+d&empty= HTTP/1.1\r\nHost: portal.example.test\r\nX-Forwarded-For: 203.0.113.9, 192.0.2.10\r\nX-Trace: one\r\nX-Trace: two\r\n\r\n"
```

Phần HTTP quan sát được sau khi gỡ đúng một lớp escape của ví dụ này là

```http
GET /report?tag=a%2Bb&tag=c+d&empty= HTTP/1.1
Host: portal.example.test
X-Forwarded-For: 203.0.113.9, 192.0.2.10
X-Trace: one
X-Trace: two

```

| Câu hỏi | Kết quả đọc được |
|---|---|
| Đang truy cập dịch vụ nào? | `Host` ghi `portal.example.test`. Metadata F5 ghi HTTPS và đích `198.51.100.20:443`. Cần thông tin virtual server để xác định backend. |
| Có những IP nguồn nào? | `ip_client` là `192.0.2.20`. XFF liệt kê `203.0.113.9` và `192.0.2.10`. Mục 3 giải thích điều kiện để quy nguồn. |
| Có mất ký tự khi parse không? | Theo quy ước của ví dụ, HTTP dài 146 byte ASCII, kết thúc bằng hai CRLF và body dài 0. Còn hai `X-Trace`, hai `tag`, dấu cộng và `empty=`. |
| Tải báo cáo thành công chưa? | WAF ghi passed, mã 200. Chưa có nội dung response, số byte thực trả hay audit log tải báo cáo. |
| Có biết múi giờ không? | Tiền tố chỉ ghi tháng, ngày, giờ. Cần tra collector và cấu hình nguồn để xác định năm, múi giờ. |

<a id="chon-tab"></a>

## 2. Chọn tab và cách làm việc

Tên và vị trí có thể thay đổi theo phiên bản. Kiểm tra **About** nếu giao diện khác hướng dẫn. Các tab lịch sử trong Open Suite chỉ có dữ liệu khi dự án đã thu thập hoặc nạp dữ liệu liên quan. Dán một dòng F5 không tự tạo lịch sử của cả phiên web.

| Tab | Khi nào dùng trong ca trực | Điều cần lưu ý |
|---|---|---|
| Dashboard | Xem tác vụ đang chạy, vấn đề được ghi nhận và event log của công cụ. | Phân biệt sự kiện của công cụ với cảnh báo SIEM. |
| Target | Đối chiếu site map, service và phạm vi đã cấu hình. | Quyền kiểm tra theo quy trình của đơn vị. Domain trong log chỉ là giá trị quan sát. |
| Proxy | Đọc HTTP history và WebSocket history của phiên lab đã thu. | Bật intercept có thể giữ luồng trình duyệt. Không cần bật để đọc log F5. |
| Repeater | Xem các thành phần request và response theo tab. Bản custom thêm Raw Log cho dữ liệu F5. | Chế độ thông thường có thể gửi request thật. Phân tích lịch sử ở chế độ xem log. |
| Decoder | Thử diễn giải riêng một đoạn có encoding trên bản sao. | So với nguyên văn và ghi rõ từng phép biến đổi. Một chuỗi có thể có nhiều cách hiểu. |
| Comparer | So hai request hoặc response theo từ hoặc byte. | So cùng lớp biểu diễn. Pretty có thể thêm thụt dòng. |
| Logger | Kiểm tra lưu lượng do công cụ thấy hoặc tạo trong project. | Có thể chứa thông tin bí mật. Không dùng làm bằng chứng duy nhất của phiên từ F5. |
| Organizer | Ghi chú và nhóm các mẫu đã được phép lưu. | Ưu tiên bản đã che dữ liệu. Kiểm tra phạm vi lưu project. |
| Locator | Tìm đường dẫn, ID hay tham số trong dữ liệu đã thu. | Dùng ID cùng thời gian, method và host để giảm nhầm lẫn. |
| Scanner | Đọc phát hiện từ đánh giá đã được phê duyệt. | Khởi chạy quét tạo lưu lượng chủ động. |
| Intruder | Nhận biết các tác vụ gửi nhiều biến thể của request. | Không cần cho quy trình đọc log. Có thể làm thay đổi dữ liệu, tăng tải hoặc khóa tài khoản. |
| Collaborator | Đọc kết quả tương tác ngoài băng của bài kiểm tra được phép. | Có thể liên hệ dịch vụ bên ngoài. Không chuyển dữ liệu khách hàng sang đó. |
| Sequencer | Xem phân tích thống kê trên tập mẫu token dùng trong lab. | Việc thu mẫu chủ động có thể gửi request. Một thống kê đơn lẻ không đủ kết luận an toàn. |
| Agents | Kiểm tra tích hợp MCP và nhật ký gọi công cụ nếu được bật. | Hạn chế quyền truy cập vào project có dữ liệu khách hàng. |
| Extensions | Kiểm tra tiện ích và script đang nạp. | Tiện ích có thể đọc hoặc sửa dữ liệu. Chỉ dùng thành phần đã được duyệt. |
| Discover | Xem hướng dẫn và lộ trình tính năng. | Phân biệt tính năng đã triển khai với mục còn trên roadmap. |

### Các chế độ hiển thị

| Chế độ | Nên xem gì |
|---|---|
| Raw Log • custom | Toàn bộ event nhận được, lớp bọc, trạng thái, cảnh báo và giá trị đích có nguồn gốc rõ ràng. |
| Raw | Dòng đầu, thứ tự header, dấu phân cách, query và body như phần HTTP được trích. |
| Pretty | JSON, XML hoặc văn bản đã trình bày cho dễ đọc. Dùng Raw để đối chiếu khoảng trắng và escape. |
| Hex | Byte của dữ liệu editor đang giữ. CRLF là `0D 0A`, LF là `0A`, chuỗi chữ `\r\n` là `5C 72 5C 6E`. |
| Headers | Xem các dòng header theo thứ tự nếu đã bật view trong **Settings → User interface → Message editor**. Xem lại Raw để kiểm tra dấu phân cách. |
| Diff phía Response của draft | Đối chiếu phản hồi với lịch sử của tab. Trong chế độ offline, cả response lẫn Diff được ẩn. |
| Render phía Response | Trình bày nội dung phản hồi ở editor thông thường. Chế độ Raw Log chỉ trình bày văn bản. |

### Làm việc trong Raw Log

Khi thấy **Request / Offline**, thanh Send và đích kết nối đã được ẩn. Dán xong, đợi khoảng 250 ms sau lần sửa cuối. **Select all** (Ctrl+A) chọn đầu vào, **Undo** (Ctrl+Z) hoàn tác thao tác nhập, **Parse again** đọc lại và bỏ lựa chọn trước. Chọn **Open Raw** để đọc kết quả. Bấm **Raw Log** để xem lại đầu vào. Chỉnh log sẽ xóa kết quả cũ ngay, kể cả khi lần đọc mới thất bại.

**Observed target** liệt kê Host, Port, Scheme cùng từng nguồn. Đối chiếu cả nhóm **Event fields** ở dưới. Địa chỉ kết nối của draft giữ nguyên. Cổng 443 một mình chưa đủ để xác định HTTPS. Nếu các nguồn xung đột, cả ba ô tóm tắt để trống và các dòng nguồn vẫn còn. Dấu `@` chỉ vị trí bắt đầu tính từ 0 trong lớp văn bản tương ứng. Với JSON dạng mảng, dùng thêm chỉ số phần tử. **Warnings** nêu dấu hiệu mất dữ liệu, ký tự thay thế, framing hoặc nguồn không rõ.

**Clear** bỏ cả nội dung lẫn lịch sử Undo. **Back to draft** hủy phiên xem và đưa bạn về draft, target, lịch sử, response cũ. Đóng tab hay đổi project cũng bỏ log. **Duplicate tab** và **Reopen closed tab** chỉ lấy request của draft. Khi một tab đang xem log, thao tác gửi cả nhóm có tab đó sẽ dừng. Trở về draft rồi kiểm tra lại đích trước bất cứ thao tác gửi nào.

Chế độ này không đưa bằng chứng vào project, Logger, lịch sử clipboard của editor hay extension. Clipboard hệ điều hành, trình quản lý clipboard và công cụ chụp màn hình vẫn thuộc môi trường làm việc. Dùng máy cách ly nếu cần cấm toàn bộ kết nối. Những hoạt động khác của Open Suite như kiểm tra cập nhật khi khởi động, proxy, tác vụ có sẵn, tiện ích và trình duyệt vẫn có thể tạo lưu lượng.

### Định dạng và giới hạn

| Đầu vào | Cách kiểm tra |
|---|---|
| Syslog có `ASM:` | Các cặp `key="value"` ngăn bằng dấu phẩy ngoài chuỗi. Bỏ một lớp escape kiểu JSON. Chấp nhận nhiều event cách dòng. |
| JSON | Object có `request`, object lồng trong `event`, mảng event hoặc `raw_event` dạng chuỗi. Trường có khóa trùng bị từ chối. |
| CSV | Dòng đầu là tên cột. Dấu nháy kép lặp bên trong ô biểu diễn một dấu nháy. Có thể có ô nhiều dòng và `raw_event` chứa ASM. |
| Chỉ có metadata | Đọc từng trường trong **Event fields**. Giữ trống phần HTTP khi thiếu `request`. Nội dung `response` và `headers` không thay thế request. |

Giới hạn mỗi lần dán là 1.048.576 đơn vị UTF-16 và 100 event, tối đa 4 lớp bọc, 16 mức lồng JSON, 1.024 trường mỗi event và 4.096 dòng header. Chia theo ranh giới event nếu vượt giới hạn. Với profile riêng, CEF hoặc dữ liệu không rõ cách escape, giữ bản gốc và yêu cầu cấu hình logging cùng bản export nguyên dạng. So với [10 ví dụ tổng hợp và đáp án](../tests/fixtures/f5-synthetic/README.md).

<a id="dia-chi"></a>

## 3. Xác định client, domain và đích kết nối

**Bắt đầu từ điểm quan sát.** Mỗi proxy có thể nhận một kết nối rồi tạo kết nối khác. Vì vậy cùng một giao dịch có thể có nhiều cặp IP và port hợp lệ. Tách dữ liệu thành bốn nhóm trước khi kết luận.

| Nhóm | Trường hoặc khái niệm | Trả lời câu hỏi gì? | Giới hạn |
|---|---|---|---|
| Kết nối | Target của Repeater | Công cụ được cấu hình kết nối tới host, port, giao thức nào? | Có thể khác Host. Nếu dùng proxy, peer thực tế đầu tiên có thể là proxy đó. |
| Kết nối | Peer TCP / source IP | Máy nào ở đầu bên kia kết nối tại điểm đang quan sát? | Có thể là NAT, CDN, reverse proxy hoặc load balancer. |
| Kết nối | `ip_client`, `src_port` | F5 báo nguồn nào cho event này? | Kiểm tra loại log, điểm thu, cấu hình Trust XFF và mapping SIEM trước khi coi đây là peer vật lý. |
| Kết nối | `dest_ip`, `dest_port` | F5 ghi nhận dịch vụ đích ở IP và cổng nào? | Thường là VIP. Chưa đủ để xác định pool member thực xử lý. |
| Kết nối | VIP / virtual server | Địa chỉ dịch vụ tại load balancer và cấu hình tiếp nhận lưu lượng là gì? | Một VIP có thể phục vụ nhiều tên miền. |
| Kết nối | Pool member / backend | Node ứng dụng nào được chọn phía sau cân bằng tải? | Xem log chọn pool, ánh xạ kết nối hoặc access log backend. |
| Kết nối | NAT / SNAT | Thành phần nào đã dịch địa chỉ hay cổng? | Cần thời gian, giao thức và ánh xạ hai phía. Một IP công cộng có thể đại diện nhiều máy. |
| Tên dịch vụ | DNS A / AAAA | Ở thời điểm và vị trí truy vấn, tên có thể phân giải tới IP nào? | CDN, split DNS, TTL và thay đổi hạ tầng làm kết quả hôm nay khác lúc xảy ra sự kiện. |
| Tên dịch vụ | TLS SNI | Client khai báo tên nào khi bắt tay TLS, nếu có thể quan sát? | Nằm ở tầng TLS. Không mặc định bằng Host. TLS có thể kết thúc tại CDN hoặc WAF. |
| Tên dịch vụ | `Host` | Tên hoặc IP và port tùy chọn trong HTTP/1.x là gì? | Giá trị do bên gửi cung cấp. Không phải địa chỉ nguồn hay bằng chứng quyền sở hữu. |
| Tên dịch vụ | `:authority` | HTTP/2 đang định danh authority nào? | Có thể gồm port. Kiểm tra xung đột nếu log còn có Host. |
| Chuyển tiếp | `X-Forwarded-For`, viết tắt XFF | Các bên trung gian khai báo chuỗi IP nào? | Độ tin cậy phụ thuộc proxy đã ghi, nối hoặc ghi đè giá trị như thế nào. |
| Chuyển tiếp | `x_forwarded_for_header_value` | Profile F5 đã xuất thông tin XFF nào? | So với các dòng XFF thực thấy và cấu hình xử lý header. |
| Chuyển tiếp | `Forwarded` | `for` chỉ bên gửi trước đó, `by` chỉ proxy, `host` và `proto` mô tả chặng trước. | Cú pháp có dấu nháy, IPv6, giá trị ẩn danh hoặc unknown. Mỗi phần tử có thể thiếu trường. |
| Chuyển tiếp | `X-Real-IP` | Một proxy chọn ghi địa chỉ nào? | Thường là một giá trị, phụ thuộc cấu hình của proxy đó. |
| Chuyển tiếp | `X-Forwarded-Host` | Tên host trước khi proxy thay đổi là gì theo lời proxy? | So cấu hình tin cậy và Host ở chặng kế tiếp. |
| Chuyển tiếp | `X-Forwarded-Proto`, `X-Forwarded-Port` | Scheme và port ở chặng trước là gì theo lời proxy? | HTTPS ở ngoài có thể chuyển thành HTTP bên trong. |
| Quản trị | `unit_hostname`, `management_ip_address` | Thiết bị F5 nào sinh log và IP quản trị của thiết bị là gì? | Tách khỏi tên miền của ứng dụng, địa chỉ khách và VIP. |

### Ví dụ áp dụng với chuỗi XFF ở mục 1

Giả sử log kết nối xác nhận peer trực tiếp của F5 là `192.0.2.20`. Đội hạ tầng xác nhận `192.0.2.20` và `192.0.2.10` là hai proxy được quản lý, đường vào buộc qua chúng và chúng ghi đúng địa chỉ đã quan sát. XFF trong request là `203.0.113.9, 192.0.2.10`.

1. Xác minh peer `192.0.2.20` thuộc nhóm proxy tin cậy. Nếu đường vào cho phép kết nối trực tiếp không qua proxy đã kiểm soát, không dựa vào XFF đơn lẻ để quy nguồn.
2. Đọc các dòng XFF theo thứ tự nhận, sau đó xét chuỗi từ phải sang trái theo chính sách đã xác minh. Địa chỉ `192.0.2.10` thuộc proxy tin cậy nên có thể xét tiếp.
3. `203.0.113.9` là địa chỉ đầu tiên ngoài nhóm proxy đã biết. Có thể ghi đây là **IP nguồn ứng viên tại biên tin cậy**. Nó vẫn có thể là NAT hoặc proxy tiếp theo. Chưa thể gán cho cá nhân cụ thể.
4. Nếu chỉ xác minh được `192.0.2.20`, dừng ở `192.0.2.10`. Nếu chưa xác minh được cả peer trực tiếp, ghi riêng peer và chuỗi khai báo, đánh dấu **chưa đủ căn cứ xác định client gốc**.

Không áp dụng cố định quy tắc lấy IP đầu tiên hoặc IP công cộng đầu tiên. Đối chiếu log CDN, proxy và NAT cùng thời điểm. Nếu hệ thống dùng header tùy chỉnh, kiểm tra thành phần nào được phép đặt header đó.

**Điểm dễ nhầm** - Trong `GET /report HTTP/1.1`, phần `/report` gọi là *request-target*. Nó là phần chỉ tài nguyên trong dòng request. Còn **Target** trong giao diện Repeater là cấu hình đích kết nối. Một log có thể cho biết đường dẫn và Host mà vẫn chưa cho biết IP backend.

<a id="request"></a>

## 4. Đọc HTTP request

Với HTTP/1.1 dạng văn bản, đọc dòng đầu, đến các header, một dòng trống rồi phần body nếu có. Trong HTTP/2, thông tin tương đương nằm trong frame và pseudo-header. Bản text do công cụ hiển thị có thể là biểu diễn đã chuyển đổi.

| Thành phần | Cách hiểu khi điều tra |
|---|---|
| Method | GET thường lấy dữ liệu. HEAD yêu cầu phần đầu tương tự GET. POST gửi dữ liệu để xử lý. PUT yêu cầu tạo hoặc thay thế, PATCH cập nhật một phần, DELETE yêu cầu xóa. OPTIONS hỏi khả năng hỗ trợ và có thể xuất hiện trong CORS preflight. Xác minh nghiệp vụ theo ứng dụng. |
| Request-target | Thường là path và query. Có thể là URI đầy đủ qua proxy, authority với CONNECT hoặc dấu `*` cho OPTIONS. Phần fragment sau `#` của URL trình duyệt thường không đi trong HTTP request. |
| Path, query | `/report?tag=a%2Bb&tag=c+d&empty=` có path `/report` và ba cặp tham số. Giữ cả hai `tag`. `flag` và `flag=` có thể được ứng dụng xử lý khác nhau. |
| HTTP version | `HTTP/1.1` chỉ phiên bản HTTP. HTTPS cho biết sử dụng TLS ở chặng được mô tả. HTTP/2 thường có `:method`, `:scheme`, `:authority`, `:path`. |
| Header | Tên field HTTP không phân biệt hoa thường. Giữ nguyên chữ gốc, thứ tự và các dòng lặp khi lưu bằng chứng. Không tự gộp tất cả về một giá trị. |
| Body | Xác định ranh giới từ framing, rồi đối chiếu kiểu nội dung và encoding. Body có thể là JSON, XML, form, tệp hoặc binary. |

### Các header thường gặp trong request

| Trường | Ý nghĩa | Lưu ý cho SOC |
|---|---|---|
| `Host`, `:authority` | Dịch vụ logic cần truy cập. | So sánh với VIP và thông tin định tuyến ở mục 3. |
| `User-Agent`, `Sec-CH-UA` | Chuỗi mô tả client và gợi ý trình duyệt. | Có thể bị thay đổi. Không đủ định danh thiết bị. |
| `Accept`, `Accept-Language` | Kiểu nội dung và ngôn ngữ mong muốn. | Giá trị `q` thể hiện mức ưu tiên. Giúp giải thích phản hồi khác nhau. |
| `Accept-Encoding` | Dạng mã hóa nội dung phía client chấp nhận như gzip hoặc br. | Xem `Content-Encoding` để biết dạng thực tế được trả. |
| `Authorization` | Thông tin xác thực của request, thường có scheme Basic hoặc Bearer. | Che toàn bộ bí mật. Có header chưa chứng minh thông tin xác thực còn hiệu lực. |
| `Proxy-Authorization` | Xác thực với proxy. | Tách khỏi tài khoản của ứng dụng. Không đưa giá trị vào ticket. |
| `Cookie` | Cặp tên và giá trị client gửi lại. | Có thể chứa session, thiết lập, CSRF token. Chỉ lưu tên nếu đủ dùng. |
| `Origin` | Nguồn khởi tạo theo scheme, host và port. Có thể là `null` hoặc vắng mặt. | Dùng khi đối chiếu CORS. Không dùng làm IP nguồn. |
| `Referer` | URL tham chiếu nếu chính sách trình duyệt cho phép. | Có thể bị rút gọn hay thiếu. Query có thể chứa dữ liệu riêng tư. |
| `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest` | Quan hệ site, kiểu fetch và nơi dùng nội dung. | Dùng để bổ sung ngữ cảnh cho lưu lượng trình duyệt. |
| `Access-Control-Request-Method`, `Access-Control-Request-Headers` | Method và header mà trình duyệt muốn dùng ở bước tiếp theo. | Preflight OPTIONS xuất hiện chưa chứng minh request nghiệp vụ đã được gửi. |
| `Content-Type` | Kiểu dữ liệu, đôi khi kèm charset hoặc boundary. | Đối chiếu với cấu trúc body thực thấy. |
| `Content-Length` | Độ dài nội dung tính bằng octet trong trường hợp áp dụng. | Đếm byte tại đúng lớp. Chuỗi Unicode có thể dài hơn số ký tự. |
| `Content-Encoding` | Phép mã hóa áp dụng lên nội dung, chẳng hạn gzip. | Body sau giải nén có độ dài khác. Ghi rõ lớp đã quan sát. |
| `Transfer-Encoding`, `Trailer` | Cách chuyển message trên chặng HTTP/1.1 và trường có thể xuất hiện sau nội dung. | Với chunked, phân biệt dữ liệu đã bỏ khung với dữ liệu nguyên khung. CL và TE cùng xuất hiện cần gắn cờ. |
| `Connection`, `Upgrade` | Thông tin của một chặng kết nối và yêu cầu đổi giao thức. | Có thể bị proxy loại bỏ. Không áp dụng nguyên xi cho HTTP/2. |
| `Expect` | Client chờ điều kiện trước khi gửi tiếp, ví dụ `100-continue`. | Có thể thấy header mà chưa có toàn bộ body. |
| `Range`, `If-Range` | Yêu cầu một phần tài nguyên, có thể kèm điều kiện. | Đối chiếu HTTP 206 và Content-Range trước khi tính dữ liệu đã tải. |
| `If-None-Match`, `If-Modified-Since` | Kiểm tra bản cache còn phù hợp qua ETag hoặc thời gian. | Có thể dẫn tới 304 và không có body mới. |
| `If-Match`, `If-Unmodified-Since` | Điều kiện để tránh cập nhật nhầm phiên bản. | Có thể thấy 412 khi điều kiện không còn đúng. |
| `Cache-Control`, `Pragma` | Chỉ thị cache. Pragma là cơ chế cũ. | `no-cache` thường yêu cầu kiểm tra lại trước khi tái sử dụng. `no-store` yêu cầu không lưu. |
| `X-Request-ID`, `X-Correlation-ID`, `traceparent`, `tracestate` | Liên kết các sự kiện qua dịch vụ. | Xác định nơi cấp ID và chặng nào có thể ghi đè. Không coi là bằng chứng xác thực. |
| `Idempotency-Key`, `X-CSRF-Token`, `X-API-Key` | Tùy ứng dụng, hỗ trợ chống lặp giao dịch, chống giả mạo yêu cầu hoặc nhận diện API client. | Không suy ra backend đã kiểm tra chỉ từ sự hiện diện của header. Che giá trị. |
| `Forwarded`, `X-Forwarded-*`, `Via` | Khai báo đường đi qua proxy. | Via có thể cho biết giao thức và bên trung gian. Xem điều kiện tin cậy tại mục 3. |

### Cách đọc body theo định dạng

- **JSON.** Giữ dấu nháy, số, giá trị `null`, khóa trùng và escape. Pretty có thể làm mất một khóa trùng. Trong chuỗi JSON, hai ký tự `\n` có thể là biểu diễn xuống dòng của ứng dụng. Chúng vẫn phải hiện nguyên trong Raw.
- **Form URL-encoded.** Ở bước diễn giải form, `+` thường biểu diễn khoảng trắng, `%2B` biểu diễn dấu cộng. Không áp quy ước này cho mọi URI. `%252F` sau một lần percent-decode là `%2F`. Ghi rõ dừng ở lớp nào.
- **Multipart.** Đọc boundary trong Content-Type, sau đó từng phần với Content-Disposition, name, filename và kiểu nội dung. Giữ các dòng trống, không mở tệp đính kèm không tin cậy.
- **XML, HTML và binary.** Xem dưới dạng text hoặc Hex trong môi trường cách ly. Không tải thực thể ngoài hoặc tự động render. Nếu collector đã đổi binary sang ký tự thay thế, ghi nhận phần thiếu.

<a id="response"></a>

## 5. Đọc HTTP response

Một phản hồi giả lập minh họa tình huống HTTP 200 nhưng ứng dụng báo không thành công. Nội dung JSON dài 33 byte ASCII khi chưa tính ký tự xuống dòng của trình soạn thảo.

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 33
Cache-Control: no-store
X-Request-ID: demo-42

{"ok":false,"reason":"not_ready"}
```

HTTP/1.1 có version, mã trạng thái và phần mô tả có thể để trống. HTTP/2 dùng `:status`. Dựa vào mã, body và ngữ cảnh, đồng thời xác minh tầng nào sinh phản hồi. WAF, CDN, cache và ứng dụng đều có thể tạo response.

| Nhóm mã | Cách đọc nhanh |
|---|---|
| 1xx | 100 cho biết có thể tiếp tục gửi. 101 cho biết đổi giao thức. Tìm phản hồi cuối khi phù hợp. |
| 2xx | 200 yêu cầu thành công theo ngữ nghĩa HTTP. 201 đã tạo tài nguyên, 202 đã nhận để xử lý, 204 không có nội dung, 206 chỉ trả một phần. Đọc kết quả nghiệp vụ riêng. |
| 3xx | 301/302 thường chuyển hướng, 303 chỉ đến tài nguyên khác để lấy kết quả, 307/308 giữ method khi chuyển hướng. 304 cho phép dùng bản đã lưu. Kiểm tra Location và các sự kiện tiếp theo. |
| 4xx | 400 yêu cầu không hợp lệ, 401 thiếu thông tin xác thực hợp lệ, 403 từ chối, 404 không tìm thấy hoặc không tiết lộ. 405 sai method, 409 xung đột, 413 nội dung quá lớn, 415 sai kiểu dữ liệu, 422 không xử lý được nội dung, 429 vượt giới hạn. |
| 5xx | 500 lỗi phía máy chủ, 502 gateway nhận phản hồi không hợp lệ, 503 dịch vụ chưa sẵn sàng, 504 gateway chờ quá hạn. Xác định tầng sinh lỗi trước khi quy trách nhiệm. |
| `response_code="0"` trong F5 | Giá trị metadata có thể gặp khi bị chặn và không có mã backend phù hợp. Không có HTTP status 0. Kiểm tra request_status và log liên quan. |

### Header phản hồi cơ bản và nâng cao

| Trường | Ý nghĩa khi đối chiếu |
|---|---|
| `Date`, `Server` | Thời gian tạo phản hồi và thông tin phần mềm được công bố. Có thể do proxy tạo hoặc sửa. |
| `Content-Type`, `Content-Length`, `Content-Encoding` | Kiểu nội dung, độ dài và cách mã hóa. Với HEAD hoặc 304 có thể thấy Content-Length nhưng không có body tương ứng. |
| `Content-Disposition` | Gợi ý hiển thị hoặc tải xuống, có thể kèm tên file. Chưa đủ bằng chứng client đã lưu tệp. |
| `Content-Range`, `Accept-Ranges` | Phần byte được trả và khả năng hỗ trợ yêu cầu theo khoảng. Chú ý các khoảng trùng nhau khi tổng hợp. |
| `Location` | URL tham chiếu tiếp theo hoặc vị trí tài nguyên mới. Không tự mở URL lấy từ log. |
| `Set-Cookie` | Máy chủ đề nghị lưu cookie. Giữ từng dòng riêng. Đọc Domain, Path, Expires, Max-Age, Secure, HttpOnly và SameSite. Dấu phẩy trong Expires không phải điểm tách cookie. |
| `WWW-Authenticate`, `Proxy-Authenticate` | Cơ chế challenge của dịch vụ hoặc proxy, thường gắn với 401 hoặc 407. |
| `Allow`, `Retry-After` | Method được hỗ trợ hoặc thời gian được khuyến nghị chờ, thường gặp với 405, 429 hay 503. |
| `Cache-Control`, `Expires`, `Age`, `Vary` | Quy tắc tái sử dụng cache, lúc hết hạn, tuổi phản hồi và header dùng để chọn biến thể. |
| `ETag`, `Last-Modified` | Dấu nhận diện phiên bản và thời điểm sửa. Đối chiếu với các header điều kiện của request. |
| `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers` | Các header cùng tiền tố Access-Control-Allow điều khiển quyền truy cập chéo nguồn của trình duyệt. Đọc cùng Origin và preflight. CORS không quyết định quyền nghiệp vụ của tài khoản. |
| `Access-Control-Expose-Headers`, `Access-Control-Max-Age` | Header mà script có thể đọc và thời gian cache kết quả preflight. |
| `Strict-Transport-Security` | Chỉ thị trình duyệt sử dụng HTTPS cho host theo thời hạn và phạm vi được khai báo. |
| `Content-Security-Policy`, `Content-Security-Policy-Report-Only` | Chính sách tải và thực thi tài nguyên. Biến thể Report-Only dùng để báo cáo vi phạm. |
| `X-Content-Type-Options`, `X-Frame-Options` | Hạn chế suy đoán MIME và nhúng trang trong frame. Đọc thêm chỉ thị frame-ancestors của CSP. |
| `Referrer-Policy`, `Permissions-Policy` | Kiểm soát thông tin tham chiếu và quyền dùng tính năng trình duyệt. |
| `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy` | Lần lượt liên quan đến cách ly ngữ cảnh cửa sổ, điều kiện nhúng và điều kiện tải tài nguyên chéo nguồn. |
| `Via`, `Server-Timing`, `X-Cache`, `X-Request-ID` | Hỗ trợ xác định chặng trung gian, thời gian xử lý, trạng thái cache và đối chiếu giao dịch. X-Cache và X-Request-ID tùy triển khai. |

**Cookie khi điều tra đăng nhập.** Secure giới hạn việc gửi cookie trên kênh bảo mật. HttpOnly hạn chế script đọc cookie qua API trình duyệt. SameSite chi phối khi nào trình duyệt đính kèm cookie trong ngữ cảnh khác site. Một Set-Cookie có thể phục vụ phiên khách chưa đăng nhập. Muốn kết luận đăng nhập thành công, đối chiếu auth event, tài khoản, phiên và hoạt động sau đó.


<a id="truong-f5"></a>

## 6. Tra cứu trường log F5

Các trường sau thường gặp trong log sự kiện ASM. Tên, nội dung, đơn vị và khả năng xuất trường thay đổi theo loại sự kiện, logging profile, phiên bản BIG-IP và cách ánh xạ sang SIEM. Với event tổng hợp bất thường có thể không có request riêng lẻ.

| Trường | Dùng để làm gì |
|---|---|
| `date_time` và tiền tố syslog | Đối chiếu lúc sự kiện xảy ra, lúc thiết bị gửi và lúc collector nhận. Xác minh timezone và độ lệch đồng hồ. |
| `support_id` | Tra cứu event tương ứng trên F5. Giữ dạng chuỗi để tránh mất chữ số khi qua JSON, Excel hoặc SIEM. Dùng kèm thời gian và thiết bị. |
| `unit_hostname`, `management_ip_address` | Xác định thiết bị nguồn và mặt quản trị. |
| `policy_name`, `http_class_name`, `policy_apply_date` | Xác định policy liên quan và thời điểm áp dụng nếu được ghi. Đối chiếu phiên bản tại thời điểm cảnh báo. |
| `request_status` | Hành động WAF áp dụng với request, ví dụ passed hoặc blocked. Đọc cùng policy, chế độ thực thi và violations. |
| `response_code` | Mã phản hồi ứng dụng được F5 ghi trong trường hợp áp dụng. Khi bị chặn, cần tìm riêng phản hồi WAF trả về cho client. |
| `ip_client`, `src_port`, `dest_ip`, `dest_port`, `route_domain` | Bối cảnh mạng. Route domain phân biệt không gian định tuyến, hữu ích khi nhiều vùng trùng IP. |
| `x_forwarded_for_header_value` | Giá trị XFF được log. Xác minh Trust XFF và chuỗi proxy trước khi quy nguồn. |
| `method`, `protocol`, `uri`, `query_string` | Dữ liệu đã tách hỗ trợ tìm kiếm. So với request gốc. Không tự nối query lần hai nếu URI đã chứa query. |
| `request`, `headers`, `response` | Phần HTTP mà profile cung cấp. Field headers có thể là dạng tổng hợp. Field response có thể vắng mặt hoặc chỉ ghi lý do không thu thập. |
| `violations`, `sub_violations`, `violation_details` | Tên, phân loại chi tiết và ngữ cảnh vi phạm. Không mặc định chuỗi khớp chữ ký là toàn bộ payload. |
| `sig_ids`, `sig_names`, `attack_type` | Chữ ký và nhóm hành vi mà WAF nhận diện. Một request có thể khớp nhiều chữ ký. |
| `severity`, `violation_rating` | Mức độ theo sản phẩm hoặc policy. Tách khỏi mức ảnh hưởng thực tế và mức ưu tiên của case SOC. |
| `username`, `session_id` | Định danh trong bối cảnh thiết bị và profile. Không mặc định session_id là cookie hay phiên đăng nhập của ứng dụng. |
| `geo_location`, `ip_address_intelligence` | Dữ liệu bổ sung theo IP. Có thể phản ánh CDN, NAT hoặc VPN. Cần biết IP nào đã được dùng để tra cứu. |

<a id="kiem-tra"></a>

## 7. Kiểm tra dữ liệu còn đủ hay đã bị biến đổi

| Dấu hiệu | Cách kiểm tra và ghi nhận |
|---|---|
| Không có Raw Log | Xác nhận bản custom và mở đúng tab HTTP phía Request trong Repeater. Nếu cửa sổ hẹp, cuộn hàng tên view. |
| Parse ra một dòng dài | So sánh CRLF thật và chuỗi escape. Xác định lớp CSV, JSON hoặc syslog trước khi bỏ escape. Giữ nguyên bản nhập. |
| Body JSON có `%22` | Kiểm tra bản gốc tại F5 và đầu ra collector. `%22` có thể thuộc ứng dụng hoặc lớp xuất. Nếu chưa phân biệt được, giữ nguyên và ghi nhận hai khả năng. |
| Body chỉ còn 4 byte trong khi Content-Length là 12 | Nếu có đủ căn cứ đây là body HTTP/1.1 nguyên dạng với framing theo Content-Length, ghi thiếu 8 byte so với khai báo. Chưa xác định mất ở client, WAF hay SIEM. Không bù byte hoặc sửa header. |
| Vừa có Transfer-Encoding vừa có Content-Length, hoặc độ dài mâu thuẫn | Giữ nguyên các dòng. Ghi nhận framing không nhất quán. So sánh với log của từng chặng và dấu hiệu collector đã bỏ chunk. |
| Header đủ nhưng không có body | Kiểm tra method, framing, logging profile, masking, mức giới hạn và trường riêng của SIEM. Phân biệt body rỗng đã biết với body không được ghi. |
| Nhiều request trong một lần dán | Tách theo event dựa trên cấu trúc export. Không coi mọi xuống dòng là ranh giới vì CSV, JSON và body có thể nhiều dòng. |
| Chỉ có URI, method và IP | Ghi nhận metadata. Không thể biết đầy đủ Host, phiên bản HTTP, header, cookie hoặc body nếu nguồn không cung cấp. |
| Raw và Pretty khác nhau | So Raw và Hex của cùng snapshot. Kiểm tra formatter, charset và ký tự cuối. Dùng bản gốc để kết luận. |
| Domain khác IP hoặc SNI | Kiểm tra virtual hosting, TLS termination, proxy rewrite, DNS lịch sử và điểm quan sát. Nhiều host dùng chung một IP là bình thường. |
| WAF blocked nhưng có HTTP 200 ở nguồn khác | So support ID, timestamp, chặng sinh response và request ID. Có thể đó là trang thông báo, phản hồi của proxy hoặc một giao dịch khác. |

### Đọc trạng thái của bản custom

**EXTRACTED** nghĩa là đã tách được nội dung trong log. **PARTIAL** có dấu hiệu thiếu hoặc bị che. **AMBIGUOUS** có nhiều cách diễn giải. **METADATA_ONLY** chỉ có các trường rời. **SELECT_EVENT** yêu cầu chọn một bản ghi. **UNSUPPORTED** chưa có quy tắc phù hợp. Không trạng thái nào tự chứng minh request giống từng byte trên đường truyền.

### Dùng AI khi được phép

1. Chọn một event đã đọc được, bấm **AI Assist**. Khung trên chỉ chứa ví dụ giả, tên lớp bọc, ID phiên mới và tên trường cho phép (`request`, `http_request`, `raw_request`). Danh sách rỗng nghĩa là không có ứng viên an toàn. Xem lại nội dung. Nếu đơn vị không cho phép chia sẻ, bấm **Close**.
2. **Copy prompt & open ChatGPT** ghi đè clipboard và yêu cầu hệ điều hành mở riêng trang chủ ChatGPT. Trên Windows và Linux, kết quả tùy thuộc trình duyệt mặc định, môi trường desktop và chính sách mạng. Nếu trang không mở, prompt vẫn được sao chép khi clipboard khả dụng. Bạn tự dán và gửi. Không dán thêm log, cookie, IP, tên miền, thông tin tài khoản hoặc ID giao dịch.
3. Dán JSON trả về ở khung dưới, bấm **Import AI result**. Giới hạn 4.096 ký tự và 6 cảnh báo ngắn. Chỉ ID trường trong phiên hiện tại và đúng lớp bọc mới được xét. Khi có thay đổi, so sánh bản hiện tại và ứng viên lấy từ dữ liệu cục bộ theo vị trí byte khác đầu tiên. Chỉ **OK** mới đổi bản xem. **Cancel**, kết quả không chắc chắn hoặc sai schema giữ nguyên bản trước. **Parse again** khôi phục cách tách ban đầu.

Theo [hướng dẫn ChatGPT Web](https://help.openai.com/en/articles/9125172-the-chatgpt-home-page), khả năng sử dụng khi chưa đăng nhập tùy khu vực và mạng. Không có cơ chế chính thức được xác minh để ứng dụng nhúng phiên Web, ép chế độ riêng tư, điền sẵn rồi lấy phản hồi tự động. Bản custom không dùng API, đọc cookie hay điều khiển DOM. Cửa sổ riêng tư vẫn để dịch vụ nhận nội dung bạn gửi. AI không thể khôi phục phần chưa từng ghi.

<a id="ban-giao"></a>

## 8. Ghi nhận case và bàn giao

### Mẫu ghi nhanh

| Mục | Thông tin cần điền |
|---|---|
| Thời gian và nguồn | Thời điểm, timezone, tên nguồn thu, thiết bị, support ID, policy và vị trí lưu bằng chứng được phép. |
| Địa chỉ | Peer đã xác minh, ip_client, chuỗi XFF, danh sách proxy tin cậy, IP ứng viên và bằng chứng cho việc quy nguồn. |
| Dịch vụ | Host, port, SNI nếu có, VIP, backend đã xác minh hay còn thiếu. |
| HTTP | Method, path đã che dữ liệu, nhóm tham số, content type, độ dài khai báo và quan sát, tình trạng trích xuất. |
| Quyết định WAF | Hành động, violation, signature, severity và phần dữ liệu khớp đã che. |
| Kết quả | HTTP status theo từng chặng, nguồn tạo phản hồi, kết quả nghiệp vụ, bằng chứng ủng hộ và giới hạn. |
| Bước tiếp theo | Log còn thiếu, đơn vị cần đối chiếu, khoảng thời gian và mã tương quan. |

**Ví dụ kết luận cho mục 1**

> WAF ghi nhận GET tới `portal.example.test/report` qua VIP `198.51.100.20:443`, trạng thái passed, mã phản hồi 200. Log có hai địa chỉ trong XFF. Cần đối chiếu cấu hình proxy để xác nhận IP nguồn. Hiện chưa có nội dung phản hồi và audit log tải báo cáo nên chưa đủ căn cứ kết luận người dùng đã nhận được tệp.

Trước khi bàn giao, rà lại ảnh chụp, clipboard và file đính kèm. Chỉ đưa vào ticket thông tin cần thiết. Giữ bản gốc tại nơi lưu chứng cứ theo quy định của đơn vị.

<a id="nguon"></a>

## 9. Tài liệu tra cứu

- **Open Suite** - [Danh sách công cụ và cách chạy](https://github.com/open-web-security/open-suite), [hướng dẫn đóng gói](https://github.com/open-web-security/open-suite/blob/main/MAINTAINING.md), [mô hình dữ liệu HTTP](https://github.com/open-web-security/open-suite/blob/main/CONTRACT.md).
- **F5 BIG-IP** - [Trường trong các nhóm sự kiện ASM](https://techdocs.f5.com/en-us/bigip-15-0-0/external-monitoring-of-big-ip-systems-implementations/event-messages-and-attack-types.html), [cấu hình ghi log](https://techdocs.f5.com/en-us/bigip-15-0-0/big-ip-asm-implementations/logging-application-security-events.html), [Trust XFF và thiết lập policy](https://techdocs.f5.com/en-us/bigip-21-1-0/big-ip-asm-implementations/changing-security-policy-settings.html). Chọn đúng phiên bản triển khai trước khi áp dụng.
- **HTTP** - [RFC 9110 về ngữ nghĩa](https://www.rfc-editor.org/rfc/rfc9110.html), [RFC 9111 về cache](https://www.rfc-editor.org/rfc/rfc9111.html), [RFC 9112 về HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html), [RFC 9113 về HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html).
- **Địa chỉ và proxy** - [RFC 7239 về Forwarded](https://www.rfc-editor.org/rfc/rfc7239.html), [MDN về X-Forwarded-For](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For), [RFC 6066 về TLS SNI](https://www.rfc-editor.org/rfc/rfc6066.html#section-3).
- **Tra header khác** - [IANA HTTP Field Name Registry](https://www.iana.org/assignments/http-fields) và [MDN HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers). Header riêng của ứng dụng cần đối chiếu tài liệu của hệ thống đó.
