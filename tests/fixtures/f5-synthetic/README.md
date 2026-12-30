# Bộ mẫu đối chiếu F5 • 10 tình huống giả lập

Bộ dữ liệu này dành cho kiểm thử ngoại tuyến, không lấy từ khách hàng. Dùng bản export ẩn danh của hệ thống thực để xác minh thêm từng logging profile. Không kết luận hỗ trợ mọi định dạng F5 từ các mẫu này.

## Cách đọc

- Đọc file đầu vào dạng UTF-8 và giữ xuống dòng. File `expected.json` chứa đáp án theo tên file. Không đưa file đáp án vào parser như một event.
- Với mỗi file `.log` ở đây, phần sau `ASM:` dùng các cặp khóa và giá trị phân cách bằng dấu phẩy ngoài chuỗi. Mỗi giá trị dùng quy tắc chuỗi có dấu nháy kép và escape kiểu JSON. Đây là quy ước riêng của bộ giả lập. Dữ liệu thật có thể dùng cách khác.
- Mẫu 02 và 10 dùng một lớp object JSON ngoài. Mẫu 07 dùng CSV có header và trường `raw_event` bọc thêm một lớp log. Chỉ gỡ lớp bao đã biết. Không parse lại JSON của ứng dụng để xây dựng Raw.
- Parse JSON đáp án đúng một lần. Khi `expected_request_text` có giá trị, so trực tiếp byte UTF-8 của chuỗi với snapshot đã trích. Không tự thêm newline. So sánh thêm `expected_utf8_bytes`, `body_utf8_bytes`, `expected_status` và `observed_authority`.
- Giá trị `null` cho request nghĩa là chưa có một snapshot duy nhất. `null` cho authority nghĩa là chưa chọn được một giá trị xác định. Mẫu 06 vẫn có HTTP để xem, nhưng Host xung đột.
- Nếu runner dùng enum khác, thiết lập bảng ánh xạ tương đương. Không thay đáp án chỉ để test xanh. Không gửi các mẫu ra mạng.

| ID | Nội dung | Kết quả cần kiểm tra |
|---|---|---|
| 01 | Syslog có XFF, hai X-Trace và query lặp | 146 byte, body rỗng. Host tách biệt VIP. |
| 02 | JSON lồng, Unicode, dấu nháy, gạch chéo | 214 byte, body 110 byte. Escape thuộc body được giữ. |
| 03 | Form có tham số lặp và response theo sau | 161 byte, body 41 byte. Không lẫn response. |
| 04 | Body ngắn | 101 byte, body còn 4 byte trong khi khai báo 12. PARTIAL. |
| 05 | Thiếu trường request | METADATA_ONLY. |
| 06 | Hai Host xung đột | 62 byte, AMBIGUOUS. |
| 07 | CSV chứa một event có JSON trong body | Phần HTTP bằng đúng mẫu 02. |
| 08 | IPv6 có ngoặc và port | 51 byte, tách được port 8443. |
| 09 | Hai event trong một lần dán | SELECT_EVENT. Sau khi chọn, kết quả HTTP lần lượt trùng 01 và 08. |
| 10 | Multipart có dòng trống và khoảng trắng cuối | 205 byte, body 83 byte, kết thúc bằng CRLF. |
