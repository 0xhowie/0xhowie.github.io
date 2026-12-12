---
title: "Welcome to Windows Security Research"
description: "Lời chào đầu tiên: blog này viết về gì, cho ai đọc và mình sẽ viết theo cách nào."
pubDate: 2026-12-13
category: windows-internals
tags:
  - Giới thiệu
---

Chào bạn, mình là Howie.

Nếu bạn đang đọc những dòng này, có lẽ bạn cũng từng tò mò như mình: khi double-click vào một file `.exe`, chuyện gì thật sự xảy ra bên dưới? Windows đọc file đó thế nào, nạp nó vào bộ nhớ ra sao, và tại sao malware lại thích lợi dụng chính những cơ chế ấy?

Blog này là nơi mình ghi lại hành trình đi tìm câu trả lời.

## Ở đây sẽ có gì?

Mình chia nội dung thành bốn mảng chính:

| Chuyên mục | Bạn sẽ đọc được |
| --- | --- |
| Windows Internals | Cấu trúc file PE, cách Windows nạp chương trình và DLL |
| Malware Analysis | Phân tích tĩnh, phân tích động, reverse engineering |
| Vulnerability Research | Mổ xẻ CVE, tìm nguyên nhân gốc, patch diffing |
| Security Research | Machine learning trong phát hiện malware, Explainable AI |

Mỗi bài thường bắt đầu từ một câu hỏi cụ thể, đi qua phần lý thuyết vừa đủ, rồi **kiểm chứng lại bằng thực nghiệm**: một debugger, một công cụ phân tích, hoặc vài dòng Python. Mình tin rằng tự tay thấy kết quả thì mới thật sự hiểu.

> Thuật ngữ kỹ thuật mình sẽ giữ nguyên tiếng Anh, ví dụ Import Address Table (IAT) hay Relative Virtual Address (RVA), vì đó là từ bạn sẽ gặp trong tài liệu và công cụ. Dịch ra đôi khi lại khó tra cứu hơn.

## Vài lời trước khi bắt đầu

Mình không phải chuyên gia biết tuốt. Blog này trước hết là để mình **tự học cho kỹ**, nên chắc chắn sẽ có chỗ sai hoặc chưa đủ. Nếu bạn thấy điều gì chưa đúng, hoặc chỉ đơn giản muốn trao đổi, cứ liên hệ mình qua GitHub nhé.

Hẹn gặp bạn ở bài tiếp theo!
