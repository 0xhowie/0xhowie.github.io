# Windows Security Research

Blog kỹ thuật cá nhân về bảo mật Windows: **Windows Internals, Malware Analysis, Reverse Engineering và Vulnerability Research**.

🌐 **https://0xhowie.github.io/**

Nội dung viết bằng tiếng Việt; thuật ngữ kỹ thuật và code giữ nguyên tiếng Anh.

## Công nghệ

- [Astro](https://astro.build/) 7: site tĩnh, nội dung viết bằng Markdown
- GitHub Pages, tự động deploy bằng GitHub Actions khi push lên `main`
- Không dùng framework CSS hay JavaScript phía client (trừ nút mở menu trên điện thoại)

## Chạy trên máy

Yêu cầu Node.js `>= 22.23.4`.

```sh
npm install        # cài thư viện
npm run dev        # chạy thử tại http://localhost:4321 (hiện cả bài nháp)
npm run build      # build bản production vào ./dist/ (bỏ bài nháp)
npm run preview    # xem bản build trước khi push
```

## Cấu trúc

```text
src/
├── content/posts/      # bài viết (.md), tên file = đường dẫn bài
├── content.config.ts   # schema frontmatter của bài viết
├── data/               # site.ts (tên, menu, link), categories.ts, resources.ts
├── lib/posts.ts        # lấy danh sách bài, lọc bài nháp, tính thời gian đọc
├── components/         # BaseHead, Header (sidebar), Footer, PostCard, CategoryCard
├── layouts/            # BaseLayout, PostLayout
├── pages/              # các trang và rss.xml.js
└── styles/global.css   # màu sắc, typography, code block
public/                 # favicon, robots.txt, ảnh
.github/workflows/      # deploy.yml
```

## Viết bài mới

Tạo file `src/content/posts/<slug>.md`. `slug` viết thường, tiếng Anh, nối bằng gạch ngang; bài sẽ nằm ở `/research/<slug>/`.

```markdown
---
title: "Understanding Windows PE File Structure"   # tiêu đề tiếng Anh
description: "Mô tả ngắn bằng tiếng Việt, hiện trên thẻ bài và khi chia sẻ link."
pubDate: 2026-12-20
category: windows-internals
tags:
  - PE
  - Reverse Engineering
draft: true          # bỏ dòng này (hoặc đặt false) khi muốn xuất bản
---

Nội dung bài...
```

| Trường | Bắt buộc | Ghi chú |
| --- | --- | --- |
| `title`, `description`, `pubDate`, `category` | ✔ | Thiếu là build báo lỗi |
| `category` | ✔ | `windows-internals`, `malware-analysis`, `vulnerability-research`, `security-research` |
| `updatedDate` | | Ngày cập nhật bài |
| `tags` | | Mặc định rỗng |
| `draft` | | `true`: chỉ hiện khi `npm run dev`, không lên web, RSS hay sitemap |
| `heroImage` | | Đường dẫn bắt đầu bằng `/`, ảnh đặt trong `public/images/posts/<slug>/` |

Kiểm tra bằng `npm run dev`, sau đó commit và push lên `main`. Website tự cập nhật sau khoảng 1–2 phút.

## Quy chuẩn nội dung

Repository và website đều công khai. Trước khi đăng, kiểm tra lại bài viết theo các nguyên tắc sau.

**Được đăng:**

- Phân tích cấu trúc PE, cơ chế Windows
- Phân tích malware trong phạm vi được phép, thực hiện trong môi trường lab cô lập
- Script phân tích file và hỗ trợ nghiên cứu
- Phân tích CVE dựa trên thông tin đã công khai
- Kết quả thực nghiệm an toàn

**Không đăng:**

- Tên công ty, khách hàng, dự án hoặc hệ thống nội bộ
- Mã nguồn nội bộ
- Malware sample hoặc link tải sample
- Credentials, API key, token hoặc bất kỳ thông tin nhạy cảm nào
- PoC hoặc exploit có thể gây ảnh hưởng tới hệ thống ngoài phạm vi kiểm soát

Bài nghiên cứu cần có phần tài liệu tham khảo. Ảnh minh họa nên là ảnh tự chụp từ lab; che thông tin máy, tên người dùng và đường dẫn cá nhân trước khi đăng.

## Liên hệ

GitHub: [@0xhowie](https://github.com/0xhowie)
