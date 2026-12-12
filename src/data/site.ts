/**
 * Metadata dùng chung cho toàn site. Xem SPEC.md §1.
 * Mọi component/trang lấy tên blog, mô tả, link... từ đây, không viết cứng.
 */

export const SITE = {
  title: 'Windows Security Research',
  tagline: 'Malware Analysis · Reverse Engineering · Vulnerability Research',
  description:
    'Blog nghiên cứu về bảo mật Windows: Windows Internals, Malware Analysis, Reverse Engineering và Vulnerability Research.',
  author: 'Howie',
  /** Mã ngôn ngữ cho <html lang> */
  lang: 'vi',
} as const;

export interface SocialLink {
  label: string;
  href: string;
}

/** Link liên hệ – dùng ở Footer và trang About. LinkedIn: chưa công khai. */
export const SOCIAL_LINKS: SocialLink[] = [
  { label: 'GitHub', href: 'https://github.com/0xhowie' },
];

export interface NavItem {
  label: string;
  href: string;
}

/** Menu điều hướng chính – dùng ở Header (task 2.3). */
export const NAV_ITEMS: NavItem[] = [
  { label: 'Trang chủ', href: '/' },
  { label: 'Research', href: '/research/' },
  { label: 'Chuyên mục', href: '/categories/' },
  { label: 'Tài nguyên', href: '/resources/' },
  { label: 'Giới thiệu', href: '/about/' },
];
