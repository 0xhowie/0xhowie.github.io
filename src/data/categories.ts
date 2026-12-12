/**
 * Danh sách chuyên mục – nguồn dữ liệu duy nhất. Xem SPEC.md §5.
 * Schema bài viết (content.config.ts) lấy danh sách slug từ đây,
 * nên frontmatter `category` gõ sai slug sẽ làm build báo lỗi.
 */

export const CATEGORY_SLUGS = [
  'windows-internals',
  'malware-analysis',
  'vulnerability-research',
  'security-research',
] as const;

export type CategorySlug = (typeof CATEGORY_SLUGS)[number];

export interface Category {
  slug: CategorySlug;
  /** Tên hiển thị (giữ thuật ngữ tiếng Anh). */
  name: string;
  /** Mô tả ngắn, hiện ở trang Chuyên mục. */
  description: string;
}

export const CATEGORIES: Record<CategorySlug, Category> = {
  'windows-internals': {
    slug: 'windows-internals',
    name: 'Windows Internals',
    description: 'Cấu trúc PE, PEB, TEB, quản lý bộ nhớ và cơ chế nạp DLL của Windows.',
  },
  'malware-analysis': {
    slug: 'malware-analysis',
    name: 'Malware Analysis',
    description: 'Phân tích tĩnh, phân tích động và reverse engineering mã độc trên Windows.',
  },
  'vulnerability-research': {
    slug: 'vulnerability-research',
    name: 'Vulnerability Research',
    description: 'Phân tích CVE, tìm nguyên nhân gốc và patch diffing.',
  },
  'security-research': {
    slug: 'security-research',
    name: 'Security Research',
    description: 'Reinforcement Learning, Explainable AI (SHAP) và Adversarial ML trong bảo mật.',
  },
};

/** Danh sách chuyên mục theo thứ tự hiển thị. */
export const CATEGORY_LIST: Category[] = CATEGORY_SLUGS.map((slug) => CATEGORIES[slug]);

export function getCategory(slug: CategorySlug): Category {
  return CATEGORIES[slug];
}
