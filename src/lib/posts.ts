/**
 * Truy vấn bài viết – điểm truy cập DUY NHẤT vào collection `posts`. Xem SPEC.md §4.
 * Mọi trang, RSS, sitemap, getStaticPaths phải lấy bài qua getPublishedPosts(),
 * không gọi getCollection('posts') trực tiếp, để bài nháp không lọt ra ngoài.
 */
import { getCollection, type CollectionEntry } from 'astro:content';
import type { CategorySlug } from '../data/categories';

export type Post = CollectionEntry<'posts'>;

/** Số từ đọc được mỗi phút (SPEC §4). */
const WORDS_PER_MINUTE = 200;

/**
 * Bài đã xuất bản, sắp xếp mới → cũ.
 * - Build production (`astro build`): loại bài `draft: true`.
 * - Dev (`astro dev`): giữ bài nháp để xem trước khi viết.
 */
export async function getPublishedPosts(): Promise<Post[]> {
  const posts = await getCollection('posts', ({ data }) => import.meta.env.DEV || !data.draft);
  return posts.sort((a, b) => b.data.pubDate.getTime() - a.data.pubDate.getTime());
}

/** Bài đã xuất bản thuộc một chuyên mục, sắp xếp mới → cũ. */
export async function getPostsByCategory(category: CategorySlug): Promise<Post[]> {
  const posts = await getPublishedPosts();
  return posts.filter((post) => post.data.category === category);
}

/**
 * Thời gian đọc ước tính (phút, tối thiểu 1), tính từ nội dung Markdown gốc.
 * Bỏ cú pháp Markdown/HTML và URL để không tính chúng là "từ".
 */
export function readingTime(post: Post): number {
  const text = (post.body ?? '')
    .replace(/<[^>]+>/g, ' ') // thẻ HTML
    .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ') // ảnh
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1') // link → giữ chữ hiển thị
    .replace(/https?:\/\/\S+/g, ' ') // URL trần
    .replace(/[#>*_~`|-]+/g, ' '); // ký hiệu Markdown

  const words = text.split(/\s+/).filter(Boolean).length;
  return Math.max(1, Math.round(words / WORDS_PER_MINUTE));
}
