/**
 * Khai báo content collections. Xem SPEC.md §4.
 * Bài viết: src/content/posts/<slug>.md (slug = tên file).
 */
import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';
import { CATEGORY_SLUGS } from './data/categories';

const posts = defineCollection({
  loader: glob({ pattern: '**/*.{md,mdx}', base: './src/content/posts' }),
  schema: z.object({
    title: z.string().min(1),
    description: z.string().min(1),
    pubDate: z.coerce.date(),
    updatedDate: z.coerce.date().optional(),
    /** Slug chuyên mục, phải nằm trong CATEGORY_SLUGS. */
    category: z.enum(CATEGORY_SLUGS),
    tags: z.array(z.string()).default([]),
    /** Bài nháp: bị loại khi build production (lọc trong src/lib/posts.ts). */
    draft: z.boolean().default(false),
    /** Đường dẫn ảnh trong public/, vd. `/images/posts/pe-file-structure/cover.png`. */
    heroImage: z.string().startsWith('/').optional(),
  }),
});

export const collections = { posts };
