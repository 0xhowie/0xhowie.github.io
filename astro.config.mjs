// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

// https://astro.build/config
// User site (0xhowie/0xhowie.github.io) → không cấu hình `base`. Xem SPEC.md §2.
export default defineConfig({
  site: 'https://0xhowie.github.io',
  integrations: [
    sitemap({
      // Trang 404 không phải nội dung, không đưa vào sitemap.
      filter: (page) => !page.endsWith('/404/') && !page.endsWith('/404'),
    }),
  ],
});
