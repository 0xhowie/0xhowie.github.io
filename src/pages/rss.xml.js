/**
 * /rss.xml – RSS feed các bài đã xuất bản.
 * Lấy bài qua getPublishedPosts() → bài nháp không bao giờ có trong feed (SPEC.md §4).
 */
import rss from '@astrojs/rss';
import { SITE } from '../data/site';
import { getCategory } from '../data/categories';
import { getPublishedPosts } from '../lib/posts';

/** @param {import('astro').APIContext} context */
export async function GET(context) {
  const posts = await getPublishedPosts();

  return rss({
    title: SITE.title,
    description: SITE.description,
    site: context.site ?? 'https://0xhowie.github.io',
    items: posts.map((post) => ({
      title: post.data.title,
      description: post.data.description,
      pubDate: post.data.pubDate,
      link: `/research/${post.id}/`,
      categories: [getCategory(post.data.category).name, ...post.data.tags],
    })),
    customData: `<language>${SITE.lang}</language>`,
  });
}
