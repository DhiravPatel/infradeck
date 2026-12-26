// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';

// https://astro.build/config
export default defineConfig({
  // Set this, public/robots.txt and public/sitemap.xml to the real address before publishing.
  site: 'https://infradeck.example',
  output: 'static',
  vite: {
    plugins: [tailwindcss()],
  },
});
