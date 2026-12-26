# Infradeck Website

Static marketing site for Infradeck, built with **Astro 7**, **Tailwind CSS 4**, and **TypeScript**.

## Before you publish

The website address is a placeholder. Replace `https://infradeck.example` in `astro.config.mjs`, `public/robots.txt` and `public/sitemap.xml`. All GitHub links come from `src/config.ts`.

## Commands

```sh
npm install
npm run dev       # local dev server
npm run build     # static production build -> dist/
npm run preview   # preview the production build
npm run check     # astro + TypeScript diagnostics
```

## Deployment

- **Cloudflare Pages:** build command `npm run build`, output directory `dist`. Node 24 is pinned in `.node-version` (Astro 7 requires Node `>=22.23.4`).
- **GitHub Pages:** publish the contents of `dist/` (the build includes `.nojekyll`). The canonical site URL is `site` in `astro.config.mjs`.
