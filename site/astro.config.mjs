// https://aitp.lol: static pages only, no client framework. The command
// generator (public/app.js) is a plain script; everything ships from this
// site (fonts included), nothing loads from other origins.
import { defineConfig } from 'astro/config';

export default defineConfig({
  site: 'https://aitp.lol',
  output: 'static',
  trailingSlash: 'ignore',
  build: {
    format: 'directory',
    // The pages' Content-Security-Policy allows style-src 'self' only.
    inlineStylesheets: 'never',
  },
  devToolbar: { enabled: false },
});
