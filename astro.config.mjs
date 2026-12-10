import { defineConfig } from 'astro/config';

// The site is fully static: `astro build` emits ./dist, which Wrangler serves
// through the ASSETS binding. No adapter, no SSR, no runtime rendering.
//
// Output stays a plain directory so a normal static host (Pages, R2, nginx)
// works too, without Cloudflare-specific coupling in the build.
export default defineConfig({
  site: 'https://keyzen.zitzhen.cn',
  // Keep the site sources separate from the Worker (src/*.js): the Worker is
  // deployed code, the site is build-time output.
  srcDir: './src/site',
  publicDir: './src/site/public',
  output: 'static',
  outDir: './dist',
  build: {
    // Directory-style URLs keep the trailing-slash behaviour predictable and
    // match what the asset router expects for index.html lookups.
    format: 'directory',
  },
  devToolbar: {
    enabled: false,
  },
});
