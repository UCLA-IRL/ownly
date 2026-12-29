import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, URL } from 'node:url';

import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
import { VitePWA } from 'vite-plugin-pwa';

import defines from './defines';

// https://vite.dev/config/
export default defineConfig({
  build: {
    target: ['es2022', 'chrome111', 'edge111', 'firefox111', 'safari16'],
    chunkSizeWarningLimit: 10240,
    rollupOptions: {
      output: {
        chunkFileNames({ facadeModuleId: id, isDynamicEntry }) {
          // Keep optional highlighters and translations outside the offline precache.
          if (isDynamicEntry && id && (
            (id.includes('/monaco-editor/esm/vs/basic-languages/') && !id.endsWith('/markdown.js')) ||
            id.includes('/@codemirror/legacy-modes/') ||
            (id.includes('/@excalidraw/') && id.includes('/locales/'))
          )) return 'assets/optional/[name]-[hash].js';
          return 'assets/[name]-[hash].js';
        },
      },
    },
  },
  plugins: [vue(), pwa()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  define: defines,
});

/** Configuration for PWA service worker */
function pwa() {
  return VitePWA({
    strategies: 'generateSW',
    registerType: 'autoUpdate',
    integration: {
      beforeBuildServiceWorker({ workbox, outDir }) {
        // Reject HTML fallbacks for missing startup and editor assets during deployment.
        workbox.manifestTransforms = [
          (manifest) => {
            for (const entry of manifest) {
              if (!/\.(html|js|css|wasm|woff2?|ttf)$/.test(entry.url)) continue;
              const bytes = readFileSync(join(workbox.globDirectory ?? outDir, entry.url));
              entry.integrity = 'sha384-' + createHash('sha384').update(bytes).digest('base64');
              // Avoid reusing unverified cache entries from earlier workers.
              entry.revision = entry.integrity;
            }
            return { manifest };
          },
        ];
      },
    },
    workbox: {
      maximumFileSizeToCacheInBytes: 33554432, // increasing the file size to cached 33.55 (2^25)
      globPatterns: [
        '**/*.{svg,png,css,html}',
        'assets/*.{js,wasm,woff2}',
        'assets/{codicon-*.ttf,league-gothic-*.woff}',
        '*.{js,wasm}',
      ],
    },

    // Assets and manifest options generated using
    // https://favicon.inbrowser.app/tools/favicon-generator
    manifest: {
      name: 'Ownly Workspace',
      short_name: 'Ownly',
      icons: [
        {
          src: '/icons/pwa-192x192.png',
          sizes: '192x192',
          type: 'image/png',
          purpose: 'any',
        },
        {
          src: '/icons/pwa-512x512.png',
          sizes: '512x512',
          type: 'image/png',
          purpose: 'any',
        },
        {
          src: '/icons/pwa-maskable-192x192.png',
          sizes: '192x192',
          type: 'image/png',
          purpose: 'maskable',
        },
        {
          src: '/icons/pwa-maskable-512x512.png',
          sizes: '512x512',
          type: 'image/png',
          purpose: 'maskable',
        },
      ],
      start_url: '/',
      display: 'standalone',
      orientation: 'portrait',
      background_color: '#673ab7',
      theme_color: '#673ab7',
      description: 'A workspace you own',
    },
  });
}
