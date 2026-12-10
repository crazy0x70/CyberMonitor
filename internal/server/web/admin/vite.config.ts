import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import {defineConfig} from 'vite';

export default defineConfig({
  base: './',
  plugins: [
    react(),
    tailwindcss(),
    {
      name: 'admin-theme-boot',
      transformIndexHtml: {
        order: 'post',
        handler(html) {
          return html.replace(
            '</title>',
            '</title>\n    <script src="./assets/theme-boot.js"></script>',
          );
        },
      },
    },
  ],
  build: {
    outDir: path.resolve(import.meta.dirname, '../dist/admin'),
    emptyOutDir: true,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              debugName: 'admin-pages',
              name(id) {
                const normalized = id.split(path.sep).join('/');
                if (!normalized.includes('/src/pages/')) {
                  return null;
                }
                const pageName = path.basename(normalized, path.extname(normalized)).toLowerCase();
                return `page-${pageName}`;
              },
              test: /[\\/]src[\\/]pages[\\/]/,
              includeDependenciesRecursively: false,
              priority: 30,
            },
            {
              name: 'vendor-icons',
              test: /node_modules[\\/]@phosphor-icons[\\/]react/,
              priority: 25,
            },
            {
              name: 'vendor-dnd',
              test: /node_modules[\\/]@dnd-kit[\\/]/,
              includeDependenciesRecursively: false,
              priority: 22,
            },
            {
              name: 'vendor-ui',
              test: /node_modules[\\/](?:@cloudflare[\\/]kumo|@base-ui[\\/]react)/,
              priority: 20,
            },
            {
              name: 'vendor',
              test: /node_modules/,
              priority: 10,
            },
          ],
        },
      },
    },
  },
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, '.'),
    },
  },
  server: {

    hmr: process.env.DISABLE_HMR !== 'true',
  },
});
