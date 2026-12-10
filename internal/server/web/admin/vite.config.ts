import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import {transform as transformCSS} from 'lightningcss';
import fs from 'node:fs';
import path from 'node:path';
import {defineConfig, minifySync, type Plugin} from 'vite';

const PUBLIC_ASSETS_SRC_DIR = path.resolve(import.meta.dirname, '../public/assets');
const PUBLIC_ASSETS_DIST_DIR = path.resolve(import.meta.dirname, '../dist/public/assets');

const SHARED_DEV_ASSETS: Record<string, {file: string; contentType: string}> = {
  '/assets/inter-latin.woff2': {file: 'inter-latin.woff2', contentType: 'font/woff2'},
  '/assets/geist-mono-latin.woff2': {file: 'geist-mono-latin.woff2', contentType: 'font/woff2'},
  '/inter-OFL.txt': {file: 'inter-OFL.txt', contentType: 'text/plain; charset=utf-8'},
  '/geist-OFL.txt': {file: 'geist-OFL.txt', contentType: 'text/plain; charset=utf-8'},
};

const SHARED_FONT_FILES = ['inter-latin.woff2', 'geist-mono-latin.woff2'] as const;
const PUBLIC_MINIFY_JS_FILES = ['monitor.js', 'theme.js'] as const;

function cybermonitorWebAssetsPlugin(): Plugin {
  return {
    name: 'cybermonitor-web-assets',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const reqPath = (req.url ?? '').split('?', 1)[0];
        const shared = SHARED_DEV_ASSETS[reqPath];
        if (!shared) {
          next();
          return;
        }
        const filePath = path.join(PUBLIC_ASSETS_SRC_DIR, shared.file);
        if (!fs.existsSync(filePath)) {
          next();
          return;
        }
        res.setHeader('Content-Type', shared.contentType);
        res.setHeader(
          'Cache-Control',
          shared.file.endsWith('.woff2') ? 'public, max-age=31536000, immutable' : 'public, max-age=0, must-revalidate',
        );
        fs.createReadStream(filePath).pipe(res);
      });
    },
    generateBundle(_options, bundle) {
      const rewritten = new Set<string>();
      for (const [fileName, output] of Object.entries(bundle)) {
        if (fileName.endsWith('.woff2') || fileName.endsWith('.woff')) {
          this.error(`Duplicate font emitted into admin dist: ${fileName}`);
        }
        if (output.type !== 'asset' || !fileName.endsWith('.css')) {
          continue;
        }
        let css = typeof output.source === 'string' ? output.source : Buffer.from(output.source).toString('utf8');
        for (const fontFile of SHARED_FONT_FILES) {
          const absRef = `/assets/${fontFile}`;
          if (css.includes(absRef)) {
            css = css.replaceAll(absRef, `./${fontFile}`);
            rewritten.add(fontFile);
          }
        }
        output.source = css;
      }
      for (const fontFile of SHARED_FONT_FILES) {
        if (!rewritten.has(fontFile)) {
          this.error(`Expected shared font reference /assets/${fontFile} in admin CSS bundle`);
        }
      }
    },
    writeBundle() {
      fs.rmSync(PUBLIC_ASSETS_DIST_DIR, {recursive: true, force: true});
      fs.mkdirSync(PUBLIC_ASSETS_DIST_DIR, {recursive: true});

      for (const jsFile of PUBLIC_MINIFY_JS_FILES) {
        const srcPath = path.join(PUBLIC_ASSETS_SRC_DIR, jsFile);
        const source = fs.readFileSync(srcPath, 'utf8');
        const result = minifySync(jsFile, source, {
          module: false,
          compress: {target: 'es2020'},
          mangle: true,
          codegen: {removeWhitespace: true, legalComments: 'none'},
        });
        if (result.errors.length > 0) {
          this.error(`Failed to minify public/assets/${jsFile}: ${result.errors.map((e) => e.message).join('; ')}`);
        }
        if (!result.code || result.code.length === 0) {
          this.error(`Minified public/assets/${jsFile} is empty`);
        }
        fs.writeFileSync(path.join(PUBLIC_ASSETS_DIST_DIR, jsFile), result.code, 'utf8');
      }

      const cssPath = path.join(PUBLIC_ASSETS_SRC_DIR, 'styles.css');
      const cssSource = fs.readFileSync(cssPath);
      const cssResult = transformCSS({
        filename: 'styles.css',
        code: cssSource,
        minify: true,
      });
      if (cssResult.code.length === 0) {
        this.error('Minified public/assets/styles.css is empty');
      }
      fs.writeFileSync(path.join(PUBLIC_ASSETS_DIST_DIR, 'styles.css'), cssResult.code);
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [
    react(),
    tailwindcss(),
    cybermonitorWebAssetsPlugin(),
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
      external: SHARED_FONT_FILES.map((fontFile) => `/assets/${fontFile}`),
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
