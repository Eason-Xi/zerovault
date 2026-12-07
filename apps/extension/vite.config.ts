import path from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const extensionRoot = __dirname;
const repoRoot = path.resolve(extensionRoot, '../..');
const wasmPkgDir = path.resolve(repoRoot, 'packages/zv-wasm-pkg');

export default defineConfig({
  base: './',
  plugins: [react()],
  resolve: {
    alias: {
      '@zv-wasm': wasmPkgDir,
    },
  },
  server: {
    fs: {
      allow: [repoRoot],
    },
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    sourcemap: false,
    rollupOptions: {
      input: {
        popup: path.resolve(extensionRoot, 'popup.html'),
        options: path.resolve(extensionRoot, 'options.html'),
        offscreen: path.resolve(extensionRoot, 'offscreen.html'),
      },
    },
  },
});
