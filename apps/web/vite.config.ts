import path from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const repoRoot = path.resolve(__dirname, '../..');
const wasmPkgDir = path.resolve(repoRoot, 'packages/zv-wasm-pkg');

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@zv-wasm': wasmPkgDir,
    },
  },
  optimizeDeps: {
    exclude: ['zv-wasm'],
  },
  server: {
    port: 5173,
    fs: {
      allow: [repoRoot],
    },
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    sourcemap: false,
  },
});
