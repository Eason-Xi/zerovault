import path from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const repoRoot = path.resolve(__dirname, '../..');
const wasmStubPath = path.resolve(__dirname, 'src/shims/zv_wasm.ts');

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  resolve: {
    alias: [
      {
        // 桌面端由 Rust 原生 zv-core 提供密码学能力，将未构建的 zv-wasm 指向轻量垫片
        find: /.*zv-wasm-pkg\/zv_wasm\.js$/,
        replacement: wasmStubPath,
      },
    ],
  },
  server: {
    port: 1420,
    strictPort: true,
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
