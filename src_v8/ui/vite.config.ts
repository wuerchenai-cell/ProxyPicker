import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import path from 'node:path';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  base: './',
  build: {
    outDir: path.resolve(__dirname, '../src/ProxyPicker.Host/wwwroot'),
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5178,
    strictPort: true,
  },
});
