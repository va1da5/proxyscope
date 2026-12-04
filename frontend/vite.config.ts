import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The production build is embedded into the Go binary (internal/webui/dist).
// In development, `pnpm dev` proxies API calls to a running proxyscope.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1000,
  },
  server: {
    proxy: {
      '/api': { target: 'http://127.0.0.1:8081', changeOrigin: false },
    },
  },
})
