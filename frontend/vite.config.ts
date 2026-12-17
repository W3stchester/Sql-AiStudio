import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const frontendDir = fileURLToPath(new URL('.', import.meta.url))

// https://vite.dev/config/
export default defineConfig({
  root: frontendDir,
  plugins: [react()],
  optimizeDeps: {
    include: ['jspdf', 'jspdf-autotable', 'country-flag-icons/string/3x2'],
  },
  server: {
    host: '0.0.0.0',
    port: 3000,
    allowedHosts: true,
    hmr: false,
  },
  build: {
    outDir: resolve(frontendDir, 'dist'),
    emptyOutDir: true,
    rollupOptions: {
      input: {
        main: resolve(frontendDir, 'index.html'),
        threats: resolve(frontendDir, 'threats/index.html'),
        settings: resolve(frontendDir, 'settings/index.html'),
        logSources: resolve(frontendDir, 'log-sources/index.html'),
        notifications: resolve(frontendDir, 'notifications/index.html'),
        backups: resolve(frontendDir, 'backups/index.html'),
        access: resolve(frontendDir, 'access/index.html'),
        preferences: resolve(frontendDir, 'preferences/index.html'),
        batchScan: resolve(frontendDir, 'batch-scan/index.html'),
      },
    },
  },
})
