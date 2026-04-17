import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// When running in Docker, the backend is reachable via service name 'backend'
// When running locally (dev), it's reachable via localhost
const backendUrl = process.env.VITE_API_TARGET || 'http://backend:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    host: '0.0.0.0',
    proxy: {
      '/api': {
        target: backendUrl,
        changeOrigin: true,
      },
    },
  },
})
