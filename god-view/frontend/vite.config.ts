import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '');
  const backend = env.VITE_API_PROXY_TARGET || 'http://127.0.0.1:4000';
  return {
    plugins: [react()],
    server: {
      port: 5174,
      proxy: {
        '/api': { target: backend, changeOrigin: true },
        '/socket.io': { target: backend, ws: true, changeOrigin: true },
      },
    },
    build: {
      outDir: 'dist',
      emptyOutDir: true,
      rollupOptions: {
        output: {
          manualChunks: {
            three: ['three'],
            socketio: ['socket.io-client'],
          },
        },
      },
    },
  };
});
