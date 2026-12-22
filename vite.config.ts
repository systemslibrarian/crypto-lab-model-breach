import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'model-breach-python-kit.zip', prefix: 'model-breach-python-kit' }),
  ],
  base: '/crypto-lab-model-breach/',
  build: { target: 'es2022' },
});
