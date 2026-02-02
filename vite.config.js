import { defineConfig } from 'vite'
import { resolve } from 'path'

export default defineConfig({
  build: {
    lib: {
      entry: resolve(__dirname, 'decryptLoginTicket.js'),
      name: 'DecryptLoginTicket',
      fileName: 'decryptLoginTicket',
      formats: ['es']
    },
    rollupOptions: {
      // 如果不想将 sjcl 打包进去，可以将其设为 external
      // external: ['sjcl'],
      output: {
        // 禁用代码分割，打包成单个文件
        inlineDynamicImports: true,
        // 为 IIFE 构建提供全局变量
        globals: {
          sjcl: 'sjcl'
        }
      }
    }
  }
})
