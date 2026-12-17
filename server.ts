import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import express from 'express'
import { createApiApp } from './server/app.ts'

const rootDir = fileURLToPath(new URL('.', import.meta.url))
const frontendDir = resolve(rootDir, 'frontend')
const distDir = resolve(frontendDir, 'dist')
const port = Number(process.env.PORT || '3000')
const host = process.env.HOST || '0.0.0.0'

async function startServer() {
  const { app, stopMonitors } = createApiApp({ baseDir: rootDir })

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite')
    const vite = await createViteServer({
      configFile: resolve(frontendDir, 'vite.config.ts'),
      root: frontendDir,
      server: {
        middlewareMode: true,
        hmr: false,
      },
      appType: 'mpa',
    })
    app.use(vite.middlewares)
    // Fallback for client-side navigation routes if requested directly without trailing slash
    app.get('/{*splat}', (req, res, next) => {
      if (req.path.startsWith('/api')) {
        next()
        return
      }
      res.redirect('/')
    })
  } else {
    app.use(express.static(distDir))
    const mpaRoutes = ['threats', 'settings', 'log-sources', 'notifications', 'backups', 'access', 'preferences', 'batch-scan']
    for (const route of mpaRoutes) {
      const pageHtml = resolve(distDir, route, 'index.html')
      app.get([`/${route}`, `/${route}/`], (_req, res) => {
        res.sendFile(existsSync(pageHtml) ? pageHtml : resolve(distDir, 'index.html'))
      })
    }
    app.get('/{*splat}', (req, res) => {
      if (req.path.startsWith('/api')) {
        res.status(404).json({ error: 'Not found.' })
        return
      }
      res.sendFile(resolve(distDir, 'index.html'))
    })
  }

  const server = app.listen(port, host, () => {
    console.log(`SQL-Sniffer Node server listening on http://${host}:${port}`)
  })

  let shuttingDown = false
  const shutdown = () => {
    if (shuttingDown) return
    shuttingDown = true
    server.close(() => {
      stopMonitors()
      process.exit(0)
    })
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
}

void startServer()
