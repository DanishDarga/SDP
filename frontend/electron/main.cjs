const { app, BrowserWindow, dialog, Menu } = require('electron')
const { spawn } = require('node:child_process')
const fs = require('node:fs')
const http = require('node:http')
const net = require('node:net')
const path = require('node:path')

const PORT = Number(process.env.SIEM_PORT || 8001)
const BACKEND_URL = `http://127.0.0.1:${PORT}`
const singleInstanceLock = app.requestSingleInstanceLock()

let backendProcess
let backendLog
let backendStartupError
let mainWindow

if (!singleInstanceLock) {
  app.quit()
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore()
      mainWindow.focus()
    }
  })

  app.whenReady().then(async () => {
    Menu.setApplicationMenu(null)
    try {
      await startBackend()
      mainWindow = new BrowserWindow({
        width: 1440,
        height: 900,
        minWidth: 1024,
        minHeight: 700,
        title: 'AI-Powered SIEM',
        autoHideMenuBar: true,
        webPreferences: {
          contextIsolation: true,
          nodeIntegration: false,
          sandbox: true
        }
      })
      await mainWindow.loadURL(app.isPackaged ? BACKEND_URL : 'http://127.0.0.1:5173')
      mainWindow.on('closed', () => {
        mainWindow = null
      })
    } catch (error) {
      dialog.showErrorBox(
        'AI-Powered SIEM could not start',
        `${error.message}\n\nBackend log: ${path.join(app.getPath('userData'), 'backend.log')}`
      )
      app.quit()
    }
  })

  app.on('before-quit', () => {
    if (backendProcess && backendProcess.exitCode === null) {
      backendProcess.kill()
    }
    if (backendLog) backendLog.end()
  })

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit()
  })
}

async function startBackend() {
  await assertPortAvailable()
  const userDataPath = app.getPath('userData')
  fs.mkdirSync(userDataPath, { recursive: true })
  backendLog = fs.createWriteStream(path.join(userDataPath, 'backend.log'), { flags: 'a' })
  const packagedEnvPath = process.env.SIEM_ENV_FILE ||
    path.join(app.getPath('appData'), 'AI-Powered-SIEM', '.env')

  const backendDirectory = app.isPackaged
    ? path.join(process.resourcesPath, 'backend')
    : path.resolve(__dirname, '../../backend')
  const executable = app.isPackaged
    ? path.join(backendDirectory, 'siem_backend.exe')
    : (process.env.SIEM_PYTHON || 'python')
  const args = app.isPackaged ? [] : ['desktop_backend.py']
  const frontendDirectory = path.join(process.resourcesPath, 'frontend')
  const databasePath = path.join(userDataPath, 'siem_database.db').replace(/\\/g, '/')
  const environment = {
    ...process.env,
    APP_ENV: 'production',
    DEBUG: 'False',
    DATABASE_URL: `sqlite:///${databasePath}`,
    SIEM_HOST: '0.0.0.0',
    SIEM_PORT: String(PORT),
    ALLOWED_ORIGINS: 'http://127.0.0.1:5173,http://localhost:5173',
    GEOIP_DB_PATH: path.join(userDataPath, 'GeoLite2-City.mmdb')
  }
  if (app.isPackaged) {
    environment.SIEM_FRONTEND_DIST = frontendDirectory
    if (fs.existsSync(packagedEnvPath)) {
      environment.SIEM_ENV_FILE = packagedEnvPath
      backendLog.write(`AI settings file found: ${packagedEnvPath}\n`)
    } else {
      backendLog.write(`AI settings file not found: ${packagedEnvPath}\n`)
    }
  }

  backendProcess = spawn(executable, args, {
    cwd: app.isPackaged ? userDataPath : backendDirectory,
    env: environment,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  })
  backendProcess.stdout.on('data', (data) => backendLog.write(data))
  backendProcess.stderr.on('data', (data) => backendLog.write(data))
  backendProcess.on('error', (error) => {
    backendStartupError = error
    backendLog.write(`Backend process error: ${error.stack || error.message}\n`)
  })

  await waitForBackend()
}

function assertPortAvailable() {
  if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
    return Promise.reject(new Error(`Invalid SIEM_PORT value: ${process.env.SIEM_PORT}`))
  }

  return new Promise((resolve, reject) => {
    const server = net.createServer()
    server.once('error', (error) => {
      reject(new Error(`Port ${PORT} is unavailable: ${error.message}`))
    })
    server.listen(PORT, '0.0.0.0', () => {
      server.close((error) => error ? reject(error) : resolve())
    })
  })
}

async function waitForBackend() {
  const deadline = Date.now() + 30000
  let lastConnectionError

  while (Date.now() < deadline) {
    if (backendStartupError) throw backendStartupError
    if (backendProcess.exitCode !== null) {
      throw new Error(`Backend exited with code ${backendProcess.exitCode} before becoming ready.`)
    }

    try {
      const statusCode = await checkBackendHealth()
      if (statusCode === 200) return
      lastConnectionError = new Error(`Health check returned HTTP ${statusCode}.`)
    } catch (error) {
      if (!['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT'].includes(error.code)) throw error
      lastConnectionError = error
    }
    await new Promise((resolve) => setTimeout(resolve, 500))
  }

  throw new Error(`Backend did not become ready within 30 seconds. ${lastConnectionError?.message || ''}`)
}

function checkBackendHealth() {
  return new Promise((resolve, reject) => {
    const request = http.get(`${BACKEND_URL}/api/v1/health`, (response) => {
      response.resume()
      resolve(response.statusCode)
    })
    request.setTimeout(1500, () => {
      const error = new Error('Backend health check timed out.')
      error.code = 'ETIMEDOUT'
      request.destroy(error)
    })
    request.on('error', reject)
  })
}
