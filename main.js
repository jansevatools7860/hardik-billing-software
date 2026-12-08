'use strict';

const { app, BrowserWindow, Menu, ipcMain, dialog, safeStorage, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { fileURLToPath, pathToFileURL } = require('node:url');

// ─── Security: block debug switches in packaged builds ───
const DEBUG_SWITCHES = [
  'remote-debugging-port', 'remote-debugging-address', 'remote-debugging-pipe',
  'inspect', 'inspect-brk', 'inspect-port', 'debug', 'debug-brk'
];
if (app.isPackaged) {
  const hasDebugArg = (value) => DEBUG_SWITCHES.some(flag =>
    value === `--${flag}` || value.startsWith(`--${flag}=`) ||
    value.startsWith(`--${flag}-`)
  );
  const argvToCheck = [...process.argv, ...process.execArgv];
  const nodeOptions = String(process.env.NODE_OPTIONS || '');
  const blocked = argvToCheck.some(hasDebugArg) ||
    DEBUG_SWITCHES.some(flag => new RegExp(`(?:^|\s)--${flag}(?:=|\s|$)`).test(nodeOptions));
  if (blocked) {
    console.error('Blocked: debugging switches are disabled in production.');
    app.quit();
    process.exit(1);
  }
  app.commandLine.appendSwitch('disable-features', 'RemoteDebugging');
}

let mainWindow = null;
let licenseState = {
  verified: false, plan: null, key: null, mobile: null,
  expiresAt: 0, lastVerifiedAt: 0, deviceId: null
};

const LICENSE_API_URL = 'https://script.google.com/macros/s/AKfycbzdLRvIYSg-f4-Uo4ukeutuY8DsUMBFDA9Z0c7KpgqFXB5mzRsGb-_SXFFKmESlohQj/exec';
const LICENSE_FILE = 'license.dat';
const DEVICE_FILE = 'device-id.dat';
const OFFLINE_GRACE_MS = 72 * 60 * 60 * 1000;

// ─── Paths ───
function getLicenseStoragePath() {
  return path.join(app.getPath('userData'), LICENSE_FILE);
}
function getDeviceStoragePath() {
  return path.join(app.getPath('userData'), DEVICE_FILE);
}

// ─── Device ID ───
function getHardwareDeviceId() {
  try {
    const p = getDeviceStoragePath();
    if (fs.existsSync(p)) {
      const existing = fs.readFileSync(p, 'utf8').trim();
      if (/^[a-f0-9]{64}$/i.test(existing)) return existing;
    }
    const id = crypto.randomBytes(32).toString('hex');
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, id, { encoding: 'utf8', mode: 0o600 });
    return id;
  } catch (err) {
    console.error('Device ID initialization failed:', err.message);
    throw new Error('इस डिवाइस की पहचान तैयार नहीं हो सकी। ऐप दोबारा शुरू करें।');
  }
}

// ─── License persistence ───
function saveLicenseToDisk() {
  try {
    const file = getLicenseStoragePath();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const json = JSON.stringify(licenseState);
    if (!safeStorage.isEncryptionAvailable()) {
      const encoded = Buffer.from(json, 'utf8').toString('base64');
      fs.writeFileSync(file, 'B64:' + encoded, { mode: 0o600 });
      return true;
    }
    fs.writeFileSync(file, safeStorage.encryptString(json), { mode: 0o600 });
    return true;
  } catch (err) {
    console.error('Save license error:', err.message);
    return false;
  }
}

function loadLicenseFromDisk() {
  try {
    const file = getLicenseStoragePath();
    if (!fs.existsSync(file)) return;
    const raw = fs.readFileSync(file);
    let parsed;
    if (raw.toString('utf8', 0, 4) === 'B64:') {
      const encoded = raw.toString('utf8').slice(4);
      parsed = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8'));
    } else if (safeStorage.isEncryptionAvailable()) {
      parsed = JSON.parse(safeStorage.decryptString(raw));
    } else {
      return;
    }
    const validShape = parsed && parsed.verified === true &&
      typeof parsed.key === 'string' && typeof parsed.mobile === 'string' &&
      Number.isFinite(Number(parsed.expiresAt)) &&
      Number.isFinite(Number(parsed.lastVerifiedAt)) &&
      parsed.deviceId === getHardwareDeviceId();
    const now = Date.now();
    const lastVerifiedAt = Number(parsed.lastVerifiedAt);
    if (!validShape || Number(parsed.expiresAt) <= now ||
        lastVerifiedAt > now + 15 * 24 * 60 * 60 * 1000 ||
        now - lastVerifiedAt < 0 ||
        now - lastVerifiedAt >= OFFLINE_GRACE_MS) return;
    licenseState = {
      verified: true,
      plan: String(parsed.plan || 'Pro').slice(0, 40),
      key: parsed.key,
      mobile: parsed.mobile,
      expiresAt: Number(parsed.expiresAt),
      lastVerifiedAt: Number(parsed.lastVerifiedAt),
      deviceId: parsed.deviceId
    };
  } catch (err) {
    console.warn('Stored license could not be loaded:', err.message);
  }
}

// ─── Online verification ───
async function verifyLicenseOnline(key, mobile) {
  if (typeof key !== 'string' || !key.trim() || typeof mobile !== 'string' ||
      !/^[0-9+\s()-]{8,20}$/.test(mobile.trim())) {
    return { verified: false, error: 'कृपया सही लाइसेंस कुंजी और मोबाइल नंबर दर्ज करें।' };
  }

  const deviceId = getHardwareDeviceId();
  const cleanKey = key.trim().toUpperCase().slice(0, 100);
  const cleanMobile = mobile.replace(/\D/g, '').slice(0, 15);
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20000);
    let response;
    try {
      response = await fetch(LICENSE_API_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: JSON.stringify({ action: 'verify', key: cleanKey, mobile: cleanMobile, deviceId }),
        signal: controller.signal,
        redirect: 'follow'
      });
    } finally {
      clearTimeout(timeout);
    }
    if (!response.ok) throw new Error('लाइसेंस सर्वर से HTTP ' + response.status);
    const result = await response.json();
    if (!result || result.success !== true) {
      return { verified: false, error: String(result && result.message || 'लाइसेंस मान्य नहीं है।').slice(0, 250) };
    }

    let expiry = Number(result.exp);
    if (Number.isFinite(expiry) && expiry > 0 && expiry < 1e12) expiry *= 1000;
    if (!Number.isFinite(expiry) || expiry <= Date.now()) {
      return { verified: false, error: 'लाइसेंस की expiry तारीख अमान्य या समाप्त है।' };
    }

    licenseState = {
      verified: true,
      plan: String(result.plan || 'Pro').slice(0, 40),
      key: cleanKey,
      mobile: cleanMobile,
      expiresAt: expiry,
      lastVerifiedAt: Date.now(),
      deviceId
    };
    if (!saveLicenseToDisk()) {
      return { verified: false, error: 'लाइसेंस सेव नहीं हो सका। Disk space / OS encryption check करें।' };
    }
    return { verified: true, plan: licenseState.plan, expiresAt: licenseState.expiresAt };
  } catch (err) {
    const recent = Date.now() - Number(licenseState.lastVerifiedAt || 0);
    if (licenseState.verified && licenseState.expiresAt > Date.now() &&
        licenseState.deviceId === deviceId && recent >= 0 && recent < OFFLINE_GRACE_MS) {
      return { verified: true, plan: licenseState.plan, expiresAt: licenseState.expiresAt, offline: true };
    }
    return { verified: false, error: 'लाइसेंस सर्वर उपलब्ध नहीं है। इंटरनेट जाँचकर फिर कोशिश करें।' };
  }
}

function requireLicense() {
  if (!licenseState.verified || !Number.isFinite(Number(licenseState.expiresAt)) ||
      Number(licenseState.expiresAt) <= Date.now() ||
      licenseState.deviceId !== getHardwareDeviceId()) {
    licenseState.verified = false;
    throw new Error('LICENSE_NOT_VALID: कृपया लाइसेंस सत्यापित करें।');
  }
}

// ─── IPC sender validation (robust for sandbox mode) ───
function isTrustedSender(event) {
  try {
    if (!mainWindow || mainWindow.isDestroyed()) return false;
    const sender = event && event.sender;
    if (!sender || sender.id !== mainWindow.webContents.id) return false;

    const frame = event.senderFrame;
    if (!frame || !frame.url) return false;

    let parsedUrl;
    try {
      parsedUrl = new URL(frame.url);
    } catch {
      return false;
    }
    if (parsedUrl.protocol !== 'file:') return false;

    let actualPath;
    try {
      actualPath = path.resolve(fileURLToPath(parsedUrl));
    } catch {
      return false;
    }

    const expectedPath = path.resolve(__dirname, 'renderer', 'index.html');
    if (process.platform === 'win32') {
      return actualPath.toLowerCase() === expectedPath.toLowerCase();
    }
    return actualPath === expectedPath;
  } catch (err) {
    console.error('IPC sender validation error:', err && err.message);
    return false;
  }
}

function registerTrustedHandler(channel, handler) {
  ipcMain.handle(channel, async (event, ...args) => {
    if (!isTrustedSender(event)) {
      throw new Error('UNAUTHORIZED_IPC: अनधिकृत IPC अनुरोध अस्वीकार किया गया।');
    }
    try {
      return await handler(event, ...args);
    } catch (err) {
      console.error(`IPC handler error [${channel}]:`, err && err.message);
      throw err;
    }
  });
}

// ═══════════════════════════════════════════════════════════════
// 🔄 AUTO-UPDATER (GitHub Releases via electron-updater)
// ═══════════════════════════════════════════════════════════════
let autoUpdater = null;
const updateState = {
  checking: false,
  available: false,
  downloading: false,
  downloaded: false,
  lastCheckedAt: 0,
  lastResult: null,
  currentVersion: null,
  latestVersion: null
};

function sendUpdateEvent(type, payload = {}) {
  try {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('update:event', { type, ...payload, at: Date.now() });
    }
  } catch (e) {
    console.warn('sendUpdateEvent failed:', e.message);
  }
}

function initAutoUpdater() {
  // Never run updater in dev (electron .) — only in packaged builds.
  if (!app.isPackaged) {
    console.log('ℹ️ Auto-updater disabled in development mode.');
    return;
  }

  try {
    autoUpdater = require('electron-updater').autoUpdater;
  } catch (err) {
    console.error('❌ electron-updater not available:', err.message);
    return;
  }

  updateState.currentVersion = app.getVersion();

  // Good defaults
  autoUpdater.autoDownload = false;         // we trigger download on user request or auto
  autoUpdater.autoInstallOnAppQuit = true;  // install downloaded update on next quit
  autoUpdater.allowPrerelease = false;
  autoUpdater.allowDowngrade = false;

  // ── Events ─────────────────────────────────────────────────────
  autoUpdater.on('checking-for-update', () => {
    updateState.checking = true;
    sendUpdateEvent('checking');
    console.log('🔄 Checking for updates...');
  });

  autoUpdater.on('update-available', (info) => {
    updateState.checking = false;
    updateState.available = true;
    updateState.latestVersion = info && info.version ? info.version : null;
    sendUpdateEvent('available', {
      version: updateState.latestVersion,
      releaseDate: info && info.releaseDate,
      releaseNotes: typeof info?.releaseNotes === 'string' ? info.releaseNotes : undefined
    });
    console.log('✅ Update available:', updateState.latestVersion);

    // Auto-download in background so user can just install when ready
    autoUpdater.downloadUpdate().catch(err => {
      console.warn('Auto-download failed:', err.message);
      sendUpdateEvent('error', { stage: 'download', message: err.message });
    });
  });

  autoUpdater.on('update-not-available', (info) => {
    updateState.checking = false;
    updateState.available = false;
    updateState.lastCheckedAt = Date.now();
    updateState.lastResult = 'up-to-date';
    sendUpdateEvent('not-available', {
      currentVersion: updateState.currentVersion,
      latestVersion: info && info.version
    });
    console.log('ℹ️ Already up to date. Current:', updateState.currentVersion);
  });

  autoUpdater.on('download-progress', (progress) => {
    updateState.downloading = true;
    sendUpdateEvent('progress', {
      percent: progress && typeof progress.percent === 'number' ? progress.percent : 0,
      transferred: progress && progress.transferred,
      total: progress && progress.total,
      bytesPerSecond: progress && progress.bytesPerSecond
    });
  });

  autoUpdater.on('update-downloaded', (info) => {
    updateState.downloading = false;
    updateState.downloaded = true;
    updateState.available = true;
    sendUpdateEvent('downloaded', {
      version: info && info.version,
      releaseNotes: typeof info?.releaseNotes === 'string' ? info.releaseNotes : undefined
    });
    console.log('✅ Update downloaded. Will install on next quit or when user clicks restart.');
  });

  autoUpdater.on('error', (err) => {
    updateState.checking = false;
    updateState.downloading = false;
    updateState.lastCheckedAt = Date.now();
    updateState.lastResult = 'error';
    sendUpdateEvent('error', {
      message: String(err && err.message || err).slice(0, 300)
    });
    console.warn('❌ Auto-updater error:', err && err.message);
  });

  // ── Auto-check schedule ────────────────────────────────────────
  // 1. After window finishes loading
  // 2. Every 6 hours
  setTimeout(() => {
    safeCheckForUpdates().catch(() => {});
  }, 15 * 1000);  // 15s after startup

  setInterval(() => {
    safeCheckForUpdates().catch(() => {});
  }, 6 * 60 * 60 * 1000);  // every 6 hours
}

async function safeCheckForUpdates() {
  if (!autoUpdater) {
    return { updateAvailable: false, error: 'Updater not initialized (packaged build required).' };
  }
  if (updateState.checking) {
    return { updateAvailable: false, status: 'checking', message: 'Update check already in progress.' };
  }
  updateState.checking = true;
  try {
    const result = await autoUpdater.checkForUpdates();
    updateState.lastCheckedAt = Date.now();
    updateState.lastResult = 'checked';
    return {
      updateAvailable: !!(result && result.updateInfo && result.updateInfo.version !== updateState.currentVersion),
      currentVersion: updateState.currentVersion,
      latestVersion: result && result.updateInfo ? result.updateInfo.version : null,
      updateInfo: result && result.updateInfo ? {
        version: result.updateInfo.version,
        releaseDate: result.updateInfo.releaseDate
      } : null
    };
  } catch (err) {
    updateState.checking = false;
    updateState.lastCheckedAt = Date.now();
    updateState.lastResult = 'error';
    const msg = String(err && err.message || err).slice(0, 300);
    console.warn('Check for updates failed:', msg);
    return { updateAvailable: false, error: msg };
  }
}

// ─── Update IPC handlers ───
registerTrustedHandler('update:check', async () => {
  return await safeCheckForUpdates();
});

registerTrustedHandler('update:download', async () => {
  if (!autoUpdater) {
    return { success: false, error: 'Updater not initialized (packaged build required).' };
  }
  if (updateState.downloaded) {
    return { success: true, status: 'already-downloaded' };
  }
  try {
    await autoUpdater.downloadUpdate();
    return { success: true, status: 'downloading' };
  } catch (err) {
    return { success: false, error: String(err && err.message || err).slice(0, 300) };
  }
});

registerTrustedHandler('update:install', async () => {
  if (!autoUpdater) {
    return { success: false, error: 'Updater not initialized (packaged build required).' };
  }
  if (!updateState.downloaded) {
    return { success: false, error: 'No downloaded update is available yet.' };
  }
  try {
    setImmediate(() => {
      try { autoUpdater.quitAndInstall(true, true); }
      catch (e) { console.error('quitAndInstall error:', e.message); }
    });
    return { success: true, status: 'installing' };
  } catch (err) {
    return { success: false, error: String(err && err.message || err).slice(0, 300) };
  }
});

registerTrustedHandler('update:status', () => {
  return {
    currentVersion: updateState.currentVersion || app.getVersion(),
    latestVersion: updateState.latestVersion,
    checking: updateState.checking,
    available: updateState.available,
    downloading: updateState.downloading,
    downloaded: updateState.downloaded,
    lastCheckedAt: updateState.lastCheckedAt,
    lastResult: updateState.lastResult,
    isPackaged: app.isPackaged
  };
});

// ─── Window creation ───
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1400, height: 900, minWidth: 1024, minHeight: 700,
    autoHideMenuBar: true,
    backgroundColor: '#f8fafc',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      devTools: true,
      preload: path.join(__dirname, 'preload.js')
    }
  });

  mainWindow.webContents.on('preload-error', (event, preloadPath, error) => {
    console.error('🔴 PRELOAD ERROR:', preloadPath);
    console.error('   ', error && error.message);
    console.error('   ', error && error.stack);
  });

  mainWindow.webContents.on('console-message', (event, level, message) => {
    if (level >= 2) console.log('[RENDERER]', message);
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url === 'about:blank' || url === '' || url === 'about:srcdoc') {
      return {
        action: 'allow',
        overrideBrowserWindowOptions: {
          width: 1024,
          height: 768,
          autoHideMenuBar: true,
          webPreferences: {
            nodeIntegration: false,
            contextIsolation: true,
            sandbox: true
          }
        }
      };
    }
    if (/^https:\/\/(support\.google\.com|firebase\.google\.com|accounts\.google\.com|wa\.me|api\.whatsapp\.com|web\.whatsapp\.com|github\.com)\//i.test(url)) {
      shell.openExternal(url).catch(err => console.warn('External link failed:', err.message));
    }
    return { action: 'deny' };
  });

  mainWindow.webContents.on('will-navigate', (event, url) => {
    const expected = pathToFileURL(path.join(__dirname, 'renderer', 'index.html')).href;
    if (url === 'about:blank' || url === expected) return;
    event.preventDefault();
  });

  mainWindow.webContents.on('will-attach-webview', event => event.preventDefault());

  mainWindow.webContents.on('before-input-event', (event, input) => {
    const key = String(input.key || '').toLowerCase();
    if (app.isPackaged) {
      if (key === 'f12' ||
          ((input.control || input.meta) && input.shift && ['i', 'j', 'c'].includes(key)) ||
          ((input.control || input.meta) && key === 'u')) {
        event.preventDefault();
      }
    }
  });

  mainWindow.on('closed', () => { mainWindow = null; });
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  Menu.setApplicationMenu(null);
}

// ─── Native print support for Electron (isolated print window) ───
registerTrustedHandler('print:html', async (_event, payload = {}) => {
  const html = payload && typeof payload.html === 'string' ? payload.html : '';
  if (!html || html.length > 2_000_000) {
    return { success: false, error: 'Print document is empty or too large.' };
  }

  let printWindow = null;
  try {
    // Electron's native Windows print dialog does not provide Chromium's
    // browser-style preview. Show an in-app document preview first instead.
    // Remove only auto-print scripts so the user can inspect the document
    // before choosing Print from the preview toolbar.
    let previewHtml = html.replace(
      /<script\b[^>]*>[\s\S]*?(?:window\s*\.\s*print\s*\(|\bwindow\s*\.\s*onload[\s\S]*?print\s*\()[\s\S]*?<\/script\s*>/gi,
      ''
    );

    const toolbar = `
      <style>
        #hardik-preview-toolbar {
          position: sticky; top: 0; z-index: 2147483000;
          display: flex; justify-content: center; gap: 12px;
          padding: 12px; margin: 0 0 18px;
          background: #172554; color: #fff;
          font: 14px Arial, sans-serif;
          box-shadow: 0 2px 8px rgba(0,0,0,.18);
        }
        #hardik-preview-toolbar button {
          border: 0; border-radius: 6px; padding: 9px 22px;
          font: 600 14px Arial, sans-serif; cursor: pointer;
        }
        #hardik-preview-print { background: #16a34a; color: white; }
        #hardik-preview-close { background: #e5e7eb; color: #111827; }
        @media print {
          #hardik-preview-toolbar { display: none !important; }
          body { margin: 0 !important; }
        }
      </style>
      <div id="hardik-preview-toolbar">
        <button id="hardik-preview-print" type="button">🖨 Print</button>
        <button id="hardik-preview-close" type="button">✕ Close</button>
      </div>
      <script>
        document.getElementById('hardik-preview-print').addEventListener('click', () => {
          window.focus();
          window.print();
        });
        document.getElementById('hardik-preview-close').addEventListener('click', () => window.close());
      </script>`;

    if (/<body\b[^>]*>/i.test(previewHtml)) {
      previewHtml = previewHtml.replace(/<body\b([^>]*)>/i, match => match + toolbar);
    } else {
      previewHtml = '<!doctype html><html><head><meta charset="UTF-8"></head><body>' +
        toolbar + previewHtml + '</body></html>';
    }

    printWindow = new BrowserWindow({
      show: false,
      width: 1050,
      height: 850,
      minWidth: 700,
      minHeight: 550,
      title: 'Hardik Billing Software - Print Preview',
      autoHideMenuBar: true,
      backgroundColor: '#e5e7eb',
      parent: mainWindow && !mainWindow.isDestroyed() ? mainWindow : undefined,
      webPreferences: {
        nodeIntegration: false,
        contextIsolation: true,
        sandbox: true,
        webSecurity: true
      }
    });

    await printWindow.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(previewHtml));
    if (printWindow.isDestroyed()) throw new Error('Print preview was closed before it was ready.');

    await printWindow.webContents.executeJavaScript(`(async () => {
      try {
        if (document.fonts && document.fonts.ready) await document.fonts.ready;
        await Promise.all(Array.from(document.images || []).map(img => {
          if (img.complete) return Promise.resolve();
          return new Promise(resolve => {
            img.addEventListener('load', resolve, { once: true });
            img.addEventListener('error', resolve, { once: true });
            setTimeout(resolve, 5000);
          });
        }));
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      } catch (_) {}
      return true;
    })()`, true);

    if (printWindow.isDestroyed()) throw new Error('Print preview is no longer available.');
    printWindow.show();
    printWindow.focus();
    return { success: true, preview: true };
  } catch (err) {
    console.error('Print preview failed:', err);
    if (printWindow && !printWindow.isDestroyed()) {
      try { printWindow.close(); } catch (_) {}
    }
    return { success: false, error: String(err && err.message || err).slice(0, 300) };
  }
});

// ─── Register all IPC handlers ───
registerTrustedHandler('license:verify', async (_event, payload = {}) => {
  return verifyLicenseOnline(payload.key, payload.mobile);
});

registerTrustedHandler('license:status', () => {
  try {
    requireLicense();
    return { verified: true, plan: licenseState.plan, expiresAt: licenseState.expiresAt,
      lastVerifiedAt: licenseState.lastVerifiedAt };
  } catch (err) {
    return { verified: false, error: err.message };
  }
});

registerTrustedHandler('license:get-device-id', () => getHardwareDeviceId());

registerTrustedHandler('license:deactivate', () => {
  licenseState = { verified: false, plan: null, key: null, mobile: null, expiresAt: 0, lastVerifiedAt: 0, deviceId: null };
  try { fs.rmSync(getLicenseStoragePath(), { force: true }); } catch (err) {
    console.warn('Could not clear cached license file:', err.message);
  }
  return { success: true };
});

registerTrustedHandler('data:get-storage-path', () => {
  requireLicense();
  return { userData: app.getPath('userData'), documents: app.getPath('documents') };
});

registerTrustedHandler('data:validate-access', () => {
  try { requireLicense(); return { allowed: true, plan: licenseState.plan }; }
  catch (err) { return { allowed: false, error: err.message }; }
});

registerTrustedHandler('dialog:selectBackupDirectory', async () => {
  requireLicense();
  const result = await dialog.showOpenDialog(mainWindow, {
    title: 'बैकअप फोल्डर चुनें',
    properties: ['openDirectory', 'createDirectory']
  });
  if (result.canceled || !result.filePaths.length) return null;
  return { path: result.filePaths[0] };
});

registerTrustedHandler('fs:saveBackupFile', async (_event, opts = {}) => {
  requireLicense();
  const { directory, fileName, content } = opts;
  if (typeof directory !== 'string' || !path.isAbsolute(directory)) throw new Error('बैकअप फोल्डर अमान्य है।');
  if (typeof fileName !== 'string' || !fileName.trim()) throw new Error('फाइल का नाम अमान्य है।');
  const safeFileName = path.basename(fileName).replace(/[<>:"/\|?*\x00-\x1F]/g, '_').slice(0, 150);
  if (!safeFileName || safeFileName === '.' || safeFileName === '..') throw new Error('फाइल का नाम अमान्य है।');
  const targetDir = path.resolve(directory);
  const filePath = path.join(targetDir, safeFileName);
  const fileContent = typeof content === 'string' ? content : JSON.stringify(content, null, 2);
  if (Buffer.byteLength(fileContent, 'utf8') > 50 * 1024 * 1024) throw new Error('बैकअप फाइल 50 MB से बड़ी है।');
  await fs.promises.writeFile(filePath, fileContent, { encoding: 'utf8', flag: 'w', mode: 0o600 });
  return { success: true, filePath };
});

// ─── App lifecycle ───
app.whenReady().then(() => {
  loadLicenseFromDisk();
  if (licenseState.verified && licenseState.key && licenseState.mobile) {
    verifyLicenseOnline(licenseState.key, licenseState.mobile).catch(err =>
      console.warn('Background license recheck failed:', err.message));
  }
  initAutoUpdater();
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
}).catch(err => {
  console.error('Application startup failed:', err);
  app.quit();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});