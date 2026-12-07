const { contextBridge, ipcRenderer } = require('electron');

// ═══════════════════════════════════════════════════════════════
// 🌉 SAFE API BRIDGE
// ═══════════════════════════════════════════════════════════════
// Only these functions are exposed to renderer.
// No Node.js module access from renderer.
// ═══════════════════════════════════════════════════════════════

async function safeInvoke(channel, payload) {
  try {
    return await ipcRenderer.invoke(channel, payload);
  } catch (err) {
    console.error(`IPC invoke failed [${channel}]:`, err && err.message);
    return { verified: false, error: String(err && err.message || 'IPC error').slice(0, 250) };
  }
}

contextBridge.exposeInMainWorld('electronAPI', {

  // ─── LICENSE VERIFICATION ──────────────────────────────────────
  verifyLicense: (key, mobile) =>
    safeInvoke('license:verify', { key, mobile }),

  getLicenseStatus: () =>
    safeInvoke('license:status'),

  getDeviceId: () =>
    safeInvoke('license:get-device-id'),

  deactivateLicense: () =>
    safeInvoke('license:deactivate'),

  // ─── DATA ACCESS (License required) ────────────────────────────
  validateAccess: () =>
    safeInvoke('data:validate-access'),

  getStoragePath: () =>
    safeInvoke('data:get-storage-path'),

  // ─── BACKUP ────────────────────────────────────────────────────
  selectBackupDirectory: () =>
    safeInvoke('dialog:selectBackupDirectory'),

  saveBackupFile: (opts) =>
    safeInvoke('fs:saveBackupFile', opts),

  // ─── NATIVE PRINT ───────────────────────────────────────────────
  printHtml: (html) => safeInvoke('print:html', { html }),

  // ─── SOFTWARE UPDATER ──────────────────────────────────────────
  checkForUpdates: () =>
    safeInvoke('update:check'),

  downloadUpdate: () =>
    safeInvoke('update:download'),

  installUpdate: () =>
    safeInvoke('update:install'),

  getUpdateStatus: () =>
    safeInvoke('update:status'),

  // ─── UPDATE EVENTS (push from main → renderer) ─────────────────
  onUpdateEvent: (callback) => {
    if (typeof callback !== 'function') return () => {};
    const listener = (_event, data) => {
      try { callback(data); } catch (e) { console.error('onUpdateEvent handler error:', e); }
    };
    ipcRenderer.on('update:event', listener);
    // Return unsubscribe function
    return () => ipcRenderer.removeListener('update:event', listener);
  }
});