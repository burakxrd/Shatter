// js/main.js — Startup: safe localStorage, pywebviewready initialisation, window resizing.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

// ── Safe localStorage ──
// WebKitGTK (pywebview on Linux, private_mode) throws on localStorage access.
// Storage is only a crash-recovery backup, so failures must never block the UI.
function safeStorageGet(key) {
    try { return localStorage.getItem(key); } catch (e) { return null; }
}
function safeStorageSet(key, value) {
    try { localStorage.setItem(key, value); } catch (e) { /* storage unavailable */ }
}
function safeStorageRemove(key) {
    try { localStorage.removeItem(key); } catch (e) { /* storage unavailable */ }
}

// ── Initialization ──

window.addEventListener('pywebviewready', async function () {
    const backup = safeStorageGet('shatter_settings_backup');
    if (backup) {
        try {
            await bridge.saveConfig(JSON.parse(backup));
            safeStorageRemove('shatter_settings_backup');
        } catch (e) {
            console.warn('Failed to recover settings backup:', e);
        }
    }

    const cfg = await store.restore();
    // Always: with no saved paths the backend still finds tools on PATH.
    await applyToolPaths();
    if (cfg) {

        // Trigger mode UI update
        document.getElementById('set-attack-mode').dispatchEvent(new Event('change'));
        // Trigger hash detect UI update (for the algorithm label only)
        // Detect the saved target for its label and chips; the saved mode stays.
        if (cfg.hash && !cfg.hash_file_path) {
            autoGrowHash();
            detectPasted(cfg.hash.trim(), { keepMode: true });
        } else if (cfg.hash_file_path) {
            detectHashFile({ keepMode: true });
        }
    }
    if (store.hcPath) loadDevices();

    store.attachAutoSave();
    updatePayloadVisibility(document.getElementById('set-attack-mode').value);
    updateEngineUI();
    if (!store.hcPath) {
        document.getElementById('device-select').innerHTML = '<option value="1">Hashcat not set up</option>';
    }

    // Auto-redirect to settings when no engine can run
    if (!hcAvailable() && !jtrAvailable()) {
        setTimeout(() => {
            nav('settings');
            showToast('Welcome to Shatter! Please configure Hashcat to get started.', 'warning', 6000);
        }, 300);
    }
});
