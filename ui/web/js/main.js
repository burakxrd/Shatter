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
    if (cfg) {
        await applyToolPaths();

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

        if (store.hcPath) loadDevices();
    }

    store.attachAutoSave();
    updatePayloadVisibility(document.getElementById('set-attack-mode').value);
    updateEngineUI();
    if (!store.hcPath) {
        document.getElementById('device-select').innerHTML = '<option value="1">Hashcat not set up</option>';
    }

    // Auto-redirect to settings if Hashcat not configured
    if (!store.hcPath) {
        setTimeout(() => {
            nav('settings');
            showToast('Welcome to Shatter! Please configure Hashcat to get started.', 'warning', 6000);
        }, 300);
    }
});

// ── Window Resizing ──

function setupResize() {
    let isResizing = false;
    let initialMouseX, initialMouseY;
    let initialWidth, initialHeight;
    let resizeDir = '';
    let resizeReq = null;

    const startResize = async (e, dir) => {
        isResizing = true;
        resizeDir = dir;
        initialMouseX = e.screenX;
        initialMouseY = e.screenY;
        const size = await bridge.getWindowSize();
        if (!size) return;
        initialWidth = size.width;
        initialHeight = size.height;
        document.body.style.cursor =
            dir === 'e' ? 'e-resize' : dir === 's' ? 's-resize' : 'se-resize';
        e.preventDefault();
    };

    document.getElementById('resize-r').addEventListener('mousedown', (e) => startResize(e, 'e'));
    document.getElementById('resize-b').addEventListener('mousedown', (e) => startResize(e, 's'));
    document.getElementById('resize-br').addEventListener('mousedown', (e) => startResize(e, 'se'));

    window.addEventListener('mousemove', (e) => {
        if (!isResizing) return;
        const dx = e.screenX - initialMouseX;
        const dy = e.screenY - initialMouseY;

        let newW = initialWidth;
        let newH = initialHeight;

        if (resizeDir.includes('e')) newW += dx;
        if (resizeDir.includes('s')) newH += dy;

        newW = Math.max(900, newW);
        newH = Math.max(650, newH);

        if (!resizeReq) {
            resizeReq = requestAnimationFrame(() => {
                bridge.resize(newW, newH);
                resizeReq = null;
            });
        }
    });

    window.addEventListener('mouseup', () => {
        if (isResizing) {
            isResizing = false;
            document.body.style.cursor = 'default';
        }
    });
}
window.addEventListener('DOMContentLoaded', setupResize);
