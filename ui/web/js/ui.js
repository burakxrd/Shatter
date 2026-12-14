// js/ui.js — Shared UI: backend callbacks, toasts, confirm dialog, downloads, navigation, form locking.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

// ── Expose callbacks for backend → JS ──

window.onHashcatEvent = function (event) {
    terminal.renderEvent(event);
};

window.clearHashcatOutput = function () {
    terminal.clear(true);
};

// ── Toast Notifications ──

const ICON_X = '<svg><use href="#i-x"/></svg>';

function showToast(message, type = 'info', duration = 4000) {
    const container = document.getElementById('toast-container');

    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;

    const marker = document.createElement('span');
    marker.className = 'toast-marker';

    const msgSpan = document.createElement('span');
    msgSpan.className = 'toast-msg';
    msgSpan.textContent = message;

    const closeBtn = document.createElement('button');
    closeBtn.className = 'toast-close';
    closeBtn.setAttribute('aria-label', 'Dismiss');
    closeBtn.innerHTML = ICON_X;
    closeBtn.onclick = () => toast.remove();

    toast.append(marker, msgSpan, closeBtn);
    container.appendChild(toast);
    // A short stack: quick clicks must not pile toasts down the window.
    const MAX_TOASTS = 3;
    const live = [...container.children].filter((t) => !t.classList.contains('is-leaving'));
    live.slice(0, Math.max(0, live.length - MAX_TOASTS)).forEach((t) => t.remove());

    setTimeout(() => {
        toast.classList.add('is-leaving');
        setTimeout(() => toast.remove(), 200);
    }, duration);
}

// Closes the open confirm dialog (listener included); null when none is open.
let _closeConfirm = null;

function showConfirm(message, onConfirm, { title = 'Are you sure?', confirmLabel = 'Confirm' } = {}) {
    // A second confirm replaces the first: close it properly, but keep the
    // first one's opener as the place focus returns to.
    let opener = document.activeElement;
    if (_closeConfirm) opener = _closeConfirm({ restoreFocus: false });

    const overlay = document.createElement('div');
    overlay.id = 'confirm-modal';
    overlay.className = 'dialog-backdrop';

    const dialog = document.createElement('div');
    dialog.className = 'dialog';
    dialog.setAttribute('role', 'alertdialog');
    dialog.setAttribute('aria-modal', 'true');

    const h = document.createElement('h2');
    h.className = 'dialog-title';
    h.id = 'confirm-title';
    h.textContent = title;

    const msg = document.createElement('p');
    msg.className = 'dialog-msg';
    msg.id = 'confirm-msg';
    msg.textContent = message;
    dialog.setAttribute('aria-labelledby', h.id);
    dialog.setAttribute('aria-describedby', msg.id);

    const actions = document.createElement('div');
    actions.className = 'dialog-actions';

    // Focus goes back where it was; Tab stays inside the dialog.
    const close = ({ restoreFocus = true } = {}) => {
        overlay.remove();
        document.removeEventListener('keydown', onKey);
        _closeConfirm = null;
        if (restoreFocus && opener && opener.focus) opener.focus();
        return opener;
    };
    _closeConfirm = close;
    const onKey = (e) => {
        if (e.key === 'Escape') close();
        if (e.key === 'Tab') {
            const next = document.activeElement === cancelBtn ? confirmBtn : cancelBtn;
            next.focus();
            e.preventDefault();
        }
    };

    const cancelBtn = document.createElement('button');
    cancelBtn.className = 'btn';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.onclick = close;

    const confirmBtn = document.createElement('button');
    confirmBtn.className = 'btn btn-danger';
    confirmBtn.textContent = confirmLabel;
    confirmBtn.onclick = () => { close(); onConfirm(); };

    actions.append(cancelBtn, confirmBtn);
    dialog.append(h, msg, actions);
    overlay.appendChild(dialog);
    document.body.appendChild(overlay);

    overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });
    document.addEventListener('keydown', onKey);
    cancelBtn.focus();
}

// ── Download Callbacks (called from Python backend) ──

window.onDownloadProgress = function (tool, percent, downloaded, total) {
    const bar = document.getElementById(`dl-bar-${tool}`);
    const status = document.getElementById(`dl-status-${tool}`);
    const container = document.getElementById(`dl-progress-${tool}`);

    if (container) container.classList.remove('hidden');
    status?.parentElement.classList.remove('is-error');
    if (bar) bar.style.width = `${percent}%`;

    if (status) {
        const dlMB = (downloaded / 1024 / 1024).toFixed(1);
        const totalMB = (total / 1024 / 1024).toFixed(1);
        // At 100% the archive is still checked and unpacked, and the tool
        // tried once: that can take half a minute.
        status.textContent = percent >= 100
            ? `Downloaded ${totalMB} MB. Checking and unpacking…`
            : `Downloading… ${dlMB} / ${totalMB} MB (${percent}%)`;
    }
};

window.onDownloadDone = function (tool, success, detail) {
    const container = document.getElementById(`dl-progress-${tool}`);
    const btn = document.getElementById(`btn-dl-${tool}`);

    if (btn) {
        btn.disabled = false;
        if (btn.dataset.originalHtml) {
            btn.innerHTML = btn.dataset.originalHtml;
            delete btn.dataset.originalHtml;
        }
    }

    if (success) {
        if (tool === 'hashcat') {
            store.hcPath = detail;
            document.getElementById('set-hc-path').value = detail;
        } else {
            store.jtrPath = detail;
            document.getElementById('set-jtr-path').value = detail;
        }
        setToolButtonLabel(tool, detail);
        // Let the backend confirm the new path, so the tool counts as set up
        // (banner, Auto engine) without a restart.
        applyToolPaths().then(() => { if (tool === 'hashcat') loadDevices(); });
        showToast(`${tool === 'hashcat' ? 'Hashcat' : 'John the Ripper'} installed.`, 'success', 5000);
        if (container) container.classList.add('hidden');
    } else {
        if (detail === 'Download cancelled.') {
            if (container) container.classList.add('hidden');
            return;
        }
        showToast(`Download failed: ${detail}`, 'error', 6000);
        if (container) {
            const status = document.getElementById(`dl-status-${tool}`);
            if (status) {
                status.textContent = 'Download failed. Check your internet connection.';
                status.parentElement.classList.add('is-error');
            }
        }
    }
};

// ── Navigation ──

function nav(viewId) {
    document.getElementById('view-dashboard').classList.add('hidden');
    document.getElementById('view-potfile').classList.add('hidden');
    document.getElementById('view-sessions').classList.add('hidden');
    document.getElementById('view-settings').classList.add('hidden');

    document.querySelectorAll('.nav-btn').forEach((btn) => btn.removeAttribute('aria-current'));

    document.getElementById(`view-${viewId}`).classList.remove('hidden');
    document.getElementById(`nav-${viewId}`).setAttribute('aria-current', 'page');
    document.getElementById('main-scroll-area').scrollTop = 0;

    if (viewId === 'potfile') refreshPotfile();
    if (viewId === 'settings') refreshWordlists();
    if (viewId === 'sessions') refreshSessions();
}

// ── Progress ──

function updateProgress(percent) {
    document.getElementById('progress-bar').style.width = `${percent}%`;
    document.getElementById('run-percent').textContent = `${percent.toFixed(2)}%`;
}

// ── Form Locking (Disabled State during crack) ──

const _LOCKABLE_IDS = [
    'hash-input', 'hash-mode', 'mask-input', 'jtr-format',
    'set-increment', 'increment-min', 'increment-max',
    'device-select', 'set-attack-mode',
    'btn-extract', 'btn-load-hashfile', 'btn-clear-hash', 'btn-speedtest',
];

const _QUEUE_LOCKABLE_IDS = ['btn-add-queue', 'btn-load-ladder', 'btn-clear-queue', 'btn-save-ladder',
    'btn-measure-speed'];

function setFormLocked(locked) {
    _QUEUE_LOCKABLE_IDS.forEach((id) => { document.getElementById(id).disabled = locked; });
    queue.running = locked;
    renderQueue();
    renderCandidates();   // chips are off during a run
    document.querySelectorAll('#profiles-grid button').forEach((b) => { b.disabled = locked; });
    // Disable/enable individual inputs
    _LOCKABLE_IDS.forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.disabled = locked;
    });

    document.querySelectorAll('#engine-seg button').forEach((b) => { b.disabled = locked; });
    document.querySelectorAll('#usernames-seg button').forEach((b) => { b.disabled = locked; });

    // Lock interactive button groups
    const lockTargets = document.querySelectorAll('[data-lock-group]');
    lockTargets.forEach((el) => {
        if (locked) {
            el.classList.add('form-locked');
        } else {
            el.classList.remove('form-locked');
        }
    });
}

// ── Loading State Helpers ──

function setButtonLoading(btn, isLoading) {
    if (!btn) return;
    if (isLoading) {
        btn.disabled = true;
        btn.dataset.originalHtml = btn.innerHTML;
        // Replace content with spinner
        const text = btn.textContent.trim();
        btn.innerHTML = `<svg class="spin" viewBox="0 0 24 24" fill="none">
            <circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="2" stroke-dasharray="28 100" stroke-linecap="round"/>
        </svg>`;
        btn.append(text);
    } else {
        btn.disabled = false;
        if (btn.dataset.originalHtml) {
            btn.innerHTML = btn.dataset.originalHtml;
            delete btn.dataset.originalHtml;
        }
    }
}


// Info tips open towards the page near its edges, instead of under the
// nav rail or above the top of the scrolling view.
function placeInfoTip(tip) {
    const r = tip.getBoundingClientRect();
    const main = document.querySelector('.main')?.getBoundingClientRect();
    const left = main ? main.left : 0;
    const right = main ? main.right : window.innerWidth;
    const top = main ? main.top : 0;
    const half = 140;   // half the bubble's max width, and a margin
    tip.classList.toggle('tip-start', r.left + r.width / 2 - half < left);
    tip.classList.toggle('tip-end', r.right - r.width / 2 + half > right);
    tip.classList.toggle('tip-below', r.top - top < 120);
}
for (const ev of ['mouseover', 'focusin']) {
    document.addEventListener(ev, (e) => {
        const tip = e.target.closest?.('.info-tip');
        if (tip) placeInfoTip(tip);
    });
}
