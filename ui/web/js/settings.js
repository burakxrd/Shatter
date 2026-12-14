// js/settings.js — Settings, potfile view, event log shortcuts, device list.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

// ── Settings ──

/** Apply tool paths in the backend and keep the paths it actually uses
 *  (it falls back to auto-discovery when a saved path is invalid). */
async function applyToolPaths() {
    const res = await bridge.setToolPaths(store.hcPath || '', store.jtrPath || '');
    store.toolsChecked = true;   // the banner may speak now, even on a failure
    if (!res) {
        updateToolBanner();
        return;
    }
    store.hcPath = res.hc_path || null;
    store.jtrPath = res.jtr_path || null;
    store.hcAvailable = !!res.hashcat_available;
    store.jtrAvailable = !!res.jtr_available;
    updateEngineUI();
    document.getElementById('set-hc-path').value = res.hc_path || '';
    document.getElementById('set-jtr-path').value = res.jtr_path || '';
    // A saved folder that no longer holds the tool stays (a download may go
    // into it), but Settings says so and offers Download, not Reinstall.
    for (const [tool, path, ok] of [['hashcat', res.hc_path, store.hcAvailable],
                                    ['jtr', res.jtr_path, store.jtrAvailable]]) {
        document.getElementById(`path-note-${tool}`).classList.toggle('hidden', !(path && !ok));
        await setToolButtonLabel(tool, path, ok);
    }
    store.save();
}

async function browseFolder(type) {
    const res = await bridge.browseFolder();
    if (res && res.path) {
        if (type === 'hc') {
            store.hcPath = res.path;
            document.getElementById('set-hc-path').value = store.hcPath;
        } else {
            store.jtrPath = res.path;
            document.getElementById('set-jtr-path').value = store.jtrPath;
        }
        await applyToolPaths();
        if (type === 'hc') loadDevices();
    }
}

async function downloadTool(tool) {
    const btn = document.getElementById(`btn-dl-${tool}`);
    const container = document.getElementById(`dl-progress-${tool}`);
    const status = document.getElementById(`dl-status-${tool}`);
    const bar = document.getElementById(`dl-bar-${tool}`);
    setButtonLoading(btn, true);
    // Show the row (and its Cancel button) at once: looking up the release
    // can take a few seconds before the first progress event arrives.
    if (status) {
        status.textContent = 'Preparing download…';
        status.parentElement.classList.remove('is-error');
    }
    if (bar) bar.style.width = '0%';
    if (container) container.classList.remove('hidden');

    const res = tool === 'hashcat' ? await bridge.downloadHashcat() : await bridge.downloadJtr();
    if (res === null) {
        // Refused (the error toast is already shown): no callback will come.
        setButtonLoading(btn, false);
        if (container) container.classList.add('hidden');
    }
    // Otherwise the button stays in loading state until onDownloadDone fires.
}

let _toolInstallDirs = null;

/** Download (no tool, or none found at the saved path), Reinstall (Shatter's
 *  own copy) or Download portable copy (a system install, e.g. /usr/bin: the
 *  download goes beside it). */
async function setToolButtonLabel(tool, path, available = true) {
    const btn = document.getElementById(`btn-dl-${tool}`);
    if (!btn) return;
    if (!_toolInstallDirs) _toolInstallDirs = await bridge.toolInstallDirs();   // null: ask again next time
    const own = _toolInstallDirs && _toolInstallDirs[tool];
    const norm = (p) => String(p || '').replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
    const label = !path || !available ? 'Download'
        : own && (norm(path) + '/').startsWith(norm(own) + '/') ? 'Reinstall' : 'Download portable copy';
    // label is one of three fixed strings.
    btn.innerHTML = `<svg><use href="#i-download"/></svg>${label}`;
    btn.title = label === 'Download portable copy'
        ? `Download ${tool === 'hashcat' ? 'hashcat' : 'John the Ripper'} into Shatter's folder and use it instead of ${path}` : '';
}

async function cancelDownload(tool) {
    const btn = document.getElementById(`btn-dl-${tool}`);
    const status = document.getElementById(`dl-status-${tool}`);
    if (status) status.textContent = 'Cancelling...';
    await bridge.cancelDownload(tool);
}

// ── Wordlists ──

let wordlistDownloading = null;   // the id being downloaded
let wordlistDownloadName = '';    // its name, kept in the progress text

async function refreshWordlists() {
    const res = await bridge.listWordlists();
    if (!res) return;
    // A reload mid-download: pick the running download back up.
    if (res.downloading && !wordlistDownloading) {
        wordlistDownloading = res.downloading;
        wordlistDownloadName = (res.lists.find((w) => w.id === res.downloading) || {}).name || '';
        document.getElementById('wl-status').textContent = `Downloading ${wordlistDownloadName}…`;
        document.getElementById('wl-progress').classList.remove('hidden');
    }
    const rows = res.lists.map((w) => {
        const row = document.createElement('div');
        row.className = 'wl-row';
        const text = document.createElement('div');
        text.className = 'wl-text';
        const name = document.createElement('div');
        name.className = 'wl-name';
        name.textContent = w.name;
        const meta = document.createElement('span');
        meta.className = 'wl-meta';
        meta.textContent = `${w.words} passwords · ${w.size}`;
        name.append(' ', meta);
        const about = document.createElement('p');
        about.className = 'wl-about';
        about.textContent = w.about;
        text.append(name, about);
        const btn = document.createElement('button');
        btn.className = 'btn btn-sm';
        if (w.path) {
            const inUse = store.wordlistPath === w.path;
            btn.textContent = inUse ? 'In use' : 'Use';
            btn.disabled = inUse;
            btn.title = w.path;
            btn.onclick = () => useWordlist(w.path);
        } else {
            btn.innerHTML = '<svg><use href="#i-download"/></svg>Download';
            btn.disabled = !!wordlistDownloading;
            btn.onclick = () => downloadWordlist(w.id, w.name);
        }
        row.append(text, btn);
        return row;
    });
    document.getElementById('wordlist-catalog').replaceChildren(...rows);
}

function useWordlist(path) {
    store.wordlistPath = path;
    setPayloadValue('wordlist-path', path);
    store.save();
    scheduleEstimates();
    showToast(`Wordlist set to ${path.split(/[\\/]/).pop()}.`, 'success');
    refreshWordlists();
}

async function downloadWordlist(id, name) {
    if (wordlistDownloading) return;
    wordlistDownloading = id;
    wordlistDownloadName = name;
    document.getElementById('wl-status').textContent = `Downloading ${name}…`;
    document.getElementById('wl-bar').style.width = '0%';
    document.getElementById('wl-progress').classList.remove('hidden');
    refreshWordlists();
    if (await bridge.downloadWordlist(id) === null) {
        wordlistDownloading = null;
        document.getElementById('wl-progress').classList.add('hidden');
        refreshWordlists();
    }
}

async function cancelWordlistDownload() {
    document.getElementById('wl-status').textContent = 'Cancelling…';
    await bridge.cancelWordlistDownload();
}

window.onWordlistProgress = function (id, pct) {
    document.getElementById('wl-progress').classList.remove('hidden');
    const status = document.getElementById('wl-status');
    if (/Cancelling/.test(status.textContent)) return;
    if (pct < 0) {   // the archive is unpacked after the download
        document.getElementById('wl-bar').style.width = '100%';
        status.textContent = `Unpacking ${wordlistDownloadName}…`.replace(' …', '…');
        return;
    }
    document.getElementById('wl-bar').style.width = `${pct}%`;
    status.textContent = wordlistDownloadName ? `${wordlistDownloadName}: ${pct}%` : `Downloading… ${pct}%`;
};

window.onWordlistDone = function (id, ok, detail) {
    wordlistDownloading = null;
    document.getElementById('wl-progress').classList.add('hidden');
    if (ok) {
        // A wordlist the form has none of yet becomes its wordlist.
        if (!store.wordlistPath) useWordlist(detail);
        else showToast('Wordlist downloaded. Press Use to pick it.', 'success');
    } else {
        showToast(detail, detail === 'Download cancelled.' ? 'info' : 'error', 7000);
    }
    refreshWordlists();
};

// ── Potfile ──

let potfileEntries = [];
// Rows put into the table; the filter reaches the rest.
const POTFILE_RENDER_LIMIT = 500;

async function refreshPotfile() {
    const tbody = document.getElementById('potfile-tbody');
    tbody.innerHTML = '<tr><td colspan="3" class="dim">Loading…</td></tr>';
    document.getElementById('potfile-empty-state').classList.add('hidden');
    potfileEntries = (await bridge.getPotfile()) || [];
    renderPotfileRows();
}

function renderPotfileRows() {
    const tbody = document.getElementById('potfile-tbody');
    const q = document.getElementById('potfile-filter').value.trim().toLowerCase();
    const n = potfileEntries.length;
    document.getElementById('potfile-empty-state').classList.toggle('hidden', n > 0);
    const shown = q
        ? potfileEntries.filter((e) => e.hash.toLowerCase().includes(q) || String(e.password).toLowerCase().includes(q))
        : potfileEntries;
    // While filtering: how many match, out of how many.
    document.getElementById('potfile-count').textContent =
        !n ? '' : q ? `${shown.length} / ${n}` : String(n);
    const rows = shown.slice(0, POTFILE_RENDER_LIMIT).map(potfileRow);
    if (n && !shown.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 3;
        td.className = 'dim';
        td.textContent = 'No entry matches the filter.';
        tr.appendChild(td);
        rows.push(tr);
    }
    tbody.replaceChildren(...rows);
    const more = document.getElementById('potfile-more');
    const hidden = shown.length - rows.length;
    more.textContent = hidden > 0 ? `Showing ${POTFILE_RENDER_LIMIT} of ${shown.length}. Filter to find the others.` : '';
    more.classList.toggle('hidden', !(hidden > 0));
}

function potfileRow(e) {
    const tr = document.createElement('tr');
    const tdHash = document.createElement('td');
    tdHash.className = 'dim';
    tdHash.title = e.hash;
    tdHash.textContent = e.hash;

    // The password is what you came for: it wraps rather than being cut.
    const tdPass = document.createElement('td');
    tdPass.className = 'col-wrap';
    tdPass.textContent = e.password;

    const tdAct = document.createElement('td');
    tdAct.className = 'col-action';
    const copy = document.createElement('button');
    copy.className = 'btn btn-sm btn-ghost';
    copy.textContent = 'Copy';
    copy.setAttribute('aria-label', `Copy the password for ${e.hash}`);
    copy.onclick = async () => {
        await copyText(e.password);
        copy.textContent = 'Copied';
        setTimeout(() => { copy.textContent = 'Copy'; }, 1500);
    };
    const del = document.createElement('button');
    del.className = 'btn btn-sm btn-ghost';   // as in Sessions
    del.textContent = 'Delete';
    del.setAttribute('aria-label', `Delete the entry for ${e.hash}`);
    del.onclick = () => deletePotfileEntry(e.hash, e.raw ?? e.password, del);
    tdAct.append(copy, del);
    tr.append(tdHash, tdPass, tdAct);
    return tr;
}

/** Two clicks, as for sessions: the first arms the button for 4 s. */
async function deletePotfileEntry(hash, rawPassword, btn) {
    if (btn.dataset.confirm !== '1') {
        btn.dataset.confirm = '1';
        btn.textContent = 'Delete?';
        btn.classList.add('btn-danger');
        setTimeout(() => {
            if (btn.dataset.confirm !== '1') return;
            delete btn.dataset.confirm;
            btn.textContent = 'Delete';
            btn.classList.remove('btn-danger');
        }, 4000);
        return;
    }
    delete btn.dataset.confirm;
    btn.textContent = 'Delete';
    btn.classList.remove('btn-danger');
    const res = await bridge.deletePotfileEntry(hash, rawPassword);
    if (res === null) return;
    if (res.failed && res.failed.length) {
        showToast(`Could not update ${res.failed.join('; ')}`, 'error', 8000);
    } else {
        showToast(res.removed ? 'Entry deleted. Hashcat and John will crack this hash again.'
                              : 'The entry was already gone.', 'info');
    }
    await refreshPotfile();
}

async function clearPotfile() {
    showConfirm(
        'This deletes the hashcat and John potfiles listed here. Hashcat and John will crack these hashes again from scratch.',
        async () => {
            const res = await bridge.clearPotfile();
            refreshPotfile();
            if (res === null) return;   // refused: the bridge showed why
            if (res.failed && res.failed.length) {
                showToast(`Could not delete ${res.failed.join('; ')}`, 'error', 8000);
            } else {
                showToast('Potfiles cleared.', 'success');
            }
        },
        { title: 'Clear potfiles?', confirmLabel: 'Clear potfiles' },
    );
}

// ── Terminal Shortcuts ──

function toggleLogs() {
    terminal.toggle();
}

function clearTerminal() {
    terminal.clear(false);
}

// ── Device Loading ──

async function loadDevices() {
    const sel = document.getElementById('device-select');
    if (!store.hcPath) return;

    try {
        const devices = await bridge.getDevices();

        if (!devices || devices.length === 0) {
            sel.innerHTML = '<option value="" disabled selected>No devices found</option>';
            sel.disabled = true;
            return;
        }

        sel.disabled = false;
        sel.replaceChildren(...devices.map((d) => {
            const opt = document.createElement('option');
            opt.value = d.id;
            opt.textContent = d.name;
            return opt;
        }));
        scheduleEstimates();
    } catch (e) {
        console.error('Failed to load devices:', e);
        sel.innerHTML = '<option value="" disabled selected>Failed to load devices</option>';
        sel.disabled = true;
    }
}
