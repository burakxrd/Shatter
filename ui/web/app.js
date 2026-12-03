/**
 * app.js — Frontend logic for Shatter UI
 *
 * Architecture (code_review_v2):
 *   TerminalManager — Log display, auto-scroll, DOM limit, log colorization
 *   HashcatBridge   — Async wrapper over window.pywebview.api with central error handling
 *   SettingsStore   — Config save/restore, debounced auto-save, form ↔ state sync
 *   Main            — Orchestration, navigation, event listeners
 */

// ═══════════════════════════════════════════════
//  TerminalManager
// ═══════════════════════════════════════════════

class TerminalManager {
    constructor(logsPanelEl, options = {}) {
        this._events = document.getElementById('log-events');
        this._sessionInfo = document.getElementById('log-session-info');
        this._liveStats = document.getElementById('log-live-stats');
        this._logsPanel = logsPanelEl;
        this._userScrolledUp = false;
        this._lastStatus = null;
        this._crackedPasswords = new Set();
        this.MAX_EVENTS = 500;
        this.MAX_TRACKED = 10000;

        // Callback'ler — dışarıdan enjekte edilir
        this._onProgress = options.onProgress || (() => { });
        this._onExtractDone = options.onExtractDone || (() => { });
        this._onStatusDone = options.onStatusDone || (() => { });

        this._events.addEventListener('scroll', () => {
            const atBottom =
                this._events.scrollHeight - this._events.scrollTop <=
                this._events.clientHeight + 50;
            this._userScrolledUp = !atBottom;
        });
    }

    // ── Main Dispatcher ──

    /** Dispatch a structured event to the appropriate renderer. */
    renderEvent(event) {
        const type = event.type;
        const d = event.data || {};

        switch (type) {
            case 'session_start':
                this._addEventCard('start', `Session started — ${d.version}`, 'info');
                break;

            case 'device_info': {
                const mem = d.memory_total ? ` • ${d.memory_total} MB` : '';
                const currentName = document.getElementById('log-device-name').textContent;
                // Append if multiple devices are used
                if (currentName && !currentName.includes(d.name)) {
                    this._showSessionField('log-device-row', 'log-device-name', currentName + ', ' + d.name, 'log-device-detail', '');
                } else {
                    this._showSessionField('log-device-row', 'log-device-name', d.name, 'log-device-detail', mem);
                }
                break;
            }

            case 'hash_mode':
                this._showSessionField('log-hashmode-row', 'log-hashmode-name', d.name, 'log-hashmode-code', `m=${d.mode}`);
                break;

            case 'wordlist_file':
                this._showSessionField('log-wordlist-row', 'log-wordlist-name', d.name, null, null);
                break;

            case 'wordlist_count': {
                const el = document.getElementById('log-wordlist-detail');
                if (el) el.textContent = `${this._formatCount(d.count)} passwords`;
                document.getElementById('log-wordlist-row')?.classList.remove('hidden');
                this._sessionInfo.classList.remove('hidden');
                break;
            }

            case 'status':
                // Only add an event card when status actually changes
                if (d.status !== this._lastStatus) {
                    this._lastStatus = d.status;
                    const icon = 'status';
                    const cls = d.status === 'Cracked' ? 'success' : d.status === 'Exhausted' ? 'error' : 'info';
                    this._addEventCard(icon, `Status: ${d.status}`, cls);

                    // Terminal statuses that indicate the engine has finished.
                    // NOTE: Do NOT include 'Cracked' here — the hash_cracked event
                    // (which populates _crackedPasswords) is emitted AFTER the
                    // Cracked status line but BEFORE Stopped. Triggering onCrackDone
                    // on Cracked would fire the reveal before the password is known.
                    if (d.status === 'Stopped' || d.status === 'Exhausted') {
                        this._onStatusDone(d.status);
                    }
                }
                break;

            case 'speed':
                this._updateStat('log-speed', d.speed);
                break;

            case 'progress':
                this._onProgress(parseFloat(d.percent));
                break;

            case 'eta':
                this._updateStat('log-eta', d.eta);
                break;

            case 'recovered':
                this._updateStat('log-recovered', `${d.found}/${d.total}`);
                break;

            case 'queue_step':
                setQueueState(d.index, d.state, d.cracked);
                break;

            case 'speed_measured':
                onSpeedMeasured(d);
                break;

            case 'queue_loaded':
                queueRunning = true;
                queue.steps = d.steps;
                queue.states = d.states;
                queue.cracked = d.cracked;
                renderQueue();
                store.save();
                break;

            case 'result_rows':
                // A log card per new row, capped so a big list does not flood the log.
                addResultRows(d).slice(0, 20).forEach((r) => this._addCrackedCard(
                    r.account || shortHash(r.hash), r.empty ? '(empty)' : r.password));
                break;

            case 'hash_cracked':
                if (this._crackedPasswords.has(d.password)) {
                    break; // deduplicate
                }
                this._addCrackedPassword(d.password);
                this._addCrackedCard(d.hash, d.password);
                break;

            case 'error':
                this._addEventCard('error', d.message, 'error');
                break;

            case 'success':
                this._addEventCard('success', d.message, 'success');
                break;

            case 'info':
                this._addEventCard('info', d.message, 'info');
                break;

            case 'warning':
                this._addEventCard('warning', d.message, 'warning');
                break;

            case 'log':
                this._addEventCard('log', d.message, 'log');
                break;

            case 'extract_done':
                this._onExtractDone(d);
                break;

            case 'benchmark_result': {
                const label = `${d.name} (m=${d.mode})`;
                this._addEventCard('bench', `${label} — ${d.speed}`, 'info');
                break;
            }

            case 'separator': {
                const sep = document.createElement('div');
                sep.className = 'log-separator';
                this._events.appendChild(sep);
                break;
            }
        }

        this._trimEvents();
        this._autoScroll();
    }

    // ── Session Info ──

    _showSessionField(rowId, nameId, nameVal, detailId, detailVal) {
        const row = document.getElementById(rowId);
        if (!row) return;
        row.classList.remove('hidden');
        const nameEl = document.getElementById(nameId);
        if (nameEl) nameEl.textContent = nameVal;
        if (detailId) {
            const detailEl = document.getElementById(detailId);
            if (detailEl) detailEl.textContent = detailVal || '';
        }
        this._sessionInfo.classList.remove('hidden');
    }

    // ── Live Stats ──

    _updateStat(id, value) {
        // log-speed / log-eta / log-recovered have run-* twins on the dashboard
        for (const target of [id, id.replace(/^log-/, 'run-')]) {
            const el = document.getElementById(target);
            if (el) el.textContent = value;
        }
        this._liveStats.classList.remove('hidden');
    }

    // ── Event Cards ──

    /** Append one log line. The first argument is kept for call-site
     *  readability only; the level decides the marker colour. */
    _addEventCard(_kind, message, level) {
        const card = document.createElement('div');
        card.className = `log-event log-event-${level}`;

        const time = document.createElement('span');
        time.className = 'log-event-time';
        time.textContent = this._getTimestamp();

        const marker = document.createElement('span');
        marker.className = 'log-event-marker';

        const text = document.createElement('span');
        text.className = 'log-event-text';
        text.textContent = message;

        card.appendChild(time);
        card.appendChild(marker);
        card.appendChild(text);
        this._events.appendChild(card);
    }

    _addCrackedCard(hash, password) {
        const card = document.createElement('div');
        card.className = 'log-event-cracked';

        const header = document.createElement('div');
        header.className = 'log-cracked-header';

        const time = document.createElement('span');
        time.className = 'log-event-time';
        time.textContent = this._getTimestamp();

        const label = document.createElement('span');
        label.className = 'log-cracked-label';
        label.textContent = 'Password found';

        header.appendChild(time);
        header.appendChild(label);

        const body = document.createElement('div');
        body.className = 'log-cracked-body';

        const hashEl = document.createElement('div');
        hashEl.className = 'log-cracked-hash';
        hashEl.textContent = hash;
        hashEl.title = hash;

        const pwEl = document.createElement('div');
        pwEl.className = 'log-cracked-password';
        pwEl.textContent = password;

        body.appendChild(hashEl);
        body.appendChild(pwEl);

        card.appendChild(header);
        card.appendChild(body);
        this._events.appendChild(card);
    }

    // ── Utilities ──

    _trimEvents() {
        while (this._events.childElementCount > this.MAX_EVENTS) {
            this._events.removeChild(this._events.firstChild);
        }
    }

    _autoScroll() {
        if (!this._userScrolledUp) {
            this._events.scrollTop = this._events.scrollHeight;
        }
    }

    _getTimestamp() {
        const now = new Date();
        return (
            String(now.getHours()).padStart(2, '0') + ':' +
            String(now.getMinutes()).padStart(2, '0') + ':' +
            String(now.getSeconds()).padStart(2, '0')
        );
    }

    _formatCount(n) {
        const num = parseInt(n);
        if (isNaN(num)) return n;
        if (num >= 1_000_000_000) return (num / 1_000_000_000).toFixed(1) + 'B';
        if (num >= 1_000_000) return (num / 1_000_000).toFixed(1) + 'M';
        if (num >= 1_000) return (num / 1_000).toFixed(1) + 'K';
        return num.toLocaleString();
    }

    /** Clear all events, session info, and live stats. */
    clear(resetState = false) {
        this._events.innerHTML = '';
        this._sessionInfo.classList.add('hidden');
        this._liveStats.classList.add('hidden');
        ['log-device-row', 'log-hashmode-row', 'log-wordlist-row'].forEach((id) => {
            document.getElementById(id)?.classList.add('hidden');
        });
        ['log-device-name', 'log-device-detail'].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.textContent = '';
        });
        ['log-speed', 'log-eta', 'log-recovered', 'run-speed', 'run-eta', 'run-recovered'].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.textContent = '–';
        });
        this._lastStatus = null;
        this._userScrolledUp = false;

        if (resetState) {
            this._crackedPasswords.clear();
        }

        this._onProgress(0);
    }

    _addCrackedPassword(key) {
        if (this._crackedPasswords.size >= this.MAX_TRACKED) {
            // En eski %10'unu sil (Set insertion order korunur)
            const toDelete = Math.floor(this.MAX_TRACKED * 0.1);
            const iter = this._crackedPasswords.values();
            for (let i = 0; i < toDelete; i++) {
                this._crackedPasswords.delete(iter.next().value);
            }
        }
        this._crackedPasswords.add(key);
    }

    /** Toggle the slide-over logs panel. */
    toggle() {
        this._setOpen(!this._logsPanel.classList.contains('open'));
    }

    _setOpen(open) {
        this._logsPanel.classList.toggle('open', open);
        document.body.classList.toggle('logs-open', open);
        document.getElementById('btn-logs')?.setAttribute('aria-pressed', String(open));
        updateLogsActivity();
    }

    /** Open the logs panel. */
    open() {
        this._setOpen(true);
    }
}

// ═══════════════════════════════════════════════
//  HashcatBridge
// ═══════════════════════════════════════════════

class HashcatBridge {
    /**
     * Central API call wrapper — handles the standard response envelope.
     * @returns {Promise<*>} The `data` field on success, or null on error.
     */
    async _call(method, ...args) {
        try {
            const res = await window.pywebview.api[method](...args);
            // Standard envelope: { success, data, error }
            if (res && typeof res.success !== 'undefined') {
                if (!res.success) {
                    if (res.error) showToast(res.error, 'error');
                    return null;
                }
                return res.data;
            }
            // Fallback for methods that don't return the envelope (minimize, close)
            return res;
        } catch (e) {
            console.error(`API call failed: ${method}`, e);
            showToast(`API Error: ${e.message || e}`, 'error');
            return null;
        }
    }

    detectHash(val, usernames) { return this._call('detect_hash', val, usernames); }
    detectHashFile(path, usernames) { return this._call('detect_hash_file', path, usernames); }
    rememberMode(signature, mode) { return this._call('remember_mode', signature, mode); }
    extractHash() { return this._call('extract_hash'); }
    loadHashFile() { return this._call('load_hash_file'); }
    selectWordlist() { return this._call('select_wordlist'); }
    addRule() { return this._call('add_rule'); }
    startCrack(settings) { return this._call('start_crack', settings); }
    restoreCrack(session) { return this._call('restore_crack', session); }
    startQueue(settings, steps) { return this._call('start_queue', settings, steps); }
    getLadders(wordlist) { return this._call('get_ladders', wordlist); }
    saveLadder(name, steps, replace) { return this._call('save_ladder', name, steps, replace); }
    deleteLadder(name) { return this._call('delete_ladder', name); }
    estimateSteps(steps, mode, device, opts) { return this._call('estimate_steps', steps, mode, device, opts); }
    measureSpeed(mode, device, optimized) { return this._call('measure_speed', mode, device, optimized); }
    previewCommand(settings, steps) { return this._call('preview_command', settings, steps); }
    listSessions() { return this._call('list_sessions'); }
    deleteSession(name) { return this._call('delete_session', name); }
    stopCrack() { return this._call('stop_crack'); }
    pauseCrack() { return this._call('pause_crack'); }
    resumeCrack() { return this._call('resume_crack'); }
    checkpointCrack() { return this._call('checkpoint_crack'); }
    isRunning() { return this._call('is_running'); }
    getDevices() { return this._call('get_devices'); }
    runBenchmark(deviceId) { return this._call('run_benchmark', deviceId); }
    browseFolder() { return this._call('browse_folder'); }
    browseRestoreFile() { return this._call('browse_restore_file'); }
    getConfig() { return this._call('get_config'); }
    saveConfig(cfg) { return this._call('save_config', cfg); }
    setToolPaths(hc, jtr) { return this._call('set_tool_paths', hc, jtr); }
    getPotfile() { return this._call('get_potfile'); }
    clearPotfile() { return this._call('clear_potfile'); }
    getWindowSize() { return this._call('get_window_size'); }
    resize(w, h) { return this._call('resize', w, h); }
    downloadHashcat() { return this._call('download_hashcat'); }
    downloadJtr() { return this._call('download_jtr'); }
    cancelDownload(tool) { return this._call('cancel_download', tool); }
    exportResults(fmt) { return this._call('export_results', fmt); }
    resultsText() { return this._call('results_text'); }
}

// ═══════════════════════════════════════════════
//  SettingsStore
// ═══════════════════════════════════════════════

class SettingsStore {
    constructor(bridge) {
        this._bridge = bridge;
        this._saveTimeout = null;

        // Persistent state
        this.wordlistPath = null;
        this.wordlist2Path = null;
        this.rulePaths = [];
        this.hashFilePath = null;
        this.hcPath = null;
        this.jtrPath = null;
        this.engine = 'auto';      // 'auto' | 'hashcat' | 'jtr'
        this.engineHint = null;    // 'jtr' when the hash came from a *2john tool
        this.usernames = 'auto';   // 'auto' | 'yes' | 'no' (hash lists only)
    }

    /** Collect current form state into a settings object. */
    getSettingsObject() {
        return {
            hash: document.getElementById('hash-input').value.trim(),
            m_value: document.getElementById('hash-mode').value.trim(),
            wordlist: this.wordlistPath,
            wordlist2: this.wordlist2Path,
            rules: this.rulePaths,
            hash_file_path: this.hashFilePath,
            mask: document.getElementById('mask-input').value.trim(),
            increment: document.getElementById('set-increment').checked,
            increment_min: document.getElementById('increment-min').value.trim(),
            increment_max: document.getElementById('increment-max').value.trim(),
            device: document.getElementById('device-select').value,
            attack_mode: document.getElementById('set-attack-mode').value,
            workload_profile: document.getElementById('set-workload').value,
            optimized_kernel: document.getElementById('set-opt-kernel').checked,
            session_name: document.getElementById('set-session').value.trim(),
            hwmon_temp_abort: document.getElementById('set-temp').value.trim(),
            disable_potfile: document.getElementById('set-disable-potfile').checked,
            disable_self_test: document.getElementById('set-disable-self-test').checked,
            skip: document.getElementById('set-skip').value.trim(),
            limit: document.getElementById('set-limit').value.trim(),
            engine: this.engine,
            engine_hint: this.engineHint,
            jtr_format: document.getElementById('jtr-format').value.trim(),
            usernames: this.usernames,
        };
    }

    /** Debounced save — persists config 500ms after last change. */
    save() {
        const cfg = this.getSettingsObject();
        cfg.hc_path = this.hcPath;
        cfg.jtr_path = this.jtrPath;
        cfg.queue = queue.steps;
        cfg.profiles_hidden = !!this.profilesHidden;
        cfg.command_hidden = !!this.commandHidden;
        scheduleEstimates();
        safeStorageSet('shatter_settings_backup', JSON.stringify(cfg));

        if (this._saveTimeout) clearTimeout(this._saveTimeout);
        this._saveTimeout = setTimeout(async () => {
            await this._bridge.saveConfig(cfg);
            safeStorageRemove('shatter_settings_backup');
            this._saveTimeout = null;
        }, 500);
    }

    /** Restore config from backend and populate all form fields. */
    async restore() {
        const cfg = await this._bridge.getConfig();
        if (!cfg) return null;

        if (cfg.hash) document.getElementById('hash-input').value = cfg.hash;
        if (cfg.m_value) document.getElementById('hash-mode').value = cfg.m_value;
        if (cfg.wordlist) {
            this.wordlistPath = cfg.wordlist;
            setPayloadValue('wordlist-path', this.wordlistPath);
        }
        if (cfg.rules) {
            this.rulePaths = cfg.rules;
            this.updateRuleLabel();
        }
        if (cfg.hash_file_path) {
            this.hashFilePath = cfg.hash_file_path;
            showHashFile(this.hashFilePath);
        }
        if (['auto', 'yes', 'no'].includes(cfg.usernames)) this.usernames = cfg.usernames;
        this.profilesHidden = !!cfg.profiles_hidden;
        applyProfilesHidden();
        this.commandHidden = !!cfg.command_hidden;
        applyCommandHidden();
        if (Array.isArray(cfg.queue)) {
            queue.steps = cfg.queue;
            queue.states = cfg.queue.map(() => 'waiting');
            queue.cracked = cfg.queue.map(() => 0);
            renderQueue();
        }
        updateUsernamesUI();
        autoGrowHash();
        if (cfg.wordlist2) {
            this.wordlist2Path = cfg.wordlist2;
            setPayloadValue('wordlist2-path', this.wordlist2Path);
        }
        if (cfg.mask) document.getElementById('mask-input').value = cfg.mask;
        document.getElementById('set-increment').checked = !!cfg.increment;
        if (cfg.increment_min) document.getElementById('increment-min').value = cfg.increment_min;
        if (cfg.increment_max) document.getElementById('increment-max').value = cfg.increment_max;
        if (cfg.engine) this.engine = cfg.engine;
        if (cfg.engine_hint) this.engineHint = cfg.engine_hint;
        if (cfg.jtr_format) document.getElementById('jtr-format').value = cfg.jtr_format;
        if (cfg.attack_mode) {
            document.getElementById('set-attack-mode').value = cfg.attack_mode;
            updatePayloadVisibility(cfg.attack_mode);
        }
        if (cfg.workload_profile) document.getElementById('set-workload').value = cfg.workload_profile;
        if (cfg.optimized_kernel) document.getElementById('set-opt-kernel').checked = cfg.optimized_kernel;
        if (cfg.session_name) document.getElementById('set-session').value = cfg.session_name;
        if (cfg.hwmon_temp_abort) document.getElementById('set-temp').value = cfg.hwmon_temp_abort;
        if (cfg.disable_potfile) document.getElementById('set-disable-potfile').checked = cfg.disable_potfile;
        if (cfg.disable_self_test) document.getElementById('set-disable-self-test').checked = cfg.disable_self_test;
        if (cfg.skip) document.getElementById('set-skip').value = cfg.skip;
        if (cfg.limit) document.getElementById('set-limit').value = cfg.limit;

        if (cfg.hc_path) {
            this.hcPath = cfg.hc_path;
            document.getElementById('set-hc-path').value = this.hcPath;
            const hcBtn = document.getElementById('btn-dl-hashcat');
            if (hcBtn) hcBtn.innerHTML = hcBtn.innerHTML.replace('Download', 'Reinstall');
        }
        if (cfg.jtr_path) {
            this.jtrPath = cfg.jtr_path;
            document.getElementById('set-jtr-path').value = this.jtrPath;
            const jtrBtn = document.getElementById('btn-dl-jtr');
            if (jtrBtn) jtrBtn.innerHTML = jtrBtn.innerHTML.replace('Download', 'Reinstall');
        }

        return cfg;
    }

    /** Update the rule count/name label. */
    updateRuleLabel() {
        const lbl = document.getElementById('rule-paths');
        const n = this.rulePaths.length;
        lbl.classList.toggle('is-empty', n === 0);
        if (n === 0) {
            lbl.textContent = 'No rules';
        } else if (n === 1) {
            lbl.textContent = this.rulePaths[0].split(/[\\/]/).pop();
        } else {
            lbl.textContent = `${n} rules: ` + this.rulePaths.map((r) => r.split(/[\\/]/).pop()).join(', ');
        }
        lbl.title = this.rulePaths.join('\n');
    }

    /** Attach auto-save listeners to all form elements. */
    attachAutoSave() {
        document.querySelectorAll('input, select').forEach((el) => {
            if (el.id === 'hash-input') return; // has its own handler
            el.addEventListener('change', () => this.save());
            if (el.type === 'text' || el.type === 'number') {
                el.addEventListener('keyup', () => this.save());
            }
        });
    }
}

// ═══════════════════════════════════════════════
//  Globals & Initialization
// ═══════════════════════════════════════════════

const terminal = new TerminalManager(
    document.getElementById('logs-panel'),
    {
        onProgress: (percent) => updateProgress(percent),
        onExtractDone: (d) => {
            setButtonLoading(document.getElementById('btn-extract'), false);
            if (d.error) {
                showToast(d.error, 'error');
            } else if (d.hash) {
                store.engineHint = d.engine === 'jtr' ? 'jtr' : null;
                document.getElementById('hash-input').value = d.hash;
                document.getElementById('hash-input').dispatchEvent(new Event('input'));
                updateEngineUI();
            }
        },
        onStatusDone: (status) => {
            // In a queue a step that runs out is followed by the next step;
            // the backend's final "Stopped" ends the run.
            if (status === 'Exhausted' && queueRunning) return;
            if (isCracking) {
                window.onCrackDone();
            }
            // Reset benchmark button if a benchmark was running
            if (typeof isBenchmarking !== 'undefined' && isBenchmarking) {
                resetBenchmarkButton();
            }
        }
    }
);
const bridge = new HashcatBridge();
const store = new SettingsStore(bridge);

let isCracking = false;
let pendingStart = null;

// Info tips: the markup carries a text fallback; swap in the drawn icon.
document.querySelectorAll('.info-tip').forEach((el) => {
    el.innerHTML = '<svg><use href="#i-info"/></svg>';
    el.setAttribute('role', 'note');
    el.setAttribute('aria-label', el.dataset.tip);
});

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

    setTimeout(() => {
        toast.classList.add('is-leaving');
        setTimeout(() => toast.remove(), 200);
    }, duration);
}

function showConfirm(message, onConfirm, { title = 'Are you sure?', confirmLabel = 'Confirm' } = {}) {
    document.getElementById('confirm-modal')?.remove();

    const overlay = document.createElement('div');
    overlay.id = 'confirm-modal';
    overlay.className = 'dialog-backdrop';

    const dialog = document.createElement('div');
    dialog.className = 'dialog';
    dialog.setAttribute('role', 'alertdialog');
    dialog.setAttribute('aria-modal', 'true');

    const h = document.createElement('h2');
    h.className = 'dialog-title';
    h.textContent = title;

    const msg = document.createElement('p');
    msg.className = 'dialog-msg';
    msg.textContent = message;

    const actions = document.createElement('div');
    actions.className = 'dialog-actions';

    const close = () => { overlay.remove(); document.removeEventListener('keydown', onKey); };
    const onKey = (e) => { if (e.key === 'Escape') close(); };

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
        status.textContent = `Downloading… ${dlMB} / ${totalMB} MB (${percent}%)`;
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
            loadDevices();
            if (btn) btn.innerHTML = btn.innerHTML.replace('Download', 'Reinstall');
        } else {
            store.jtrPath = detail;
            document.getElementById('set-jtr-path').value = detail;
            if (btn) btn.innerHTML = btn.innerHTML.replace('Download', 'Reinstall');
        }
        store.save();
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

// ── Dashboard Actions ──

let _hashDetectTimer = null;
let _lastManualWarningShown = false;
// The last detection: its format signature and candidate modes (for the chips).
let _detection = { signature: null, candidates: [] };
let _detectSeq = 0;

/** Show a detection result: the picked mode, and the other candidates as chips. */
function applyDetection(res, { keepMode = false } = {}) {
    const modeEl = document.getElementById('hash-mode');
    _detection = { signature: res.signature || null, candidates: res.candidates || [],
        source: res.source || null };
    if (res.needs_manual_selection) {
        if (!keepMode) modeEl.value = '';
        if (res.mixed) {
            setAlgo('Mixed hash types in this list: enter the mode', true);
        } else if (effectiveEngine() === 'jtr') {
            setAlgo('Unknown to hashcat · John detects it');
        } else {
            setAlgo('Not recognised: enter the hashcat mode', true);
        }
        if (!res.mixed && !_lastManualWarningShown && store.engine === 'hashcat') {
            showToast('Hash type not recognised. Enter the hashcat mode, or switch the engine to Auto or John.', 'warning');
            _lastManualWarningShown = true;
        }
    } else {
        if (!keepMode || !modeEl.value.trim()) modeEl.value = res.m_value;
        _lastManualWarningShown = false;
    }
    renderCandidates();
}

function candidateLabel(c) {
    return `${c.name} (m=${c.mode})`;
}

/** The type label follows the mode field: a known candidate shows its name. */
function renderCandidates() {
    const box = document.getElementById('mode-candidates');
    const cands = _detection.candidates;
    const mode = document.getElementById('hash-mode').value.trim();
    const current = cands.find((c) => c.mode === mode);
    if (current) {
        const list = _detection.source === 'list';
        setAlgo(`${candidateLabel(current)}${list ? ' · from the first lines' : ''}`);
    } else if (cands.length && mode) {
        setAlgo(`Mode ${mode} (set by hand)`);
    } else if (cands.length) {
        setAlgo('Enter the mode, or pick a type below', true);
    }
    if (cands.length < 2 || effectiveEngine() === 'jtr') {
        box.replaceChildren();
        box.classList.add('hidden');
        return;
    }
    const label = document.createElement('span');
    label.className = 'cand-label';
    label.textContent = 'Same format:';
    box.replaceChildren(label, ...cands.map((c) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'cand-chip';
        b.classList.toggle('is-active', c.mode === mode);
        b.setAttribute('aria-pressed', String(c.mode === mode));
        b.textContent = candidateLabel(c);
        b.title = `Use mode ${c.mode} (${c.name}); Shatter remembers it for this format`;
        b.disabled = isCracking;
        b.onclick = () => pickCandidate(c.mode);
        return b;
    }));
    box.classList.remove('hidden');
}

/** A candidate picked by hand: use it, and remember it for this format. */
async function pickCandidate(mode) {
    if (isCracking) return;
    document.getElementById('hash-mode').value = mode;
    renderCandidates();
    updateEngineUI();
    store.save();
    if (_detection.signature) await bridge.rememberMode(_detection.signature, mode);
}

/** Detect a loaded hash list from its first lines. */
async function detectHashFile({ keepMode = false } = {}) {
    if (!store.hashFilePath) return;
    const seq = ++_detectSeq;
    const res = await bridge.detectHashFile(store.hashFilePath, store.usernames);
    if (seq !== _detectSeq || !res) return;
    applyDetection(res, { keepMode });
    updateEngineUI();
    store.save();
}

const ALGO_EMPTY = 'Paste a hash to detect it';

function setAlgo(text, unknown = false) {
    const el = document.getElementById('algo-name');
    el.textContent = text;
    el.title = text;
    el.classList.toggle('is-unknown', unknown);
}

// The hash field is one line for one hash and grows when a list is pasted.
function autoGrowHash() {
    const el = document.getElementById('hash-input');
    const lines = el.value.replace(/\s+$/, '').split('\n').length;
    el.rows = Math.min(Math.max(lines, 1), 8);
    el.classList.toggle('is-multi', lines > 1);
    document.getElementById('usernames-field').classList.toggle(
        'hidden', !(lines > 1 || store.hashFilePath));
}

function updateUsernamesUI() {
    document.querySelectorAll('#usernames-seg button').forEach((b) => {
        b.setAttribute('aria-checked', String(b.dataset.usernames === store.usernames));
    });
}

document.getElementById('usernames-seg').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-usernames]');
    if (!b || b.disabled) return;
    store.usernames = b.dataset.usernames;
    updateUsernamesUI();
    store.save();
    // How lines are read changes which part is the hash: detect again.
    const pasted = document.getElementById('hash-input').value.trim();
    if (store.hashFilePath) {
        detectHashFile({ keepMode: true });
    } else if (pasted) {
        detectPasted(pasted, { keepMode: true });
    }
});

// Enter does not add lines; lists arrive by paste.
document.getElementById('hash-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') e.preventDefault();
});

document.getElementById('hash-input').addEventListener('input', autoGrowHash);

document.getElementById('hash-input').addEventListener('input', (e) => {
    // Typing replaces an extracted hash, so its engine hint no longer applies.
    if (e.isTrusted && store.engineHint) {
        store.engineHint = null;
        updateEngineUI();
    }
    const val = e.target.value.trim();
    if (!val) {
        setAlgo(ALGO_EMPTY);
        _detection = { signature: null, candidates: [] };
        renderCandidates();
        cancelDetection();
        _lastManualWarningShown = false;
        store.save();   // also refreshes the command panel and estimates
        return;
    }

    if (_hashDetectTimer) clearTimeout(_hashDetectTimer);
    _hashDetectTimer = setTimeout(() => detectPasted(val), 300);
});

/** Detect pasted text. Any newer detection (paste, file, clear) wins. */
async function detectPasted(val, { keepMode = false } = {}) {
    _hashDetectTimer = null;
    const seq = ++_detectSeq;
    const res = await bridge.detectHash(val, store.usernames);
    if (seq !== _detectSeq || !res) return;
    store.hashFilePath = null;
    document.getElementById('hashfile-label').classList.add('hidden');
    applyDetection(res, { keepMode });
    updateEngineUI();
    store.save();
}

/** Drop a pending or running detection (a file was loaded, or the hash cleared). */
function cancelDetection() {
    if (_hashDetectTimer) clearTimeout(_hashDetectTimer);
    _hashDetectTimer = null;
    _detectSeq++;
}

function showHashFile(path) {
    const lbl = document.getElementById('hashfile-label');
    lbl.replaceChildren();
    lbl.insertAdjacentHTML('afterbegin', '<svg><use href="#i-file"/></svg>');
    lbl.append(`Hash list: ${path.split(/[\\/]/).pop()}`);
    lbl.title = path;
    lbl.classList.remove('hidden');
    autoGrowHash();
}

function setPayloadValue(id, path) {
    const el = document.getElementById(id);
    el.textContent = path ? path.split(/[\\/]/).pop() : 'No wordlist selected';
    el.title = path || '';
    el.classList.toggle('is-empty', !path);
}

function clearHash() {
    cancelDetection();
    document.getElementById('hash-input').value = '';
    setAlgo(ALGO_EMPTY);
    _detection = { signature: null, candidates: [] };
    renderCandidates();
    document.getElementById('hash-mode').value = '0';
    store.hashFilePath = null;
    store.engineHint = null;
    document.getElementById('hashfile-label').classList.add('hidden');
    autoGrowHash();
    updateEngineUI();
    store.save();
}

async function extractHash() {
    const btn = document.getElementById('btn-extract');
    setButtonLoading(btn, true);
    const res = await bridge.extractHash();
    if (!res || res.cancelled || res.error) {
        setButtonLoading(btn, false);
    }
    // Success path waits for "extract_done" event.
}

async function loadHashFile() {
    const btn = document.getElementById('btn-load-hashfile');
    setButtonLoading(btn, true);
    const res = await bridge.loadHashFile();
    setButtonLoading(btn, false);
    if (res && res.path) {
        cancelDetection();
        store.hashFilePath = res.path;
        store.engineHint = null;
        document.getElementById('hash-input').value = '';
        showHashFile(res.path);
        setAlgo('Hash list: set the mode to match its hashes', true);
        _detection = { signature: null, candidates: [] };
        renderCandidates();
        updateEngineUI();
        store.save();
        await detectHashFile();
    }
}

async function selectWordlist() {
    const btn = document.getElementById('btn-wordlist');
    setButtonLoading(btn, true);
    const res = await bridge.selectWordlist();
    setButtonLoading(btn, false);
    if (res && res.path) {
        store.wordlistPath = res.path;
        setPayloadValue('wordlist-path', res.path);
        store.save();
    }
}

async function selectWordlist2() {
    const btn = document.getElementById('btn-wordlist2');
    setButtonLoading(btn, true);
    const res = await bridge.selectWordlist();
    setButtonLoading(btn, false);
    if (res && res.path) {
        store.wordlist2Path = res.path;
        setPayloadValue('wordlist2-path', res.path);
        store.save();
    }
}

async function addRule() {
    const btn = document.getElementById('btn-add-rule');
    setButtonLoading(btn, true);
    const res = await bridge.addRule();
    setButtonLoading(btn, false);
    if (res && res.path) {
        store.rulePaths.push(res.path);
        store.updateRuleLabel();
        store.save();
    }
}

function clearRules() {
    store.rulePaths = [];
    store.updateRuleLabel();
    store.save();
}

/**
 * Show/hide payload inputs based on the selected attack mode.
 *
 * Mode 0 (Straight):   Wordlist + Rules
 * Mode 1 (Combinator): Left Wordlist + Right Wordlist
 * Mode 3 (Mask):       Mask only
 * Mode 6 (Hybrid W+M): Wordlist + Mask
 * Mode 7 (Hybrid M+W): Wordlist + Mask
 */
function updatePayloadVisibility(mode) {
    const show = (id, on) => document.getElementById(id).classList.toggle('hidden', !on);
    const wordlist = ['0', '9', '1', '6', '7'].includes(mode);
    show('wordlist-row', wordlist);
    show('wordlist2-row', mode === '1');
    show('rule-section', mode === '0' || mode === '9');
    show('mask-row', ['3', '6', '7'].includes(mode));
    document.getElementById('wordlist-btn-label').textContent = mode === '1' ? 'Left wordlist' : 'Wordlist';
}

document.getElementById('set-attack-mode').addEventListener('change', (e) => {
    updatePayloadVisibility(e.target.value);
    updateEngineUI();
    store.save();
});

// ── Engine choice ──

/** Whether the backend can run each engine. It reports this from
 *  set_tool_paths (john may be on PATH with no folder saved); until then
 *  fall back to the saved paths. */
function hcAvailable() { return store.hcAvailable ?? !!store.hcPath; }
function jtrAvailable() { return store.jtrAvailable ?? !!store.jtrPath; }

/** The engine a run would use: the preview of CrackManager.resolve_engine,
 *  fed with the backend's availability facts. The backend decides at Start. */
function effectiveEngine() {
    if (store.engine !== 'auto') return store.engine;
    if (!jtrAvailable()) return 'hashcat';
    const mode = document.getElementById('hash-mode').value.trim();
    if (store.engineHint === 'jtr' || !mode || !hcAvailable()) return 'jtr';
    return 'hashcat';
}

function updateEngineUI() {
    document.querySelectorAll('#engine-seg button').forEach((b) => {
        b.setAttribute('aria-checked', String(b.dataset.engine === store.engine));
    });
    const eff = effectiveEngine();
    document.getElementById('mode-field').classList.toggle('hidden', eff === 'jtr');
    document.getElementById('mode-candidates').classList.toggle(
        'hidden', eff === 'jtr' || _detection.candidates.length < 2);
    document.getElementById('format-field').classList.toggle('hidden', eff !== 'jtr');

    const note = document.getElementById('engine-note');
    let text = '';
    if (store.engine === 'auto' && eff === 'jtr') {
        if (store.engineHint === 'jtr') text = 'Auto: John the Ripper, because this hash came from a *2john extractor.';
        else if (!hcAvailable()) text = 'Auto: John the Ripper, because hashcat is not set up.';
        else text = 'Auto: John the Ripper, because no hashcat mode is known. John detects the format itself.';
    }
    const attack = document.getElementById('set-attack-mode').value;
    if (eff === 'jtr' && !['0', '3'].includes(attack)) {
        text = (text ? text + ' ' : '') + 'John runs wordlist and mask attacks only; switch the engine to Hashcat for this attack mode.';
    }
    note.textContent = text;
    note.classList.toggle('hidden', !text);
    scheduleEstimates();
}

document.getElementById('engine-seg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-engine]');
    if (!btn || btn.disabled) return;
    store.engine = btn.dataset.engine;
    updateEngineUI();
    store.save();
});

document.getElementById('engine-seg').addEventListener('keydown', (e) => {
    if (!['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
    const buttons = [...document.querySelectorAll('#engine-seg button')];
    const i = buttons.findIndex((b) => b.dataset.engine === store.engine);
    const next = buttons[(i + (e.key === 'ArrowRight' ? 1 : buttons.length - 1)) % buttons.length];
    next.click();
    next.focus();
    e.preventDefault();
});

document.getElementById('hash-mode').addEventListener('input', () => {
    updateEngineUI();
    renderCandidates();
});

// ── Cracked Reveal ──

/** Switch the dashboard between idle (start buttons), running (run panel)
 *  and result (password panel). */
function setRunUI(state) {
    document.querySelector('.actions').classList.toggle('hidden', state !== 'idle');
    document.getElementById('process-controls').classList.toggle('hidden', state !== 'running');
    document.getElementById('cracked-reveal').classList.toggle('hidden', state !== 'result');
    updateLogsActivity();
}

function updateLogsActivity() {
    const open = document.getElementById('logs-panel').classList.contains('open');
    document.getElementById('logs-activity').classList.toggle('hidden', open || !(isCracking || isBenchmarking));
}

let revealPassword = '';

function showResult(password, empty = false) {
    revealPassword = password;
    document.getElementById('cracked-password-display').textContent = empty ? '(empty)' : password;
    document.getElementById('copy-label').textContent = 'Copy';
    setRunUI('result');
}

async function copyText(text) {
    try {
        await navigator.clipboard.writeText(text);
    } catch (e) {
        // WebKitGTK may refuse the async clipboard; fall back to a selection copy.
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
    }
}

async function copyPassword() {
    await copyText(revealPassword);
    document.getElementById('copy-label').textContent = 'Copied';
}

// ── Results ──

const results = { rows: [], byKey: new Map(), cracked: 0, total: 0, accounts: false };
// Rows put into the table; the rest are reached with the filter or an export.
const RESULTS_RENDER_LIMIT = 500;
let resultsFrame = 0;

function resetResults() {
    results.rows = [];
    results.byKey = new Map();
    results.cracked = 0;
    results.total = 0;
    results.accounts = false;
    document.getElementById('results-filter').value = '';
    renderResultRows();
}

/** Rows from a result_rows event. A row whose key is known replaces the
 *  old one (John's exact --show password after its live line). Returns the
 *  rows that are new. */
function addResultRows(d) {
    const fresh = [];
    for (const r of d.rows) {   // a loop, not push(...rows): 100k args overflow the stack
        const at = r.key ? results.byKey.get(r.key) : undefined;
        if (at !== undefined) {
            results.rows[at] = r;
        } else {
            if (r.key) results.byKey.set(r.key, results.rows.length);
            results.rows.push(r);
            fresh.push(r);
        }
    }
    results.cracked = d.cracked;
    results.total = d.total;
    results.accounts = !!d.accounts;
    renderResultRows();
    return fresh;
}

/** One account gets the big reveal at the end; a list gets the table. */
function isSingleResult() {
    return results.total <= 1 && results.rows.length <= 1;
}

function shortHash(h) {
    return h.length > 26 ? `${h.slice(0, 12)}…${h.slice(-8)}` : h;
}

function resultCell(text, cls) {
    const td = document.createElement('td');
    td.textContent = text;
    if (cls) td.className = cls;
    return td;
}

/** Render on the next frame: a burst of events costs one render. */
function renderResultRows() {
    if (resultsFrame) return;
    resultsFrame = requestAnimationFrame(() => {
        resultsFrame = 0;
        drawResultRows();
    });
}

function drawResultRows() {
    document.getElementById('results-panel').classList.toggle(
        'hidden', results.rows.length === 0 || isSingleResult());
    document.getElementById('results-table').classList.toggle('no-accounts', !results.accounts);
    document.getElementById('results-count').textContent = results.total
        ? `${results.cracked} of ${results.total} cracked`
        : `${results.cracked} cracked`;

    const q = document.getElementById('results-filter').value.trim().toLowerCase();
    const body = document.getElementById('results-body');
    const trs = [];
    let matched = 0;
    // Newest first
    for (let i = results.rows.length - 1; i >= 0; i--) {
        const r = results.rows[i];
        if (q && ![r.account || '', r.hash, r.password].some((v) => v.toLowerCase().includes(q))) continue;
        matched++;
        if (trs.length >= RESULTS_RENDER_LIMIT) continue;
        const tr = document.createElement('tr');
        const hashTd = resultCell(shortHash(r.hash), 'mono');
        hashTd.title = r.hash;
        const pwTd = resultCell(r.empty ? '(empty)' : r.password, r.empty ? 'mono is-empty' : 'mono pw');
        const btn = document.createElement('button');
        btn.className = 'btn btn-sm btn-ghost';
        btn.textContent = 'Copy';
        btn.title = 'Copy password';
        btn.onclick = () => copyText(r.password);
        const actTd = document.createElement('td');
        actTd.className = 'col-act';
        actTd.append(btn);
        tr.append(resultCell(r.account || '', 'col-account'), hashTd, pwTd,
            resultCell(r.step ? `step ${r.step}` : (r.source === 'potfile' ? 'potfile' : 'this run'),
                'col-source'), actTd);
        trs.push(tr);
    }
    body.replaceChildren();
    for (const tr of trs) body.append(tr);
    const more = document.getElementById('results-more');
    more.classList.toggle('hidden', matched <= trs.length);
    more.textContent = `Showing the newest ${trs.length} of ${matched.toLocaleString('en-US')}. `
        + 'Filter to find others, or export the full list.';
}

async function copyAllResults() {
    const res = await bridge.resultsText();
    if (!res) return;
    await copyText(res.text);
    showToast(`Copied ${results.rows.length} result${results.rows.length === 1 ? '' : 's'}.`, 'success');
}

async function exportResults(fmt) {
    const res = await bridge.exportResults(fmt);
    if (res && res.path) showToast(`Saved to ${res.path.split(/[\\/]/).pop()}.`, 'success');
}

// ── Attack queue ──

const queue = { steps: [], states: [], cracked: [], running: false };
let queueRunning = false;   // a queue run (or queue restore) is in progress
// Time estimates for the queue (estimate_steps result for queue.steps), or null.
const estimates = { queue: null };
const STEP_KEYS = ['attack_mode', 'wordlist', 'wordlist2', 'rules', 'mask',
    'custom_charset_1', 'custom_charset_2', 'custom_charset_3', 'custom_charset_4',
    'increment', 'increment_min', 'increment_max'];
let laddersCache = [];

function fileName(path) { return String(path).split(/[\\/]/).pop(); }

/** Mirrors core/attack_queue.step_from_settings. */
function stepFromSettings(settings) {
    const step = {};
    for (const k of STEP_KEYS) {
        const v = settings[k];
        if (v === undefined || v === null || v === '' || v === false
            || (Array.isArray(v) && v.length === 0)) continue;
        step[k] = Array.isArray(v) ? [...v] : v;
    }
    return step;
}

/** Mirrors core/attack_queue.step_label. */
function stepLabel(step) {
    const mode = step.attack_mode || '0';
    const wl = step.wordlist ? fileName(step.wordlist) : '(no wordlist)';
    const mask = step.mask || '(no mask)';
    let label;
    if (mode === '1') label = `Combinator ${wl} + ${step.wordlist2 ? fileName(step.wordlist2) : '(no wordlist)'}`;
    else if (mode === '3') label = `Mask ${mask}`;
    else if (mode === '6') label = `Hybrid ${wl} + ${mask}`;
    else if (mode === '7') label = `Hybrid ${mask} + ${wl}`;
    else label = [`Wordlist ${wl}`, ...(step.rules || []).map(fileName)].join(' + ');
    if (step.increment && ['3', '6', '7'].includes(mode)) {
        const lo = step.increment_min || '1';
        const hi = step.increment_max || String((mask.match(/\?/g) || []).length || mask.length);
        label += `, lengths ${lo}–${hi}`;
    }
    return label;
}

/** Mirrors core/attack_queue.step_problem. */
function stepProblem(step) {
    const mode = step.attack_mode || '0';
    if (['0', '1', '6', '7', '9'].includes(mode) && !step.wordlist) return 'needs a wordlist';
    if (mode === '1' && !step.wordlist2) return 'needs a wordlist';
    if (['3', '6', '7'].includes(mode) && !step.mask) return 'needs a mask';
    return null;
}

function setQueueSteps(steps) {
    queue.steps = steps;
    queue.states = steps.map(() => 'waiting');
    queue.cracked = steps.map(() => 0);
    renderQueue();
    store.save();
}

function addToQueue() {
    const step = stepFromSettings(store.getSettingsObject());
    if (!step.attack_mode) step.attack_mode = '0';
    setQueueSteps([...queue.steps, step]);
}

function removeStep(i) {
    setQueueSteps(queue.steps.filter((_, j) => j !== i));
}

function moveStep(i, delta) {
    const j = i + delta;
    if (j < 0 || j >= queue.steps.length) return;
    const steps = [...queue.steps];
    [steps[i], steps[j]] = [steps[j], steps[i]];
    setQueueSteps(steps);
}

function clearQueue() {
    setQueueSteps([]);
}

function setQueueState(index, state, cracked) {
    if (index < 0 || index >= queue.steps.length) return;
    queue.states[index] = state;
    queue.cracked[index] = cracked;
    renderQueue();
}

function queueStateText(i) {
    const state = queue.states[i] || 'waiting';
    if (state === 'waiting' && stepProblem(queue.steps[i])) return stepProblem(queue.steps[i]);
    if (state === 'done') return `done · ${queue.cracked[i] || 0} cracked`;
    return state;
}

function queueIconButton(label, title, onClick, disabled) {
    const b = document.createElement('button');
    b.className = 'btn btn-sm btn-ghost';
    b.textContent = label;
    b.title = title;
    b.setAttribute('aria-label', title);
    b.disabled = !!disabled;
    b.onclick = onClick;
    return b;
}

function renderQueue() {
    const n = queue.steps.length;
    document.getElementById('queue-panel').classList.toggle('hidden', n === 0);
    let count = n ? `${n} step${n === 1 ? '' : 's'}` : '';
    if (n && !queue.running && estimates.queue && estimates.queue.steps.length === n
        && estimates.queue.total_phrase) count += ` · ≈ ${estimates.queue.total_phrase}`;
    document.getElementById('queue-count').textContent = count;
    document.getElementById('btn-crack-label').textContent = n ? 'Start queue' : 'Start cracking';
    const list = document.getElementById('queue-list');
    list.replaceChildren();
    queue.steps.forEach((step, i) => {
        const li = document.createElement('li');
        const state = queue.states[i] || 'waiting';
        li.className = `queue-step is-${stepProblem(step) && state === 'waiting' ? 'problem' : state}`;
        const num = document.createElement('span');
        num.className = 'queue-num';
        num.textContent = String(i + 1);
        const label = document.createElement('span');
        label.className = 'queue-label mono';
        label.textContent = stepLabel(step);
        const st = document.createElement('span');
        st.className = 'queue-state';
        st.textContent = queueStateText(i);
        const est = estimates.queue && estimates.queue.steps.length === n ? estimates.queue.steps[i] : null;
        if (state === 'waiting' && !stepProblem(step) && est && est.phrase) st.textContent += ` · ≈ ${est.phrase}`;
        const tools = document.createElement('span');
        tools.className = 'queue-tools';
        tools.classList.toggle('hidden', queue.running);
        tools.append(
            queueIconButton('↑', 'Move up', () => moveStep(i, -1), i === 0),
            queueIconButton('↓', 'Move down', () => moveStep(i, 1), i === n - 1),
            queueIconButton('✕', 'Remove step', () => removeStep(i)));
        li.append(num, label, st, tools);
        list.append(li);
    });
}

async function refreshLadders() {
    const res = await bridge.getLadders(store.wordlistPath || null);
    laddersCache = res ? res.ladders : [];
    return laddersCache;
}

function closeLadderMenu() {
    document.getElementById('ladder-menu').classList.add('hidden');
    document.getElementById('btn-load-ladder').setAttribute('aria-expanded', 'false');
}

async function toggleLadderMenu() {
    const menu = document.getElementById('ladder-menu');
    if (!menu.classList.contains('hidden')) { closeLadderMenu(); return; }
    const ladders = await refreshLadders();
    menu.replaceChildren();
    let dividerDone = false;
    for (const l of ladders) {
        if (!l.builtin && !dividerDone) {
            const hr = document.createElement('div');
            hr.className = 'menu-divider';
            menu.append(hr);
            dividerDone = true;
        }
        const row = document.createElement('div');
        row.className = 'menu-row';
        const item = document.createElement('button');
        item.className = 'menu-item';
        item.setAttribute('role', 'menuitem');
        item.textContent = l.name;
        const count = document.createElement('span');
        count.className = 'menu-meta';
        count.textContent = `${l.steps.length} step${l.steps.length === 1 ? '' : 's'}`;
        item.append(count);
        item.onclick = () => { closeLadderMenu(); loadLadder(l.name); };
        row.append(item);
        if (!l.builtin) {
            row.append(queueIconButton('✕', `Delete ${l.name}`, async () => {
                if (await bridge.deleteLadder(l.name) !== null) {
                    showToast(`Deleted ${l.name}.`, 'info');
                    closeLadderMenu();
                }
            }));
        }
        menu.append(row);
    }
    menu.classList.remove('hidden');
    document.getElementById('btn-load-ladder').setAttribute('aria-expanded', 'true');
}

async function loadLadder(name) {
    let l = laddersCache.find((x) => x.name === name);
    if (!l) l = (await refreshLadders()).find((x) => x.name === name);
    if (!l) return;
    const replaced = queue.steps.length;
    setQueueSteps(l.steps.map((st) => ({ ...st })));
    showToast(replaced
        ? `Loaded ${name} (replaced ${replaced} step${replaced === 1 ? '' : 's'}).`
        : `Loaded ${name}.`, 'success');
}

// ── Attack profiles and time estimates ──

let _estimateTimer = null;
// Each refresh takes a number; a slower, older refresh that finishes after a
// newer one sees its number is stale and drops its results.
let _estimateSeq = 0;
let measuringSpeed = false;
let measureStopped = false;   // the user pressed Stop measuring

/** Refresh the estimates shortly after the form, queue or speed changes. */
function scheduleEstimates() {
    if (_estimateTimer) clearTimeout(_estimateTimer);
    _estimateTimer = setTimeout(() => { _estimateTimer = null; refreshEstimates(); refreshCommand(); }, 300);
}

/** The hash mode, device and run options the estimates are for; mode null
 *  when hashcat would not run. */
function estimateTarget() {
    const s = store.getSettingsObject();
    const mode = s.m_value;
    const device = s.device || '1';
    const ok = effectiveEngine() === 'hashcat' && /^\d+$/.test(mode);
    return { mode: ok ? mode : null, device,
             opts: { optimized: !!s.optimized_kernel, skip: s.skip || '', limit: s.limit || '' } };
}

async function refreshEstimates() {
    const seq = ++_estimateSeq;
    const { mode, device, opts } = estimateTarget();
    const est = mode && queue.steps.length
        ? await bridge.estimateSteps(queue.steps, mode, device, opts) : null;
    if (seq !== _estimateSeq) return;
    estimates.queue = est;
    renderQueue();
    await refreshProfiles(seq);
}

function formatSpeed(hps) {
    const units = ['H/s', 'kH/s', 'MH/s', 'GH/s', 'TH/s'];
    let v = hps, i = 0;
    while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
    return `${v.toFixed(1)} ${units[i]}`;
}

function profileEstimateText(ladder, est, mode) {
    if (!mode) return '';
    if (ladder.problems.some(Boolean)) return 'Needs a wordlist: choose one under Attack.';
    if (!est || est.limited) return '';
    if (est.total_phrase) return `≈ ${est.total_phrase}`;
    if (est.hps === null || est.hps === undefined) return 'Time: measure the speed first.';
    return 'Time unknown: a wordlist or rule file is unreadable.';
}

async function refreshProfiles(token) {
    const seq = token ?? ++_estimateSeq;
    const ladders = (await refreshLadders()).filter((l) => l.builtin);
    if (seq !== _estimateSeq) return;
    const { mode, device, opts } = estimateTarget();
    let info = null;   // the last estimate: its hps, approx and limited flags
    const cards = [];
    for (const l of ladders) {
        let est = null;
        if (mode && !l.problems.some(Boolean)) {
            est = await bridge.estimateSteps(l.steps, mode, device, opts);
            if (seq !== _estimateSeq) return;
            if (est) info = est;
        }
        const card = document.createElement('div');
        card.className = 'profile-card';
        const name = document.createElement('h3');
        name.className = 'profile-name';
        name.textContent = l.name;
        const desc = document.createElement('p');
        desc.className = 'profile-desc';
        desc.textContent = l.description || '';
        const time = document.createElement('p');
        time.className = 'profile-time';
        time.textContent = profileEstimateText(l, est, mode);
        const use = document.createElement('button');
        use.className = 'btn btn-sm';
        use.textContent = 'Use';
        use.title = `Load ${l.name} into the queue`;
        use.disabled = queue.running;
        use.onclick = () => useProfile(l.name);
        card.append(name, desc, time, use);
        cards.push(card);
    }
    document.getElementById('profiles-grid').replaceChildren(...cards);
    renderProfilesNote(mode, info);
}

function renderProfilesNote(mode, info) {
    const note = document.getElementById('profiles-note');
    const btn = document.getElementById('btn-measure-speed');
    const hps = info && info.hps;
    let text;
    if (!mode) {
        text = effectiveEngine() === 'hashcat'
            ? 'Set the hash mode to see how long each profile takes.'
            : 'Profiles run with hashcat: set the engine to Auto or Hashcat to use them.';
    } else if (info && info.limited) {
        text = 'Times are not shown while Skip or Limit is set: each step stops early.';
    } else if (hps) {
        text = `Speed for mode ${mode} on this device: ${formatSpeed(hps)}.`;
        if (info.approx) text += ' Measured with optimized kernels (-O); runs without -O are slower.';
    } else {
        text = `Times need this device's speed for mode ${mode}.`;
    }
    const s = store.getSettingsObject();
    if (mode && (s.hash_file_path || /\n\s*\S/.test(s.hash))) {
        text += ' Hash lists with salts take longer with every hash.';
    }
    note.textContent = text;
    btn.classList.toggle('hidden', !mode);
    if (!measuringSpeed) {
        btn.textContent = !hps ? 'Measure speed' : info.approx ? 'Measure without -O' : 'Measure again';
    }
}

async function useProfile(name) {
    if (queue.running) return;
    await loadLadder(name);
}

/** Measure the speed of the form's hash mode, or stop a measurement running. */
async function measureSpeed() {
    const btn = document.getElementById('btn-measure-speed');
    if (measuringSpeed) {
        measureStopped = true;
        btn.disabled = true;
        if (pendingStart) await pendingStart;
        await bridge.stopCrack();
        return;
    }
    if (isCracking || isBenchmarking) return;
    const { mode, device, opts } = estimateTarget();
    if (!mode) return;
    measuringSpeed = true;
    measureStopped = false;
    isBenchmarking = true;
    btn.textContent = 'Stop measuring';
    btn.title = 'Stop the speed measurement';
    btn.classList.add('btn-danger');
    pendingStart = bridge.measureSpeed(mode, device, opts.optimized);
    const res = await pendingStart;
    pendingStart = null;
    if (res === null) {
        isBenchmarking = false;
        resetMeasureButton();
    }
}

function resetMeasureButton() {
    if (!measuringSpeed) return;
    measuringSpeed = false;
    const btn = document.getElementById('btn-measure-speed');
    btn.disabled = false;
    btn.textContent = 'Measure speed';
    btn.title = 'Benchmark this hash mode on the selected device (a few seconds)';
    btn.classList.remove('btn-danger');
}

function onSpeedMeasured(d) {
    isBenchmarking = false;
    resetMeasureButton();
    if (d.hps) showToast(`Speed for mode ${d.mode}: ${formatSpeed(d.hps)}.`, 'success');
    else if (measureStopped) showToast('Speed measurement stopped.', 'info');
    else showToast('No speed measured. The event log shows what hashcat said.', 'error');
    scheduleEstimates();
}

function applyProfilesHidden() {
    const hidden = !!store.profilesHidden;
    document.getElementById('profiles-body').classList.toggle('hidden', hidden);
    const btn = document.getElementById('btn-profiles-toggle');
    btn.textContent = hidden ? 'Show' : 'Hide';
    btn.setAttribute('aria-expanded', String(!hidden));
}

function toggleProfiles() {
    store.profilesHidden = !store.profilesHidden;
    applyProfilesHidden();
    store.save();
}

// ── Command preview ──

let _commandSeq = 0;
let commandExplainOpen = false;
let commandTexts = [];

/** Ask the backend for the command(s) Start would run, and show them. */
async function refreshCommand() {
    if (store.commandHidden) return;
    const seq = ++_commandSeq;
    const steps = queue.steps.length ? queue.steps : null;
    const res = await bridge.previewCommand(store.getSettingsObject(), steps);
    if (seq !== _commandSeq || !res) return;
    renderCommand(res);
}

function renderCommand(res) {
    const list = document.getElementById('command-list');
    const blocks = res.commands.map((c) => {
        const block = document.createElement('div');
        block.className = 'command-block';
        const label = document.createElement('div');
        label.className = 'command-label';
        label.textContent = c.label || '';
        label.classList.toggle('hidden', !c.label);
        const code = document.createElement('code');
        code.className = 'command-text mono';
        code.textContent = c.text;
        const explain = document.createElement('dl');
        explain.className = 'command-explain';
        explain.classList.toggle('hidden', !commandExplainOpen);
        explain.replaceChildren(...c.parts.map((p) => {
            const row = document.createElement('div');
            row.className = 'command-part';
            const dt = document.createElement('dt');
            dt.className = 'mono';
            dt.textContent = p.text;
            const dd = document.createElement('dd');
            dd.textContent = p.help;
            row.append(dt, dd);
            return row;
        }));
        block.append(label, code, explain);
        return block;
    });
    list.replaceChildren(...blocks);
    commandTexts = res.commands.map((c) => c.text);
    const err = document.getElementById('command-error');
    err.textContent = res.error || '';
    err.classList.toggle('hidden', !res.error);
    document.getElementById('command-notes').textContent = (res.notes || []).join(' ');
    document.getElementById('btn-copy-command').disabled = commandTexts.length === 0;
    document.getElementById('btn-explain-command').disabled = commandTexts.length === 0;
}

async function copyCommand() {
    if (!commandTexts.length) return;
    await copyText(commandTexts.join('\n'));
    showToast(commandTexts.length > 1 ? 'Commands copied.' : 'Command copied.', 'success');
}

function toggleCommandExplain() {
    commandExplainOpen = !commandExplainOpen;
    document.getElementById('btn-explain-command').setAttribute('aria-pressed', String(commandExplainOpen));
    for (const b of document.getElementById('command-list').children) {
        b.children[2].classList.toggle('hidden', !commandExplainOpen);
    }
}

function applyCommandHidden() {
    const hidden = !!store.commandHidden;
    document.getElementById('command-body').classList.toggle('hidden', hidden);
    const btn = document.getElementById('btn-command-toggle');
    btn.textContent = hidden ? 'Show' : 'Hide';
    btn.setAttribute('aria-expanded', String(!hidden));
    document.getElementById('btn-copy-command').classList.toggle('hidden', hidden);
    document.getElementById('btn-explain-command').classList.toggle('hidden', hidden);
}

function toggleCommandPanel() {
    store.commandHidden = !store.commandHidden;
    applyCommandHidden();
    if (!store.commandHidden) refreshCommand();
    store.save();
}

// Close the ladder menu on a click elsewhere or Escape.
document.addEventListener('click', (e) => {
    const wrap = document.getElementById('ladder-menu').parentElement;
    if (wrap && !wrap.contains(e.target)) closeLadderMenu();
});
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeLadderMenu(); });

let ladderReplaceName = null;

function saveLadderAs() {
    ladderReplaceName = null;
    document.getElementById('ladder-save').classList.remove('hidden');
    document.getElementById('btn-save-ladder').classList.add('hidden');
    document.getElementById('btn-ladder-confirm').textContent = 'Save';
    document.getElementById('ladder-name').focus();
}

function cancelSaveLadder() {
    ladderReplaceName = null;
    document.getElementById('ladder-save').classList.add('hidden');
    document.getElementById('btn-save-ladder').classList.remove('hidden');
}

async function confirmSaveLadder() {
    const name = document.getElementById('ladder-name').value.trim();
    if (!name) { document.getElementById('ladder-name').focus(); return; }
    const saved = (await refreshLadders()).some((l) => !l.builtin && l.name === name);
    if (saved && ladderReplaceName !== name) {
        // Second click on the same name replaces it.
        ladderReplaceName = name;
        document.getElementById('btn-ladder-confirm').textContent = `Replace "${name}"`;
        return;
    }
    if (await bridge.saveLadder(name, queue.steps, saved) !== null) {
        showToast(`Saved ${name}.`, 'success');
        cancelSaveLadder();
    }
}

function dismissReveal() {
    setRunUI('idle');
}

window.onCrackDone = async function () {
    isCracking = false;
    queueRunning = false;
    setFormLocked(false);
    // Save & exit may have left a checkpoint: the command and its session change.
    scheduleEstimates();
    if (!document.getElementById('view-sessions').classList.contains('hidden')) refreshSessions();

    // The backend's result rows are the only source: one account gets the
    // big reveal, a list keeps its table.
    if (results.rows.length === 1 && isSingleResult()) {
        const r = results.rows[0];
        showResult(r.password, r.empty);
        return;
    }
    setRunUI('idle');
};

// ── Execution ──

function resetPauseButton() {
    setPausedUI(false);
}

function setPausedUI(paused) {
    const btn = document.getElementById('btn-pause');
    btn.textContent = paused ? 'Resume' : 'Pause';
    btn.classList.toggle('is-active', paused);
    document.getElementById('process-controls').classList.toggle('is-paused', paused);
    document.getElementById('run-status').textContent = paused ? 'Paused' : 'Running';
}

async function startCrack() {
    const engine = effectiveEngine();
    if (engine === 'hashcat' && !hcAvailable()) {
        showToast('Hashcat is not set up. Pick its folder in Settings, or install John the Ripper.', 'warning');
        nav('settings');
        return;
    }
    if (engine === 'jtr' && !jtrAvailable()) {
        showToast('John the Ripper is not set up. Pick its folder in Settings.', 'warning');
        nav('settings');
        return;
    }
    const settings = store.getSettingsObject();
    if (!settings.hash && !settings.hash_file_path) {
        showToast('Paste a hash or load a hash list first.', 'warning');
        document.getElementById('hash-input').focus();
        return;
    }
    if (engine === 'hashcat' && !settings.m_value) {
        showToast('Enter the hashcat mode (-m), or set the engine to Auto so John can detect it.', 'warning');
        document.getElementById('hash-mode').focus();
        return;
    }

    if (queue.steps.length) {
        await startQueue(settings, engine);
        return;
    }

    // Validate required inputs based on attack mode
    const mode = settings.attack_mode;
    const needsWordlist = ['0', '1', '6', '7'].includes(mode);
    const needsMask = ['3', '6', '7'].includes(mode);

    if (engine === 'jtr' && !['0', '3'].includes(mode)) {
        showToast('John runs wordlist and mask attacks only. Switch the engine to Hashcat for this attack mode.', 'warning');
        return;
    }
    // John without a wordlist runs its own default modes, so only hashcat needs one.
    if (needsWordlist && !settings.wordlist && engine === 'hashcat') {
        showToast('Choose a wordlist for this attack mode.', 'warning');
        return;
    }
    if (mode === '1' && !settings.wordlist2) {
        showToast('Combinator attacks need a second (right) wordlist.', 'warning');
        return;
    }
    if (needsMask && !settings.mask) {
        showToast('Enter a mask, for example ?u?l?l?l?d?d.', 'warning');
        document.getElementById('mask-input').focus();
        return;
    }

    isCracking = true;
    setFormLocked(true);
    resetPauseButton();
    resetResults();
    setRunUI('running');

    // Kept so stopCrack() can wait for it: pywebview runs each JS call on its
    // own thread, so a Stop sent right after Start could reach the backend first.
    pendingStart = bridge.startCrack(settings);
    const res = await pendingStart;
    pendingStart = null;
    if (!res) {
        window.onCrackDone();
        return;
    }
}

async function startQueue(settings, engine) {
    if (engine === 'jtr') {
        showToast('The attack queue needs hashcat. John runs its own order (single, wordlist, incremental) in one run.', 'warning');
        return;
    }
    const bad = queue.steps.findIndex((st) => stepProblem(st));
    if (bad >= 0) {
        showToast(`Step ${bad + 1} ${stepProblem(queue.steps[bad])}.`, 'warning');
        return;
    }
    queue.states = queue.steps.map(() => 'waiting');
    queue.cracked = queue.steps.map(() => 0);

    isCracking = true;
    setFormLocked(true);
    resetPauseButton();
    resetResults();
    setRunUI('running');

    queueRunning = true;
    pendingStart = bridge.startQueue(settings, queue.steps);
    const res = await pendingStart;
    pendingStart = null;
    if (!res) window.onCrackDone();
}

/** Resume a checkpoint picked from a file dialog (one kept outside the list). */
async function restoreCrack() {
    const fileRes = await bridge.browseRestoreFile();
    if (!fileRes || fileRes.cancelled || !fileRes.path) return;
    await startRestore(fileRes.path);
}

async function startRestore(restorePath) {
    if (isCracking || isBenchmarking) return;
    isCracking = true;
    setFormLocked(true);
    resetPauseButton();
    resetResults();
    setRunUI('running');

    pendingStart = bridge.restoreCrack(restorePath);
    const res = await pendingStart;
    pendingStart = null;
    if (!res) {
        window.onCrackDone();
        return;
    }
}

// ── Sessions view ──

function sessionDate(saved) {
    return new Date(saved * 1000).toLocaleString(undefined,
        { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function sessionSummary(r) {
    const kind = r.kind === 'queue' ? `Queue · step ${r.step} of ${r.steps}` : 'Run';
    return [kind, r.mode ? `-m ${r.mode}` : null, r.attack].filter(Boolean).join(' · ');
}

function sessionDetails(r) {
    if (r.damaged) return `${r.problem} Delete it, or try it with Open file… if you know it is good.`;
    const parts = [];
    if (r.target) parts.push(r.target === 'pasted' ? 'pasted hashes' : r.target);
    if (r.hashes !== null && r.hashes !== undefined) parts.push(`${r.hashes} hash${r.hashes === 1 ? '' : 'es'}`);
    if (r.progress !== null && r.progress !== undefined) {
        parts.push(`${r.progress_approx ? '≈' : ''}${r.progress}% done`);
    }
    parts.push(`saved ${sessionDate(r.saved)}`);
    const text = parts.join(' · ');
    return r.problem ? `${text}. ${r.problem}` : text;
}

async function refreshSessions() {
    const res = await bridge.listSessions();
    const rows = res ? res.sessions : [];
    const list = document.getElementById('sessions-list');
    list.replaceChildren(...rows.map((r) => {
        const row = document.createElement('div');
        row.className = `session-row${r.damaged ? ' is-damaged' : ''}`;
        const info = document.createElement('div');
        info.className = 'session-info';
        const name = document.createElement('div');
        name.className = 'session-name mono';
        name.textContent = r.name;
        const summary = document.createElement('div');
        summary.className = 'session-summary';
        summary.textContent = r.damaged ? 'Damaged' : sessionSummary(r);
        const details = document.createElement('div');
        details.className = 'session-details';
        details.textContent = sessionDetails(r);
        info.append(name, summary, details);
        const actions = document.createElement('div');
        actions.className = 'session-actions';
        const resume = document.createElement('button');
        resume.className = 'btn btn-sm';
        resume.textContent = 'Resume';
        resume.disabled = r.damaged || isCracking;
        resume.onclick = () => resumeSession(r.path);
        const del = document.createElement('button');
        del.className = 'btn btn-sm btn-ghost';
        del.textContent = 'Delete';
        del.title = `Delete the checkpoint ${r.name} (found passwords are kept)`;
        if (r.deletable === false) {
            del.disabled = true;
            del.title = 'This file name is not one Shatter writes: delete it in the sessions folder.';
        }
        del.onclick = () => deleteSession(r.name, del);
        actions.append(resume, del);
        row.append(info, actions);
        return row;
    }));
    document.getElementById('sessions-empty').classList.toggle('hidden', rows.length > 0);
}

async function resumeSession(path) {
    if (isCracking || isBenchmarking) {
        showToast('A run is in progress: stop it first.', 'warning');
        return;
    }
    nav('dashboard');
    await startRestore(path);
}

/** Delete needs a second click within 4 seconds (no browser dialogs in pywebview). */
async function deleteSession(name, btn) {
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
    if (await bridge.deleteSession(name) !== null) {
        showToast(`Deleted ${name}.`, 'info');
        await refreshSessions();
    }
}

async function stopCrack() {
    try {
        if (pendingStart) await pendingStart;
        // Visible even with the event log closed.
        if (await bridge.stopCrack() !== null) showToast('Cracking stopped.', 'info');
    } catch (e) {
        console.error('stopCrack failed:', e);
    }

    const POLL_INTERVAL = 2000;
    const MAX_WAIT = 15000;
    let waited = 0;

    const watchdog = setInterval(async () => {
        waited += POLL_INTERVAL;

        try {
            const status = await bridge.isRunning();
            if (!status) {
                clearInterval(watchdog);
                if (isCracking) window.onCrackDone();
                return;
            }
        } catch (e) { }

        if (waited >= MAX_WAIT) {
            clearInterval(watchdog);
            console.warn('Backend unresponsive after 15s — forcing UI reset');
            if (isCracking) window.onCrackDone();
        }
    }, POLL_INTERVAL);
}

async function pauseCrack() {
    const btn = document.getElementById('btn-pause');
    const isPaused = btn.innerText.trim() === 'Resume';
    if (isPaused) {
        const res = await bridge.resumeCrack();
        if (res && res.resumed) setPausedUI(false);
    } else {
        const res = await bridge.pauseCrack();
        if (res && res.paused) setPausedUI(true);
    }
}

async function checkpointCrack() {
    await bridge.checkpointCrack();
}

let isBenchmarking = false;

async function runBenchmark() {
    if (isCracking || isBenchmarking) return;
    const device = document.getElementById('device-select').value;
    const btn = document.getElementById('btn-speedtest');

    isBenchmarking = true;
    terminal.open();

    // Switch button to cancel mode
    if (btn) {
        btn.dataset.originalHtml = btn.innerHTML;
        btn.innerHTML = `${ICON_X} Stop speed test`;
        btn.onclick = stopBenchmark;
        btn.disabled = false;
        btn.classList.add('btn-danger');
    }

    // Same race as startCrack: stopBenchmark waits for this call.
    pendingStart = bridge.runBenchmark(device);
    await pendingStart;
    pendingStart = null;
}

async function stopBenchmark() {
    try {
        if (pendingStart) await pendingStart;
        // Visible even with the event log closed.
        if (await bridge.stopCrack() !== null) showToast('Speed test stopped.', 'info');
    } catch (e) {
        console.error('stopBenchmark failed:', e);
    }
    resetBenchmarkButton();
}

function resetBenchmarkButton() {
    isBenchmarking = false;
    resetMeasureButton();
    scheduleEstimates();
    const btn = document.getElementById('btn-speedtest');
    if (btn) {
        if (btn.dataset.originalHtml) {
            btn.innerHTML = btn.dataset.originalHtml;
            delete btn.dataset.originalHtml;
        }
        btn.onclick = runBenchmark;
        btn.classList.remove('btn-danger');
    }
}

// ── Settings ──

/** Apply tool paths in the backend and keep the paths it actually uses
 *  (it falls back to auto-discovery when a saved path is invalid). */
async function applyToolPaths() {
    const res = await bridge.setToolPaths(store.hcPath || '', store.jtrPath || '');
    if (!res) return;
    store.hcPath = res.hc_path || null;
    store.jtrPath = res.jtr_path || null;
    store.hcAvailable = !!res.hashcat_available;
    store.jtrAvailable = !!res.jtr_available;
    updateEngineUI();
    document.getElementById('set-hc-path').value = res.hc_path || '';
    document.getElementById('set-jtr-path').value = res.jtr_path || '';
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

async function cancelDownload(tool) {
    const btn = document.getElementById(`btn-dl-${tool}`);
    const status = document.getElementById(`dl-status-${tool}`);
    if (status) status.textContent = 'Cancelling...';
    await bridge.cancelDownload(tool);
}

// ── Potfile ──

async function refreshPotfile() {
    const tbody = document.getElementById('potfile-tbody');
    const emptyState = document.getElementById('potfile-empty-state');

    tbody.innerHTML = '<tr><td colspan="2" class="dim">Loading…</td></tr>';
    if (emptyState) emptyState.classList.add('hidden');

    const entries = await bridge.getPotfile();
    tbody.innerHTML = '';

    if (!entries || entries.length === 0) {
        // Show empty state
        if (emptyState) emptyState.classList.remove('hidden');
        return;
    }

    if (emptyState) emptyState.classList.add('hidden');

    entries.forEach((e) => {
        const tr = document.createElement('tr');

        const tdHash = document.createElement('td');
        tdHash.className = 'dim';
        tdHash.title = e.hash;
        tdHash.textContent = e.hash;

        const tdPass = document.createElement('td');
        tdPass.title = e.password;
        tdPass.textContent = e.password;

        tr.appendChild(tdHash);
        tr.appendChild(tdPass);
        tbody.appendChild(tr);
    });
}

async function clearPotfile() {
    showConfirm(
        'This deletes the hashcat and John potfiles listed here. Hashcat and John will crack these hashes again from scratch.',
        async () => {
            await bridge.clearPotfile();
            refreshPotfile();
            showToast('Potfiles cleared.', 'success');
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
