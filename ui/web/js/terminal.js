// js/terminal.js — TerminalManager: the event log panel (cards, colouring, auto-scroll, limits).
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

/** "Not yet", "12 s ago", "3 min ago" for the run panel's Last saved stat. */
function formatSavedAgo(seconds) {
    if (seconds === null || seconds === undefined) return 'Not yet';
    if (seconds === 'off') return 'Off (no session name)';
    const s = Math.round(Number(seconds));
    if (s < 60) return `${s} s ago`;
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    return `${Math.floor(s / 3600)} h ago`;
}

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
                        this._onStatusDone(d.status, d.outcome);
                    }
                }
                break;

            case 'speed':
                this._updateStat('log-speed', d.speed);
                break;

            case 'progress':
                this._onProgress(parseFloat(d.percent));
                if ('saved_ago' in d) {
                    const el = document.getElementById('run-saved');
                    if (el) el.textContent = formatSavedAgo(d.saved_ago);
                }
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

    /** Forget the last status, so a new run's first "Stopped" is not taken
     *  for a repeat of the previous run's and still ends it. */
    resetStatus() {
        this._lastStatus = null;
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
        ['log-speed', 'log-eta', 'log-recovered', 'run-speed', 'run-eta', 'run-recovered', 'run-saved'].forEach((id) => {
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
        const was = this._logsPanel.classList.contains('open');
        this._logsPanel.classList.toggle('open', open);
        document.body.classList.toggle('logs-open', open);
        document.getElementById('btn-logs')?.setAttribute('aria-pressed', String(open));
        updateLogsActivity();
        if (open && !was) {
            // Keyboard users land in the log; Escape takes them back.
            this._logsPanel.querySelector('button')?.focus?.({ preventScroll: true });
        } else if (!open && was && this._logsPanel.contains?.(document.activeElement)) {
            document.getElementById('btn-logs')?.focus?.();
        }
    }

    /** Open the logs panel. */
    open() {
        this._setOpen(true);
    }
}

// ═══════════════════════════════════════════════
//  HashcatBridge
// ═══════════════════════════════════════════════
