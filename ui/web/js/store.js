// js/store.js — SettingsStore: config save/restore and form state; creates `bridge` and `store`.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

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
        if (['auto', 'hashcat', 'jtr'].includes(cfg.engine)) this.engine = cfg.engine;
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
        document.getElementById('btn-clear-rules')?.classList.toggle('hidden', n === 0);
        checkPayloadFiles();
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
            // hashcat prints "Exhausted" in its last status block, while the
            // backend still reads the outfile and runs --show. Only the
            // backend's final "Stopped" ends a run (and a queue).
            if (status === 'Exhausted') return;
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
