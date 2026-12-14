// js/target.js — Target: hash input, type detection and candidates, hash lists, payload files, engine choice.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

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

/** Mark the checked option of a segmented radio group; only it takes Tab
 * (arrow keys move within the group). */
function setRadioChecked(groupId, isChecked) {
    const buttons = [...document.querySelectorAll(`#${groupId} button`)];
    let any = false;
    buttons.forEach((b) => {
        const on = isChecked(b);
        any = any || on;
        b.setAttribute('aria-checked', String(on));
        b.tabIndex = on ? 0 : -1;
    });
    // Nothing checked (a stale saved value): the group must still take Tab.
    if (!any && buttons.length) buttons[0].tabIndex = 0;
}

/** Arrow keys, Home and End pick the next option, as in a native radio group. */
function radioGroupKeys(groupId) {
    document.getElementById(groupId).addEventListener('keydown', (e) => {
        const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (step === undefined && e.key !== 'Home' && e.key !== 'End') return;
        const all = [...document.querySelectorAll(`#${groupId} button`)];
        const enabled = all.filter((b) => !b.disabled);
        if (!enabled.length) return;
        let next;
        if (e.key === 'Home') next = enabled[0];
        else if (e.key === 'End') next = enabled[enabled.length - 1];
        else {
            const i = all.findIndex((b) => b.getAttribute('aria-checked') === 'true');
            if (i < 0) {
                next = step > 0 ? enabled[0] : enabled[enabled.length - 1];
            } else {
                // Step through the whole group, skipping disabled options.
                for (let k = 1; k <= all.length && !next; k++) {
                    const b = all[(i + step * k + all.length * k) % all.length];
                    if (!b.disabled) next = b;
                }
            }
        }
        next.click();
        next.focus();
        e.preventDefault();
    });
}

function updateUsernamesUI() {
    setRadioChecked('usernames-seg', (b) => b.dataset.usernames === store.usernames);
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
    checkPayloadFiles();
}

let _fileCheckSeq = 0;

/** Flag a wordlist or rule file the backend cannot read (moved, another
 *  machine's path), next to its name, before Start finds out. */
async function checkPayloadFiles() {
    const seq = ++_fileCheckSeq;
    await Promise.resolve();   // one check for several changes in a row
    if (seq !== _fileCheckSeq || !window.pywebview) return;
    const groups = [
        ['wordlist-path', store.wordlistPath ? [store.wordlistPath] : []],
        ['wordlist2-path', store.wordlist2Path ? [store.wordlist2Path] : []],
        ['rule-paths', store.rulePaths || []],
    ];
    const paths = groups.flatMap(([, p]) => p);
    const res = paths.length ? await bridge.checkFiles(paths) : {};
    if (seq !== _fileCheckSeq || res === null) return;
    for (const [id, list] of groups) {
        const bad = list.filter((p) => res[p] === false);
        const warn = document.getElementById(`${id}-warn`);
        if (!warn) continue;
        warn.textContent = !bad.length ? ''
            : list.length > 1 ? `Can't read ${bad.map((p) => p.split(/[\\/]/).pop()).join(', ')}`
            : "Can't read this file";
        warn.title = bad.join('\n');
        warn.classList.toggle('hidden', !bad.length);
        document.getElementById(id).classList.toggle('is-missing', bad.length > 0);
    }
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
    setRadioChecked('engine-seg', (b) => b.dataset.engine === store.engine);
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
    // John chosen by hand for a hash hashcat knows: hashcat is the faster
    // engine. Not for *2john output, which John's own formats describe.
    const mode = document.getElementById('hash-mode').value.trim();
    document.getElementById('engine-suggest').classList.toggle('hidden',
        !(store.engine === 'jtr' && hcAvailable() && mode && store.engineHint !== 'jtr'));
    updateToolBanner();
    scheduleEstimates();
}

/** Why no run can start, or '' when the engine a run would use is set up. */
function missingToolReason() {
    if (!hcAvailable() && !jtrAvailable()) {
        return 'Neither hashcat nor John the Ripper is set up. Pick a folder or download them in Settings.';
    }
    if (store.engine === 'hashcat' && !hcAvailable()) {
        return 'Hashcat is not set up. Pick its folder in Settings, or set the engine to Auto to use John.';
    }
    if (store.engine === 'jtr' && !jtrAvailable()) {
        return 'John the Ripper is not set up. Pick its folder in Settings, or set the engine to Auto to use hashcat.';
    }
    return '';
}

function updateToolBanner() {
    const banner = document.getElementById('tool-banner');
    if (!banner) return;
    // Wait for the backend's answer: saved paths alone can say "missing"
    // while hashcat is on PATH.
    const reason = store.toolsChecked ? missingToolReason() : '';
    document.getElementById('tool-banner-text').textContent = reason;
    banner.classList.toggle('hidden', !reason);
}

document.getElementById('engine-seg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-engine]');
    if (!btn || btn.disabled) return;
    store.engine = btn.dataset.engine;
    updateEngineUI();
    store.save();
});

/** The engine suggestion's button: switch to hashcat. */
function useHashcatEngine() {
    store.engine = 'hashcat';
    updateEngineUI();
    store.save();
}

radioGroupKeys('engine-seg');
radioGroupKeys('usernames-seg');

document.getElementById('hash-mode').addEventListener('input', () => {
    updateEngineUI();
    renderCandidates();
});
