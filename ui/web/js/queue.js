// js/queue.js — Attack queue: steps, ladders, saving ladders.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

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
    if (typeof markActiveProfile === 'function') markActiveProfile();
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
    // The built-in profiles have their cards above; this menu holds the
    // queues the user saved.
    const ladders = (await refreshLadders()).filter((l) => !l.builtin);
    menu.replaceChildren();
    if (!ladders.length) {
        const empty = document.createElement('p');
        empty.className = 'menu-empty';
        empty.textContent = 'No saved queues yet. Build a queue below and press Save as… to keep it.';
        menu.append(empty);
    }
    for (const l of ladders) {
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
        const del = queueIconButton('✕', `Delete ${l.name}`, async () => {
            // Two clicks, like Sessions and the potfile: one stray click
            // must not lose a saved queue.
            if (del.dataset.confirm !== '1') {
                del.dataset.confirm = '1';
                del.textContent = 'Delete?';
                del.classList.add('btn-danger');
                setTimeout(() => {
                    if (del.dataset.confirm !== '1') return;
                    delete del.dataset.confirm;
                    del.textContent = '✕';
                    del.classList.remove('btn-danger');
                }, 4000);
                return;
            }
            if (await bridge.deleteLadder(l.name) !== null) {
                showToast(`Deleted ${l.name}.`, 'info');
                closeLadderMenu();
            }
        });
        row.append(del);
        menu.append(row);
    }
    menu.classList.remove('hidden');
    document.getElementById('btn-load-ladder').setAttribute('aria-expanded', 'true');
}

async function loadLadder(name, { quiet = false } = {}) {
    let l = laddersCache.find((x) => x.name === name);
    if (!l) l = (await refreshLadders()).find((x) => x.name === name);
    if (!l) return;
    const replaced = queue.steps.length;
    setQueueSteps(l.steps.map((st) => ({ ...st })));
    if (quiet) return;
    showToast(replaced
        ? `Loaded ${name} (replaced ${replaced} step${replaced === 1 ? '' : 's'}).`
        : `Loaded ${name}.`, 'success');
}

// Close the ladder menu on a click elsewhere or Escape.
document.addEventListener('click', (e) => {
    const wrap = document.getElementById('ladder-menu').parentElement;
    if (wrap && !wrap.contains(e.target)) closeLadderMenu();
});
document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || document.getElementById('ladder-menu').classList.contains('hidden')) return;
    closeLadderMenu();
    e.stopImmediatePropagation();   // this Escape was the menu's, not the event log's
});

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
