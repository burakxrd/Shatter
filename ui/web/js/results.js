// js/results.js — Results: the cracked reveal and the results table.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

// ── Cracked Reveal ──

let elapsedTimer = null;
let elapsedMs = 0;        // counted time before the current stretch
let elapsedSince = null;  // start of the current unpaused stretch

/** "0:42", "12:05", "1:02:05" */
function formatElapsed(ms) {
    const t = Math.max(0, Math.floor(ms / 1000));
    const h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), s = t % 60;
    const ss = String(s).padStart(2, '0');
    return h ? `${h}:${String(m).padStart(2, '0')}:${ss}` : `${m}:${ss}`;
}

function elapsedNow() {
    return elapsedMs + (elapsedSince === null ? 0 : Date.now() - elapsedSince);
}

/** The run panel's elapsed time: starts with a run, stops when it ends. */
function setElapsedClock(running) {
    if (running === !!elapsedTimer) return;
    const el = document.getElementById('run-elapsed');
    if (!running) {
        clearInterval(elapsedTimer);
        elapsedTimer = null;
        elapsedSince = null;
        return;
    }
    elapsedMs = 0;
    elapsedSince = Date.now();
    if (el) el.textContent = formatElapsed(0);
    elapsedTimer = setInterval(() => {
        if (el) el.textContent = formatElapsed(elapsedNow());
    }, 1000);
}

/** Pause holds the clock; Resume continues it. */
function setElapsedPaused(paused) {
    if (!elapsedTimer) return;
    if (paused && elapsedSince !== null) {
        elapsedMs = elapsedNow();
        elapsedSince = null;
    } else if (!paused && elapsedSince === null) {
        elapsedSince = Date.now();
    }
}

/** Switch the dashboard between idle, running (run panel) and result
 *  (password panel). Start stays in every state but running, so a found
 *  password never hides the way to the next run. */
function setRunUI(state) {
    setElapsedClock(state === 'running');
    const wasRunning = !document.getElementById('process-controls').classList.contains('hidden');
    document.querySelector('.actions').classList.toggle('hidden', state === 'running');
    document.getElementById('process-controls').classList.toggle('hidden', state !== 'running');
    document.getElementById('cracked-reveal').classList.toggle('hidden', state !== 'result');
    updateLogsActivity();
    // Start sits at the bottom; the run panel opens below the form, so
    // bring it into view or Start seems to do nothing.
    if (state === 'running' && !wasRunning) {
        document.getElementById('process-controls').scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
    }
}

function updateLogsActivity() {
    const open = document.getElementById('logs-panel').classList.contains('open');
    document.getElementById('logs-activity').classList.toggle('hidden', open || !(isCracking || isBenchmarking));
}

let revealPassword = '';

function setRevealKind(found) {
    const card = document.getElementById('cracked-reveal');
    card.classList.toggle('is-not-found', !found);
    document.getElementById('result-label').textContent = found ? 'Password found' : 'No password found';
    document.getElementById('btn-copy-result').classList.toggle('hidden', !found);
    // The profiles are hashcat queues: no way there for a John run.
    document.getElementById('btn-result-profiles').classList.toggle('hidden',
        found || effectiveEngine() !== 'hashcat');
}

function showResult(password, empty = false, row = null) {
    revealPassword = password;
    setRevealKind(true);
    document.getElementById('cracked-password-display').textContent = empty ? '(empty)' : password;
    // Which hash (and account) this is, under the password.
    const cap = row ? [row.account, row.hash].filter(Boolean).join('  ·  ') : '';
    const capEl = document.getElementById('result-caption');
    capEl.textContent = cap;
    capEl.title = cap;
    document.getElementById('copy-label').textContent = 'Copy';
    setRunUI('result');
    document.getElementById('cracked-reveal').scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
}

/** The end of a run that tried every candidate and found nothing. */
function showNotFound(took, limited = false) {
    revealPassword = '';
    setRevealKind(false);
    document.getElementById('cracked-password-display').textContent = limited
        ? `Every candidate in the Skip / Limit range was tried in ${took}.`
        : `Every candidate was tried in ${took}.`;
    const cap = document.getElementById('result-caption');
    cap.textContent = limited
        ? 'Skip or Limit is set in Settings, so the rest of the keyspace was not tried.'
        : 'A bigger wordlist, rules or a longer mask may find it: the profiles try more.';
    cap.title = '';
    setRunUI('result');
    document.getElementById('cracked-reveal').scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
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
