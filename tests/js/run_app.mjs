// tests/js/run_app.mjs — load ui/web/app.js against a minimal fake DOM and run
// one named scenario. Called by tests/test_frontend.py; prints "OK" or throws.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const appSrc = readFileSync(join(here, '..', '..', 'ui', 'web', 'app.js'), 'utf8');

function makeEl(id) {
    const classes = new Set();
    const el = {
        id, value: '', textContent: '', innerHTML: '', disabled: false,
        dataset: {}, style: {}, children: [], attrs: {},
        classList: {
            add: (...c) => c.forEach((x) => classes.add(x)),
            remove: (...c) => c.forEach((x) => classes.delete(x)),
            contains: (c) => classes.has(c),
            toggle: (c, on) => {
                const want = on === undefined ? !classes.has(c) : on;
                want ? classes.add(c) : classes.delete(c);
                return want;
            },
        },
    };
    // Child tracking for the results table scenarios.
    el.append = (...n) => { el.children.push(...n); };
    el.appendChild = (n) => { el.children.push(n); return n; };
    el.prepend = (...n) => { el.children.unshift(...n); };
    el.replaceChildren = (...n) => { el.children = [...n]; };
    el.setAttribute = (k, v) => { el.attrs[k] = String(v); };
    el.getAttribute = (k) => el.attrs[k] ?? null;
    return new Proxy(el, {
        get(t, p) {
            if (p in t) return t[p];
            if (p === 'parentElement') return (t[p] = makeEl(`${id}::parent`));
            if (typeof p === 'symbol') return undefined;
            return () => [];   // any DOM method: addEventListener, append, ...
        },
        set(t, p, v) { t[p] = v; return true; },
    });
}

const els = new Map();
const byId = (id) => {
    if (!els.has(id)) els.set(id, makeEl(id));
    return els.get(id);
};
// Mirror index.html: the progress rows start hidden.
for (const t of ['hashcat', 'jtr']) byId(`dl-progress-${t}`).classList.add('hidden');

const toasts = [];
const api = {};
const sandbox = {
    console,
    setTimeout, clearTimeout, setInterval, clearInterval,
    requestAnimationFrame: (f) => setTimeout(f, 0),
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    document: {
        getElementById: byId,
        querySelector: (s) => byId(`q:${s}`),
        querySelectorAll: () => [],
        createElement: (tag) => makeEl(`new:${tag}`),
        addEventListener() {},
        body: makeEl('body'),
        documentElement: makeEl('html'),
    },
    pywebview: { api },
};
sandbox.window = sandbox;
sandbox.addEventListener = () => {};
vm.createContext(sandbox);
vm.runInContext(appSrc, sandbox, { filename: 'app.js' });
vm.runInContext('showToast = (m, k) => __toasts.push([m, k]);', Object.assign(sandbox, { __toasts: toasts }));

function assert(cond, msg) { if (!cond) throw new Error(msg); }

function row(account, password) {
    return { account, hash: '8846f7eaee8fb117ad06bdd830b7586c', password,
             empty: password === '', source: 'run' };
}

const scenarios = {
    // The backend refuses a second download while one is running. The button
    // must come back instead of spinning forever (Windows test, step 2).
    async refused_download_resets_button() {
        api.download_jtr = async () => ({ success: false, data: null, error: 'A download is already in progress.' });
        await sandbox.downloadTool('jtr');
        const btn = byId('btn-dl-jtr');
        assert(btn.disabled === false, 'button still disabled after the backend refused');
        assert(byId('dl-progress-jtr').classList.contains('hidden'), 'progress row shown for a refused download');
    },
    // Cancel must be reachable as soon as the download starts, not only after
    // the first progress callback (release lookup can take several seconds).
    async cancel_visible_right_after_click() {
        api.download_jtr = async () => ({ success: true, data: { status: 'downloading' }, error: null });
        await sandbox.downloadTool('jtr');
        assert(!byId('dl-progress-jtr').classList.contains('hidden'), 'Cancel row hidden until first progress event');
    },
    // Cancel targets the tool whose Cancel button was clicked.
    async cancel_names_the_tool() {
        let got;
        api.cancel_download = async (tool) => { got = tool; return { success: true, data: null, error: null }; };
        await sandbox.cancelDownload('jtr');
        assert(got === 'jtr', `cancel_download called with ${got}`);
    },
    // With "Don't use the potfile" on, a run that found nothing must not
    // reveal an older potfile entry (Windows test, [build] step 8).
    async potfile_ignored_when_disabled() {
        byId('set-disable-potfile').checked = true;
        byId('hash-input').value = '5f4dcc3b5aa765d61d8327deb882cf99';
        api.get_potfile = async () => ({ success: true, error: null,
            data: [{ hash: '5f4dcc3b5aa765d61d8327deb882cf99', password: 'password' }] });
        await sandbox.onCrackDone();
        assert(byId('cracked-password-display').textContent !== 'password',
            'revealed a potfile entry although the potfile is disabled');
    },
    // Two or more rows: the results table, newest first, with the count.
    async result_rows_render_table() {
        sandbox.resetResults();
        sandbox.addResultRows({ rows: [row('admin', 'password'), row('bob', 'password')],
            cracked: 2, total: 3, accounts: true });
        assert(byId('results-body').children.length === 2, 'expected two table rows');
        assert(byId('results-count').textContent === '2 of 3 cracked',
            `count: ${byId('results-count').textContent}`);
        assert(!byId('results-panel').classList.contains('hidden'), 'results panel hidden');
        assert(byId('results-body').children[0].children[0].textContent === 'bob', 'newest row not on top');
    },
    // One account: the big reveal, fed by the same event; no table.
    async single_row_uses_reveal() {
        sandbox.resetResults();
        sandbox.addResultRows({ rows: [row(null, 'hunter2')], cracked: 1, total: 1, accounts: false });
        await sandbox.onCrackDone();
        assert(byId('cracked-password-display').textContent === 'hunter2', 'reveal missing');
        assert(byId('results-panel').classList.contains('hidden'), 'table shown for one account');
    },
    // An empty password is shown as (empty) and copied as an empty string.
    async empty_password_reveal() {
        sandbox.resetResults();
        let copied = null;
        sandbox.navigator.clipboard.writeText = async (t) => { copied = t; };
        sandbox.addResultRows({ rows: [{ ...row(null, ''), empty: true }], cracked: 1, total: 1, accounts: false });
        await sandbox.onCrackDone();
        assert(byId('cracked-password-display').textContent === '(empty)', 'empty not labelled');
        await sandbox.copyPassword();
        assert(copied === '', `copied ${JSON.stringify(copied)}`);
    },
    async filter_hides_rows() {
        sandbox.resetResults();
        sandbox.addResultRows({ rows: [row('admin', 'x'), row('bob', 'y')], cracked: 2, total: 2, accounts: true });
        byId('results-filter').value = 'bob';
        sandbox.renderResultRows();
        assert(byId('results-body').children.length === 1, 'filter did not hide rows');
    },
    async hash_field_grows_on_paste() {
        const f = byId('hash-input');
        f.value = 'aaa\nbbb\nccc';
        sandbox.autoGrowHash();
        assert(f.rows === 3, `rows ${f.rows}`);
        assert(!byId('usernames-field').classList.contains('hidden'), 'usernames choice hidden for a list');
        f.value = Array.from({ length: 20 }, (_, i) => `h${i}`).join('\n');
        sandbox.autoGrowHash();
        assert(f.rows === 8, `rows capped: ${f.rows}`);
        f.value = 'aaa';
        sandbox.autoGrowHash();
        assert(f.rows === 1 && byId('usernames-field').classList.contains('hidden'), 'did not shrink back');
    },
    // Row data is set as text, never parsed as HTML.
    async password_html_is_not_parsed() {
        sandbox.resetResults();
        sandbox.addResultRows({ rows: [row('a', '<b>x</b>'), row('b', 'y')], cracked: 2, total: 2, accounts: true });
        const cells = byId('results-body').children[1].children;
        assert(cells[2].textContent === '<b>x</b>', 'password text changed');
        assert(cells.every((c) => !c.innerHTML), 'a cell used innerHTML');
    },
    // Stop gives visible feedback even with the event log closed.
    async stop_shows_toast() {
        api.stop_crack = async () => ({ success: true, data: {}, error: null });
        api.is_running = async () => ({ success: true, data: null, error: null });
        await sandbox.stopCrack();
        assert(toasts.some(([m]) => /stopped/i.test(m)), `no stop toast: ${JSON.stringify(toasts)}`);
        console.log('OK');
        process.exit(0);  // stopCrack leaves a watchdog interval running
    },
};

const name = process.argv[2];
if (!scenarios[name]) throw new Error(`unknown scenario ${name}`);
await scenarios[name]();
console.log('OK');
