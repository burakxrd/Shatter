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
        dataset: {}, style: {}, children: [],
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
    // The potfile reveal still works when the potfile is in use.
    async potfile_used_when_enabled() {
        byId('set-disable-potfile').checked = false;
        byId('hash-input').value = '5f4dcc3b5aa765d61d8327deb882cf99';
        api.get_potfile = async () => ({ success: true, error: null,
            data: [{ hash: '5f4dcc3b5aa765d61d8327deb882cf99', password: 'password' }] });
        await sandbox.onCrackDone();
        assert(byId('cracked-password-display').textContent === 'password', 'potfile reveal missing');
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
