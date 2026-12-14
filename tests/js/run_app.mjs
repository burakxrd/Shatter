// tests/js/run_app.mjs — load the page scripts (ui/web/js/*.js, in index.html's
// order, each as its own classic script) against a minimal fake DOM and run
// one named scenario. Called by tests/test_frontend.py; prints "OK" or throws.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const webDir = join(here, '..', '..', 'ui', 'web');
const scripts = [...readFileSync(join(webDir, 'index.html'), 'utf8')
    .matchAll(/<script src="([^"]+)"><\/script>/g)].map((m) => m[1]);
if (!scripts.length) throw new Error('no <script src> in index.html');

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
const api = {
    tool_install_dirs: async () => ({ success: true, error: null, data: { hashcat: '/app/hashcat', jtr: '/app/johntheripper' } }),
    check_files: async (paths) => ({ success: true, error: null, data: Object.fromEntries(paths.map((p) => [p, true])) }),
};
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
for (const src of scripts) {
    vm.runInContext(readFileSync(join(webDir, src), 'utf8'), sandbox, { filename: src });
}
const REAL_TOAST = vm.runInContext('showToast.toString()', sandbox);
vm.runInContext('showToast = (m, k) => __toasts.push([m, k]);', Object.assign(sandbox, { __toasts: toasts }));

function assert(cond, msg) { if (!cond) throw new Error(msg); }
function makeCard(name) {
    const card = byId(`card:${name}`);
    card.dataset.profile = name;
    card._useBtn = byId(`card-btn:${name}`);
    return card;
}

let keySeq = 0;
function row(account, password, key) {
    return { key: key ?? `k${keySeq++}`, account, hash: '8846f7eaee8fb117ad06bdd830b7586c', password,
             empty: password === '', source: 'run' };
}
// The table renders on the next animation frame (setTimeout 0 here).
const frame = () => new Promise((res) => setTimeout(res, 5));


// Profiles and estimates: hashcat, mode 1000 on device 2, two built-in ladders.
function setupProfiles(estimate) {
    vm.runInContext("store.hcAvailable = true; store.engine = 'hashcat'", sandbox);
    byId('hash-mode').value = '1000';
    byId('device-select').value = '2';
    api.get_ladders = async () => ({ success: true, error: null, data: { ladders: [
        { name: 'Quick check', builtin: true, description: 'Once.', steps: [{ attack_mode: '0' }],
          labels: ['Wordlist (no wordlist)'], problems: ['needs a wordlist'] },
        { name: 'Short brute force', builtin: true, description: 'Every mix.',
          steps: [{ attack_mode: '3', mask: '?a?a' }], labels: ['Mask ?a?a'], problems: [null] },
        { name: 'Mine', builtin: false, steps: [{ attack_mode: '3', mask: '?d' }],
          labels: ['Mask ?d'], problems: [null] }] } });
    api.estimate_steps = async (steps, mode, device, opts) => ({ success: true, error: null, data: {
        hps: estimate.hps, total: estimate.total_phrase ? 1 : null, total_phrase: estimate.total_phrase,
        approx: !!estimate.approx, limited: !!estimate.limited,
        steps: estimate.steps || steps.map(() => ({ candidates: 1, seconds: null, phrase: null })) } });
}

function setupSessions() {
    api.list_sessions = async () => ({ success: true, error: null, data: { sessions: [
        { name: 'job', kind: 'run', path: '/s/job.restore', saved: 1764770000, damaged: false,
          problem: null, mode: '1000', attack: 'Wordlist rock.txt', target: 'target_job.txt',
          hashes: 3, progress: 25, step: null, steps: null },
        { name: 'q1', kind: 'queue', path: '/s/q1.queue.json', saved: 1764760000, damaged: false,
          problem: null, mode: '0', attack: 'Mask ?d?d', target: 'pasted', hashes: 2,
          progress: null, step: 2, steps: 3 },
        { name: 'bad', kind: 'run', path: '/s/bad.restore', saved: 1764750000, damaged: true,
          problem: 'Not a hashcat restore file.', mode: null, attack: null, target: null,
          hashes: null, progress: null, step: null, steps: null }] } });
}

const scenarios = {
    // A refused Save & exit says why even with the event log closed
    // (Windows test 2, finding 61).
    async refused_checkpoint_shows_toast() {
        api.checkpoint_crack = async () => ({ success: true, error: null,
            data: { requested: false, reason: 'This run has no session name, so there is nothing to save.' } });
        byId('run-status').textContent = 'Running';
        await sandbox.checkpointCrack();
        assert(toasts.some(([m, k]) => /no session name/.test(m) && k === 'warning'), `toasts: ${JSON.stringify(toasts)}`);
        assert(byId('run-status').textContent === 'Running', 'status changed for a refused Save & exit');
    },
    // A speed test after a run that ended "Stopped" must still end: its own
    // final "Stopped" is not a repeat (Windows test 2, finding 59).
    async speed_test_ends_after_a_stopped_run() {
        sandbox.onHashcatEvent({ type: 'status', data: { status: 'Stopped' } });
        api.run_benchmark = async () => ({ success: true, error: null, data: { status: 'running' } });
        await sandbox.runBenchmark();
        assert(vm.runInContext('isBenchmarking', sandbox) === true, 'speed test did not start');
        sandbox.onHashcatEvent({ type: 'status', data: { status: 'Stopped' } });
        assert(vm.runInContext('isBenchmarking', sandbox) === false, 'speed test still running after its Stopped');
        assert(!byId('btn-speedtest').classList.contains('btn-danger'), 'button still says Stop speed test');
    },
    // A suspended hashcat sends no status, so Pause must not leave the last
    // speed on screen (Windows test 2, finding 58).
    async pause_shows_zero_speed() {
        byId('run-speed').textContent = '12045.0 MH/s';
        byId('log-speed').textContent = '12045.0 MH/s';
        sandbox.setPausedUI(true);
        assert(byId('run-speed').textContent === '0 H/s', `run panel speed while paused: ${byId('run-speed').textContent}`);
        assert(byId('log-speed').textContent === '0 H/s', `event log speed while paused: ${byId('log-speed').textContent}`);
    },
    // A tool downloaded in this session counts as set up at once: the banner
    // goes and Auto may pick it (Windows test 2, finding 57).
    async download_marks_tool_available() {
        vm.runInContext("store.toolsChecked = true; store.hcAvailable = false; store.jtrAvailable = false;", sandbox);
        api.set_tool_paths = async (hc, jtr) => ({ success: true, error: null, data: {
            hc_path: hc, jtr_path: jtr, hashcat_available: !!hc, jtr_available: !!jtr } });
        api.get_devices = async () => ({ success: true, error: null, data: [] });
        sandbox.onDownloadDone('hashcat', true, 'C:\t\hashcat-8.1.0');
        await frame();
        assert(sandbox.hcAvailable() === true, 'hashcat still counted as missing after its download');
        sandbox.onDownloadDone('jtr', true, 'C:\t\JtR\run');
        await frame();
        assert(sandbox.jtrAvailable() === true, 'John still counted as missing after its download');
        assert(byId('tool-banner').classList.contains('hidden'), 'missing-tools banner still shown');
    },
    // A saved tool folder that no longer holds the tool: Settings says so
    // and offers Download, not Reinstall (ROADMAP 13 and 18).
    async stale_tool_path_is_flagged() {
        let ok = false;
        api.set_tool_paths = async (hc, jtr) => ({ success: true, error: null, data: {
            hc_path: '/app/hashcat/hashcat-8.1.0', jtr_path: '', hashcat_available: ok, jtr_available: false } });
        api.get_devices = async () => ({ success: true, error: null, data: [] });
        await sandbox.applyToolPaths();
        await frame();
        const label = () => byId('btn-dl-hashcat').innerHTML;
        assert(/Download/.test(label()) && !/Reinstall/.test(label()), `label: ${label()}`);
        assert(!byId('path-note-hashcat').classList.contains('hidden'), 'no note for the missing tool');
        ok = true;
        await sandbox.applyToolPaths();
        await frame();
        assert(/Reinstall/.test(label()), `label once found: ${label()}`);
        assert(byId('path-note-hashcat').classList.contains('hidden'), 'note kept once found');
    },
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
    // At 100% the download is done but hashcat is still being checked and
    // unpacked, which can take half a minute (Windows test, finding 70).
    async download_complete_says_installing() {
        sandbox.onDownloadProgress('hashcat', 50, 11e6, 22e6);
        assert(/Downloading/.test(byId('dl-status-hashcat').textContent), 'half way says Downloading');
        sandbox.onDownloadProgress('hashcat', 100, 22e6, 22e6);
        const t = byId('dl-status-hashcat').textContent;
        assert(!/Downloading/.test(t) && /Checking|unpacking/i.test(t), `at 100%: ${t}`);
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
        await frame();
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
        await frame();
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
        await frame();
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
        await frame();
        const cells = byId('results-body').children[1].children;
        assert(cells[2].textContent === '<b>x</b>', 'password text changed');
        assert(cells.every((c) => !c.innerHTML), 'a cell used innerHTML');
    },
    // A fully cracked 100k list arrives as one event: no RangeError from
    // spreading it, and only the newest rows go into the DOM.
    async big_list_renders_capped() {
        sandbox.resetResults();
        const rows = Array.from({ length: 100000 }, (_, i) => row(`u${i}`, 'p'));
        sandbox.addResultRows({ rows, cracked: 100000, total: 100000, accounts: true });
        await frame();
        const n = byId('results-body').children.length;
        assert(n === 500, `rendered ${n} rows`);
        assert(!byId('results-more').classList.contains('hidden'), 'no "showing newest" note');
        assert(/500 of 100,?000/.test(byId('results-more').textContent), byId('results-more').textContent);
    },
    // Many events in one frame render once.
    async events_coalesce_into_one_render() {
        sandbox.resetResults();
        await frame();
        let renders = 0;
        const body = byId('results-body');
        const orig = body.replaceChildren;
        body.replaceChildren = (...n) => { renders++; orig(...n); };
        for (let i = 0; i < 50; i++) {
            sandbox.addResultRows({ rows: [row(`u${i}`, 'p')], cracked: i + 1, total: 50, accounts: true });
        }
        await frame();
        body.replaceChildren = orig;
        assert(renders === 1, `rendered ${renders} times`);
    },
    // A corrected row (John's --show after its live line) replaces the old one.
    async corrected_row_replaces() {
        sandbox.resetResults();
        sandbox.addResultRows({ rows: [row('bob', 'ss', 'e1'), row('al', 'x', 'e2')], cracked: 2, total: 2, accounts: true });
        sandbox.addResultRows({ rows: [row('bob', 'pa:ss', 'e1')], cracked: 2, total: 2, accounts: true });
        await frame();
        const trs = byId('results-body').children;
        assert(trs.length === 2, `rows ${trs.length}`);
        assert(trs.some((tr) => tr.children[2].textContent === 'pa:ss'), 'corrected password missing');
    },
    async increment_in_settings() {
        byId('set-increment').checked = true;
        byId('increment-min').value = '1';
        byId('increment-max').value = '6';
        const s = vm.runInContext('store.getSettingsObject()', sandbox);
        assert(s.increment === true && s.increment_min === '1' && s.increment_max === '6',
            JSON.stringify([s.increment, s.increment_min, s.increment_max]));
    },
    async add_to_queue_appends_step() {
        vm.runInContext("store.wordlistPath = '/w/rockyou.txt'; store.rulePaths = []", sandbox);
        byId('set-attack-mode').value = '0';
        sandbox.addToQueue();
        const q = vm.runInContext('queue', sandbox);
        assert(q.steps.length === 1 && q.steps[0].wordlist === '/w/rockyou.txt', JSON.stringify(q.steps));
        const items = byId('queue-list').children;
        assert(items.length === 1, `items ${items.length}`);
        assert(items[0].children[1].textContent === 'Wordlist rockyou.txt', items[0].children[1].textContent);
        assert(!byId('queue-panel').classList.contains('hidden'), 'queue panel hidden');
    },
    async start_button_says_start_queue() {
        vm.runInContext("store.wordlistPath = '/w/rockyou.txt'", sandbox);
        byId('set-attack-mode').value = '0';
        assert(byId('btn-crack-label').textContent !== 'Start queue', 'queue label with empty queue');
        sandbox.addToQueue();
        assert(byId('btn-crack-label').textContent === 'Start queue', byId('btn-crack-label').textContent);
    },
    async empty_queue_starts_single_run() {
        const called = [];
        api.start_crack = async () => { called.push('crack'); return { success: true, data: {}, error: null }; };
        api.start_queue = async () => { called.push('queue'); return { success: true, data: {}, error: null }; };
        vm.runInContext("store.hcAvailable = true; store.wordlistPath = '/w/r.txt'", sandbox);
        byId('hash-input').value = '5f4dcc3b5aa765d61d8327deb882cf99';
        byId('hash-mode').value = '0';
        byId('set-attack-mode').value = '0';
        await sandbox.startCrack();
        assert(called.join() === 'crack', called.join());
        sandbox.addToQueue();
        let sent;
        api.start_queue = async (settings, steps) => { called.push('queue'); sent = steps; return { success: true, data: {}, error: null }; };
        await sandbox.startCrack();
        assert(called.join() === 'crack,queue', called.join());
        assert(sent.length === 1 && sent[0].attack_mode === '0', JSON.stringify(sent));
    },
    async queue_step_events_update_states() {
        vm.runInContext("store.wordlistPath = '/w/r.txt'", sandbox);
        byId('set-attack-mode').value = '0';
        sandbox.addToQueue();
        sandbox.addToQueue();
        sandbox.onHashcatEvent({ type: 'queue_step', data: { index: 0, state: 'done', cracked: 3 } });
        sandbox.onHashcatEvent({ type: 'queue_step', data: { index: 1, state: 'running', cracked: 0 } });
        const items = byId('queue-list').children;
        assert(items[0].children[2].textContent === 'done · 3 cracked', items[0].children[2].textContent);
        assert(items[1].children[2].textContent === 'running', items[1].children[2].textContent);
    },
    async load_ladder_replaces_and_toasts() {
        vm.runInContext("store.wordlistPath = '/w/r.txt'", sandbox);
        byId('set-attack-mode').value = '0';
        sandbox.addToQueue();
        sandbox.addToQueue();
        api.get_ladders = async () => ({ success: true, error: null, data: { ladders: [
            { name: 'Quick check', builtin: true, steps: [{ attack_mode: '0', wordlist: '/w/r.txt' }],
              labels: ['Wordlist r.txt'], problems: [null] }] } });
        await sandbox.loadLadder('Quick check');
        assert(vm.runInContext('queue.steps.length', sandbox) === 1, 'not replaced');
        assert(toasts.some(([m]) => m === 'Loaded Quick check (replaced 2 steps).'), JSON.stringify(toasts));
    },
    async step_problem_shown() {
        api.get_ladders = async () => ({ success: true, error: null, data: { ladders: [
            { name: 'Quick check', builtin: true, steps: [{ attack_mode: '0' }],
              labels: ['Wordlist (no wordlist)'], problems: ['needs a wordlist'] }] } });
        await sandbox.loadLadder('Quick check');
        const st = byId('queue-list').children[0].children[2].textContent;
        assert(st === 'needs a wordlist', st);
        let called = false;
        api.start_queue = async () => { called = true; return { success: true, data: {}, error: null }; };
        vm.runInContext('store.hcAvailable = true', sandbox);
        byId('hash-input').value = '5f4dcc3b5aa765d61d8327deb882cf99';
        byId('hash-mode').value = '0';
        await sandbox.startCrack();
        assert(!called, 'queue started with a step problem');
        assert(toasts.some(([m]) => /Step 1 needs a wordlist/.test(m)), JSON.stringify(toasts));
    },
    async queue_locked_while_running() {
        vm.runInContext("store.wordlistPath = '/w/r.txt'", sandbox);
        byId('set-attack-mode').value = '0';
        sandbox.addToQueue();
        sandbox.setFormLocked(true);
        assert(byId('btn-add-queue').disabled && byId('btn-clear-queue').disabled
            && byId('btn-load-ladder').disabled, 'queue controls not locked');
        const tools = byId('queue-list').children[0].children[3];
        assert(tools.classList.contains('hidden'), 'step tools shown while running');
    },
    async result_row_shows_step() {
        sandbox.resetResults();
        sandbox.addResultRows({ rows: [{ ...row('a', 'x'), step: 2 }, row('b', 'y')], cracked: 2, total: 2, accounts: true });
        await frame();
        const trs = byId('results-body').children;
        assert(trs[1].children[3].textContent === 'step 2', trs[1].children[3].textContent);
        assert(trs[0].children[3].textContent === 'this run', trs[0].children[3].textContent);
    },
    // A queue step that runs out is not the end of the run (review C1).
    async queue_exhausted_step_keeps_running() {
        api.start_queue = async () => ({ success: true, data: {}, error: null });
        vm.runInContext("store.hcAvailable = true; store.wordlistPath = '/w/r.txt'", sandbox);
        byId('hash-input').value = '5f4dcc3b5aa765d61d8327deb882cf99';
        byId('hash-mode').value = '0';
        byId('set-attack-mode').value = '0';
        sandbox.addToQueue();
        sandbox.addToQueue();
        await sandbox.startCrack();
        sandbox.onHashcatEvent({ type: 'status', data: { status: 'Exhausted' } });
        assert(vm.runInContext('isCracking', sandbox) === true, 'run ended on a step\'s Exhausted');
        sandbox.onHashcatEvent({ type: 'status', data: { status: 'Stopped' } });
        assert(vm.runInContext('isCracking', sandbox) === false, 'run did not end on Stopped');
    },
    // Attack profiles: a card per built-in ladder with its estimate.
    async profiles_show_estimates() {
        setupProfiles({ hps: 1e9, total_phrase: 'about 3 hours' });
        await sandbox.refreshProfiles();
        const cards = byId('profiles-grid').children;
        assert(cards.length === 2, `cards: ${cards.length}`);
        const est = cards[1].children[2].textContent;
        assert(est === '≈ about 3 hours', est);
        assert(cards[1].children[1].textContent === 'Every mix.', 'description missing');
        assert(cards[0].children[2].textContent === 'Needs a wordlist: choose one under Attack.',
            cards[0].children[2].textContent);
        assert(/1\.0 GH\/s/.test(byId('profiles-note').textContent), byId('profiles-note').textContent);
    },
    async profiles_speed_unknown_offers_measure() {
        setupProfiles({ hps: null, total_phrase: null });
        await sandbox.refreshProfiles();
        assert(!byId('btn-measure-speed').classList.contains('hidden'), 'measure button hidden');
        assert(byId('btn-measure-speed').textContent === 'Measure speed', byId('btn-measure-speed').textContent);
        // The note says to measure; the cards do not repeat it.
        assert(byId('profiles-grid').children[1].children[2].textContent === '—', 'card repeats the note');
        assert(/speed/.test(byId('profiles-note').textContent), 'no hint in the note');
    },
    // John forced on a hash hashcat knows: suggest hashcat, one click away.
    async john_suggests_hashcat() {
        vm.runInContext("store.hcAvailable = true; store.jtrAvailable = true; "
            + "store.engine = 'jtr'; store.engineHint = null", sandbox);
        byId('hash-mode').value = '0';
        sandbox.updateEngineUI();
        assert(!byId('engine-suggest').classList.contains('hidden'), 'no hashcat suggestion');
        sandbox.useHashcatEngine();
        assert(vm.runInContext('store.engine', sandbox) === 'hashcat', 'engine not switched');
        assert(byId('engine-suggest').classList.contains('hidden'), 'suggestion still shown');
        // Not for a *2john hash, nor without hashcat, nor with no known mode.
        vm.runInContext("store.engine = 'jtr'; store.engineHint = 'jtr'", sandbox);
        sandbox.updateEngineUI();
        assert(byId('engine-suggest').classList.contains('hidden'), 'shown for *2john output');
        vm.runInContext("store.engineHint = null; store.hcAvailable = false", sandbox);
        sandbox.updateEngineUI();
        assert(byId('engine-suggest').classList.contains('hidden'), 'shown without hashcat');
        vm.runInContext("store.hcAvailable = true", sandbox);
        byId('hash-mode').value = '';
        sandbox.updateEngineUI();
        assert(byId('engine-suggest').classList.contains('hidden'), 'shown with no mode');
    },
    async profiles_need_hashcat() {
        setupProfiles({ hps: 1e9, total_phrase: 'x' });
        vm.runInContext("store.engine = 'jtr'", sandbox);
        await sandbox.refreshProfiles();
        assert(/hashcat/i.test(byId('profiles-note').textContent), byId('profiles-note').textContent);
        assert(byId('btn-measure-speed').classList.contains('hidden'), 'measure shown for John');
    },
    async profile_use_loads_queue() {
        setupProfiles({ hps: 1e9, total_phrase: 'x' });
        await sandbox.refreshProfiles();
        await sandbox.useProfile('Short brute force');
        assert(vm.runInContext('queue.steps.length', sandbox) === 1, 'not loaded');
        assert(vm.runInContext('queue.steps[0].mask', sandbox) === '?a?a', 'wrong step');
        // Selected, pressed again: back to a single attack.
        const card = byId('profiles-grid').children.find((c) => c.dataset.profile === 'Short brute force');
        card.classList.add('is-active');
        await sandbox.useProfile('Short brute force');
        assert(vm.runInContext('queue.steps.length', sandbox) === 0, 'queue not cleared');
    },
    async measure_speed_flow() {
        setupProfiles({ hps: null, total_phrase: null });
        let args;
        api.measure_speed = async (m, d, o) => { args = [m, d, o]; return { success: true, data: {}, error: null }; };
        byId('set-opt-kernel').checked = true;
        await sandbox.measureSpeed();
        assert(args && args[0] === '1000' && args[1] === '2' && args[2] === true, JSON.stringify(args));
        assert(byId('btn-measure-speed').textContent === 'Stop measuring', byId('btn-measure-speed').textContent);
        sandbox.onHashcatEvent({ type: 'speed_measured', data: { mode: '1000', device: '2', hps: 2.5e6 } });
        assert(byId('btn-measure-speed').textContent !== 'Stop measuring', 'button stays a stop button');
        assert(toasts.some(([m]) => /2\.5 MH\/s/.test(m)), JSON.stringify(toasts));
        sandbox.onHashcatEvent({ type: 'speed_measured', data: { mode: '1000', device: '2', hps: null } });
        assert(toasts.some(([m, k]) => k === 'error'), 'no error toast on failure');
    },
    // A started measurement can be stopped from its own button.
    async measure_speed_can_stop() {
        setupProfiles({ hps: null, total_phrase: null });
        api.measure_speed = async () => ({ success: true, data: {}, error: null });
        let stopped = false;
        api.stop_crack = async () => { stopped = true; return { success: true, data: {}, error: null }; };
        await sandbox.measureSpeed();
        await sandbox.measureSpeed();     // second click: stop
        assert(stopped, 'stop_crack not called');
        sandbox.onHashcatEvent({ type: 'speed_measured', data: { mode: '1000', device: '2', hps: null } });
        assert(toasts.some(([m]) => m === 'Speed measurement stopped.'), JSON.stringify(toasts));
        assert(!toasts.some(([, k]) => k === 'error'), 'error toast after a user stop');
    },
    // A slow, older refresh must not overwrite a newer one.
    async stale_estimates_dropped() {
        setupProfiles({ hps: 1e9, total_phrase: 'x' });
        vm.runInContext("store.wordlistPath = '/w/r.txt'", sandbox);
        byId('set-attack-mode').value = '3';
        byId('mask-input').value = '?d';
        sandbox.addToQueue();
        let release;
        const gate = new Promise((r) => { release = r; });
        api.estimate_steps = async (steps, mode) => {
            if (mode === '0') await gate;
            return { success: true, error: null, data: { hps: 1, approx: false, limited: false,
                total: 1, total_phrase: mode === '0' ? 'OLD' : 'NEW',
                steps: steps.map(() => ({ candidates: 1, seconds: 1, phrase: mode === '0' ? 'OLD' : 'NEW' })) } };
        };
        byId('hash-mode').value = '0';
        const first = sandbox.refreshEstimates();
        byId('hash-mode').value = '1000';
        await sandbox.refreshEstimates();
        release();
        await first;
        const c = byId('queue-count').textContent;
        assert(c === '1 step · ≈ NEW', c);
        assert(!/OLD/.test(byId('profiles-grid').children[1].children[2].textContent), 'old profile time shown');
    },
    async limited_and_approx_notes() {
        setupProfiles({ hps: 1e9, total_phrase: null, limited: true });
        await sandbox.refreshProfiles();
        assert(/Skip or Limit/.test(byId('profiles-note').textContent), byId('profiles-note').textContent);
        setupProfiles({ hps: 1e9, total_phrase: 'about 1 hour', approx: true });
        await sandbox.refreshProfiles();
        assert(/optimized kernels/.test(byId('profiles-note').textContent), byId('profiles-note').textContent);
        assert(byId('btn-measure-speed').textContent === 'Measure without -O', byId('btn-measure-speed').textContent);
    },
    async queue_steps_show_estimates() {
        vm.runInContext("store.wordlistPath = '/w/r.txt'", sandbox);
        byId('set-attack-mode').value = '0';
        sandbox.addToQueue();
        byId('set-attack-mode').value = '3';
        byId('mask-input').value = '?d?d';
        sandbox.addToQueue();
        setupProfiles({ hps: 1e9, total_phrase: 'about 2 days', steps: [
            { candidates: 10, seconds: 1, phrase: 'under a minute' },
            { candidates: 1e15, seconds: 172800, phrase: 'about 2 days' }] });
        await sandbox.refreshEstimates();
        const st = byId('queue-list').children[1].children[2].textContent;
        assert(st === 'waiting · ≈ about 2 days', st);
        assert(byId('queue-count').textContent === '2 steps · ≈ about 2 days', byId('queue-count').textContent);
    },
    // Command preview: the command text, notes and the explain list.
    async command_preview_renders() {
        let args;
        api.preview_command = async (settings, steps) => { args = [settings, steps];
            return { success: true, error: null, data: { engine: 'hashcat', error: null,
                notes: ['Shatter writes the pasted hashes to target_shatter.txt when you press Start.'],
                commands: [{ label: '', argv: ['hashcat', '-a', '0'], text: 'hashcat -a 0',
                             parts: [{ text: 'hashcat', help: 'The hashcat program.' },
                                     { text: '-a 0', help: 'Attack mode 0 (wordlist).' }] }] } }; };
        byId('hash-input').value = '5f4dcc3b5aa765d61d8327deb882cf99';
        await sandbox.refreshCommand();
        assert(args[1] === null, 'steps sent for an empty queue');
        const list = byId('command-list');
        assert(list.children.length === 1, `blocks: ${list.children.length}`);
        const block = list.children[0];
        assert(block.children[1].textContent === 'hashcat -a 0', block.children[1].textContent);
        const explain = block.children[2];
        assert(explain.classList.contains('hidden'), 'explain open by default');
        assert(explain.children[1].children[1].textContent === 'Attack mode 0 (wordlist).', 'help text');
        assert(/target_shatter/.test(byId('command-notes').textContent), 'note missing');
        sandbox.toggleCommandExplain();
        assert(!byId('command-list').children[0].children[2].classList.contains('hidden'), 'explain not opened');
    },
    async command_error_shown() {
        api.preview_command = async () => ({ success: true, error: null, data: {
            engine: 'hashcat', commands: [], notes: [], error: 'Session "x" already has a saved checkpoint.' } });
        await sandbox.refreshCommand();
        assert(/checkpoint/.test(byId('command-error').textContent), byId('command-error').textContent);
        assert(!byId('command-error').classList.contains('hidden'), 'error hidden');
        assert(byId('btn-copy-command').disabled, 'copy enabled without a command');
    },
    async command_copy() {
        let copied;
        sandbox.navigator.clipboard.writeText = async (t) => { copied = t; };
        api.preview_command = async () => ({ success: true, error: null, data: { engine: 'hashcat',
            error: null, notes: [], commands: [
                { label: 'Step 1', argv: [], text: 'hashcat a', parts: [] },
                { label: 'Step 2', argv: [], text: 'hashcat b', parts: [] }] } });
        await sandbox.refreshCommand();
        await sandbox.copyCommand();
        assert(copied === 'hashcat a\nhashcat b', JSON.stringify(copied));
        assert(toasts.some(([m]) => /copied/i.test(m)), JSON.stringify(toasts));
    },
    // Copy right after a settings change copies the new command, not the
    // one the delayed preview has not replaced yet (ROADMAP 12).
    async command_copy_is_current() {
        let copied, current = 'hashcat old';
        sandbox.navigator.clipboard.writeText = async (t) => { copied = t; };
        api.preview_command = async () => ({ success: true, error: null, data: { engine: 'hashcat',
            error: null, notes: [], commands: [{ label: '', argv: [], text: current, parts: [] }] } });
        await sandbox.refreshCommand();
        current = 'hashcat new';   // a setting changed; the preview has not refreshed yet
        await sandbox.copyCommand();
        assert(copied === 'hashcat new', JSON.stringify(copied));
    },
    async command_hidden_skips_preview() {
        let calls = 0;
        api.preview_command = async () => { calls++; return { success: true, error: null,
            data: { engine: 'hashcat', error: null, notes: [], commands: [] } }; };
        sandbox.toggleCommandPanel();
        await sandbox.refreshCommand();
        assert(calls === 0, 'preview asked while hidden');
        sandbox.toggleCommandPanel();
        await frame();
        assert(calls === 1, `preview not asked when shown again: ${calls}`);
    },
    // After a run (Save & exit may have made a checkpoint) the command is asked again.
    async command_refreshes_after_run() {
        let calls = 0;
        api.preview_command = async () => { calls++; return { success: true, error: null,
            data: { engine: 'hashcat', error: null, notes: [], commands: [] } }; };
        api.get_potfile = async () => ({ success: true, error: null, data: [] });
        await sandbox.onCrackDone();
        await new Promise((r) => setTimeout(r, 400));
        assert(calls >= 1, 'preview not refreshed after the run');
    },
    // Sessions view: a row per checkpoint, Resume and two-click Delete.
    async sessions_render() {
        setupSessions();
        await sandbox.refreshSessions();
        const list = byId('sessions-list');
        assert(list.children.length === 3, `rows: ${list.children.length}`);
        const [run, q, bad] = list.children;
        const info = run.children[0];
        assert(info.children[0].textContent === 'job', info.children[0].textContent);
        assert(info.children[1].textContent === 'Run · -m 1000 · Wordlist rock.txt', info.children[1].textContent);
        assert(/^target_job\.txt · 3 hashes · 25% done · saved /.test(info.children[2].textContent), info.children[2].textContent);
        assert(q.children[0].children[1].textContent === 'Queue · step 2 of 3 · -m 0 · Mask ?d?d',
            q.children[0].children[1].textContent);
        assert(bad.children[1].children[0].disabled, 'resume enabled on a damaged row');
        assert(/restore file/.test(bad.children[0].children[2].textContent), 'damaged reason missing');
        assert(byId('sessions-empty').classList.contains('hidden'), 'empty state shown');
    },
    async sessions_empty() {
        api.list_sessions = async () => ({ success: true, error: null, data: { sessions: [] } });
        await sandbox.refreshSessions();
        assert(!byId('sessions-empty').classList.contains('hidden'), 'empty state hidden');
    },
    async session_resume() {
        setupSessions();
        let restored;
        api.restore_crack = async (p) => { restored = p; return { success: true, data: {}, error: null }; };
        await sandbox.refreshSessions();
        await sandbox.resumeSession('/s/job.restore');
        assert(restored === '/s/job.restore', String(restored));
        assert(!byId('view-dashboard').classList.contains('hidden'), 'not back on the Crack view');
        assert(vm.runInContext('isCracking', sandbox) === true, 'run UI not started');
    },
    async session_delete_two_clicks() {
        setupSessions();
        let deleted = null;
        api.delete_session = async (n) => { deleted = n; return { success: true, data: { removed: [] }, error: null }; };
        await sandbox.refreshSessions();
        const btn = byId('sessions-list').children[0].children[1].children[1];
        await sandbox.deleteSession('job', btn);
        assert(deleted === null, 'deleted on the first click');
        assert(btn.textContent === 'Delete?', btn.textContent);
        await sandbox.deleteSession('job', btn);
        assert(deleted === 'job', 'not deleted on the second click');
        assert(toasts.some(([m]) => /Deleted job/.test(m)), JSON.stringify(toasts));
    },
    async session_delete_failure_resets() {
        setupSessions();
        api.delete_session = async () => ({ success: false, data: null, error: 'Stop the run first.' });
        await sandbox.refreshSessions();
        const btn = byId('sessions-list').children[0].children[1].children[1];
        await sandbox.deleteSession('job', btn);
        await sandbox.deleteSession('job', btn);
        assert(btn.textContent === 'Delete', btn.textContent);
        assert(!btn.classList.contains('btn-danger'), 'still red after a failed delete');
    },
    async session_rows_flags() {
        api.list_sessions = async () => ({ success: true, error: null, data: { sessions: [
            { name: 'my run', kind: 'run', path: '/s/my run.restore', saved: 1764770000, damaged: false,
              problem: 'The hash file l.txt is missing: Resume will fail.', mode: '0', attack: 'Mask ?d',
              target: 'l.txt', hashes: null, progress: 40, progress_approx: true, step: null, steps: null,
              deletable: false },
            { name: 'bad', kind: 'run', path: '/s/bad.restore', saved: 1764750000, damaged: true,
              problem: 'Not a hashcat restore file.', mode: null, attack: null, target: null,
              hashes: null, progress: null, step: null, steps: null, deletable: true }] } });
        await sandbox.refreshSessions();
        const [a, b] = byId('sessions-list').children;
        const details = a.children[0].children[2].textContent;
        assert(/≈40% done/.test(details) && /missing/.test(details), details);
        assert(a.children[1].children[1].disabled, 'delete enabled for an unusual name');
        assert(/Open file/.test(b.children[0].children[2].textContent), b.children[0].children[2].textContent);
    },
    async candidates_render_and_pick() {
        let remembered = null;
        api.remember_mode = async (sig, mode) => { remembered = [sig, mode]; return { success: true, data: {}, error: null }; };
        sandbox.applyDetection({ needs_manual_selection: false, m_value: '0', signature: 'hex32',
            candidates: [{ mode: '0', name: 'MD5' }, { mode: '1000', name: 'NTLM' }, { mode: '900', name: 'MD4' }] });
        const box = byId('mode-candidates');
        assert(!box.classList.contains('hidden'), 'chips hidden');
        assert(box.children.length === 4, `children ${box.children.length}`);
        assert(box.children[1].classList.contains('is-active'), 'picked chip not active');
        assert(byId('algo-name').textContent === 'MD5 (m=0)', byId('algo-name').textContent);
        await sandbox.pickCandidate('1000');
        assert(byId('hash-mode').value === '1000', 'mode not set');
        assert(byId('algo-name').textContent === 'NTLM (m=1000)', byId('algo-name').textContent);
        assert(remembered && remembered[0] === 'hex32' && remembered[1] === '1000', `remembered ${remembered}`);
        assert(box.children[2].classList.contains('is-active'), 'NTLM chip not active');
    },
    async candidates_single_hides_chips() {
        sandbox.applyDetection({ needs_manual_selection: false, m_value: '1800', signature: '$6$',
            candidates: [{ mode: '1800', name: 'SHA-512 Crypt' }] });
        assert(byId('mode-candidates').classList.contains('hidden'), 'chips shown for one candidate');
        assert(byId('hash-mode').value === '1800', 'mode not set');
    },
    async candidates_mixed_list_asks() {
        byId('hash-mode').value = '0';
        sandbox.applyDetection({ needs_manual_selection: true, mixed: true, m_value: null, candidates: [] });
        assert(byId('hash-mode').value === '', 'mixed list kept a guessed mode');
        assert(/Mixed/.test(byId('algo-name').textContent), byId('algo-name').textContent);
        assert(byId('mode-candidates').classList.contains('hidden'), 'chips shown for a mixed list');
    },
    async candidates_keep_saved_mode() {
        byId('hash-mode').value = '900';
        sandbox.applyDetection({ needs_manual_selection: false, m_value: '0', signature: 'hex32',
            candidates: [{ mode: '0', name: 'MD5' }, { mode: '900', name: 'MD4' }] }, { keepMode: true });
        assert(byId('hash-mode').value === '900', 'saved mode overwritten');
        assert(byId('algo-name').textContent === 'MD4 (m=900)', byId('algo-name').textContent);
    },
    async hash_file_detected_from_first_lines() {
        api.load_hash_file = async () => ({ success: true, error: null, data: { path: '/l/ntlm.txt' } });
        let asked = null;
        api.detect_hash_file = async (path, u) => { asked = [path, u]; return { success: true, error: null, data: {
            needs_manual_selection: false, m_value: '1000', signature: 'hex32', source: 'list',
            candidates: [{ mode: '1000', name: 'NTLM' }, { mode: '3000', name: 'LM' }] } }; };
        await sandbox.loadHashFile();
        assert(asked && asked[0] === '/l/ntlm.txt', `asked ${asked}`);
        assert(byId('hash-mode').value === '1000', `mode ${byId('hash-mode').value}`);
        assert(/NTLM \(m=1000\) · from the first lines/.test(byId('algo-name').textContent), byId('algo-name').textContent);
    },
    async stale_paste_detection_is_dropped() {
        let release;
        api.detect_hash = () => new Promise((r) => { release = () => r({ success: true, error: null, data: {
            needs_manual_selection: false, m_value: '0', signature: 'hex32', source: 'hash',
            candidates: [{ mode: '0', name: 'MD5' }] } }); });
        api.load_hash_file = async () => ({ success: true, error: null, data: { path: '/l/ntlm.txt' } });
        api.detect_hash_file = async () => ({ success: true, error: null, data: {
            needs_manual_selection: false, m_value: '1000', signature: 'pwdump', source: 'list',
            candidates: [{ mode: '1000', name: 'NTLM' }, { mode: '3000', name: 'LM' }] } });
        const pending = sandbox.detectPasted('5f4dcc3b5aa765d61d8327deb882cf99');
        await sandbox.loadHashFile();
        release();
        await pending;
        assert(byId('hash-mode').value === '1000', `mode ${byId('hash-mode').value}`);
        assert(!byId('hashfile-label').classList.contains('hidden'), 'loaded list dropped by a late paste result');
    },
    async empty_mode_label_asks() {
        sandbox.applyDetection({ needs_manual_selection: false, m_value: '0', signature: 'hex32', source: 'hash',
            candidates: [{ mode: '0', name: 'MD5' }, { mode: '1000', name: 'NTLM' }] });
        byId('hash-mode').value = '';
        sandbox.renderCandidates();
        assert(/Enter the mode/.test(byId('algo-name').textContent), byId('algo-name').textContent);
    },
    async paste_label_has_no_list_suffix() {
        sandbox.applyDetection({ needs_manual_selection: false, m_value: '0', signature: 'hex32', source: 'hash',
            candidates: [{ mode: '0', name: 'MD5' }, { mode: '1000', name: 'NTLM' }] });
        assert(byId('algo-name').textContent === 'MD5 (m=0)', byId('algo-name').textContent);
    },
    // The run panel says when hashcat last saved its position.
    async progress_shows_last_saved() {
        const ev = (saved_ago) => sandbox.onHashcatEvent({ type: 'progress',
            data: { current: '1', total: '10', percent: '10.00', saved_ago } });
        ev(null);
        assert(byId('run-saved').textContent === 'Not yet', byId('run-saved').textContent);
        ev(12.4);
        assert(byId('run-saved').textContent === '12 s ago', byId('run-saved').textContent);
        ev(125);
        assert(byId('run-saved').textContent === '2 min ago', byId('run-saved').textContent);
        ev('off');
        assert(byId('run-saved').textContent === 'Off (no session name)', byId('run-saved').textContent);
    },
    // "Saving…" only when the backend made the request.
    async save_exit_shows_saving_only_when_requested() {
        byId('run-status').textContent = 'Running';
        api.checkpoint_crack = async () => ({ success: true, data: { requested: false }, error: null });
        await sandbox.checkpointCrack();
        assert(byId('run-status').textContent === 'Running', byId('run-status').textContent);
        api.checkpoint_crack = async () => ({ success: true, data: { requested: true }, error: null });
        await sandbox.checkpointCrack();
        assert(byId('run-status').textContent === 'Saving…', byId('run-status').textContent);
    },
    // Missing tools: a banner on the Crack view, and a reason at Start.
    async tool_banner_reasons() {
        const text = () => byId('tool-banner-text').textContent;
        const shown = () => !byId('tool-banner').classList.contains('hidden');
        vm.runInContext("store.toolsChecked = false; store.engine = 'auto'", sandbox);
        sandbox.updateToolBanner();
        assert(!shown(), 'banner before the backend answered');
        vm.runInContext('store.toolsChecked = true; store.hcAvailable = false; store.jtrAvailable = false', sandbox);
        sandbox.updateToolBanner();
        assert(shown() && /Neither hashcat nor John/.test(text()), text());
        vm.runInContext("store.jtrAvailable = true; store.engine = 'hashcat'", sandbox);
        sandbox.updateToolBanner();
        assert(shown() && /^Hashcat is not set up/.test(text()), text());
        vm.runInContext("store.engine = 'auto'", sandbox);
        sandbox.updateToolBanner();
        assert(!shown(), 'banner with John usable under Auto');
        vm.runInContext("store.hcAvailable = false; store.jtrAvailable = false", sandbox);
        await sandbox.startCrack();
        assert(toasts.some(([m]) => /Neither hashcat nor John/.test(m)), JSON.stringify(toasts));
    },
    async elapsed_clock_runs_with_the_run() {
        assert(sandbox.formatElapsed(42_000) === '0:42', sandbox.formatElapsed(42_000));
        assert(sandbox.formatElapsed(725_000) === '12:05', sandbox.formatElapsed(725_000));
        assert(sandbox.formatElapsed(3_725_000) === '1:02:05', sandbox.formatElapsed(3_725_000));
        sandbox.setRunUI('running');
        assert(byId('run-elapsed').textContent === '0:00', byId('run-elapsed').textContent);
        assert(vm.runInContext('elapsedTimer !== null', sandbox), 'clock not started');
        // Pause holds the clock.
        vm.runInContext('elapsedSince = Date.now() - 5000', sandbox);
        sandbox.setElapsedPaused(true);
        const held = sandbox.elapsedNow();
        await new Promise((r) => setTimeout(r, 30));
        assert(sandbox.elapsedNow() === held && held >= 5000, `${held} -> ${sandbox.elapsedNow()}`);
        sandbox.setElapsedPaused(false);
        await new Promise((r) => setTimeout(r, 30));
        assert(sandbox.elapsedNow() > held, 'clock did not resume');
        sandbox.setRunUI('idle');
        assert(vm.runInContext('elapsedTimer === null', sandbox), 'clock still running');
    },
    async potfile_delete_two_clicks() {
        let args = null;
        api.get_potfile = async () => ({ success: true, error: null,
            data: [{ hash: 'aa', password: 'p1', source: 'hashcat' }] });
        api.delete_potfile_entry = async (h, pw) => { args = [h, pw]; return { success: true, data: { removed: 1 }, error: null }; };
        await sandbox.refreshPotfile();
        const btn = byId('potfile-tbody').children[0].children[2].children[1];
        await sandbox.deletePotfileEntry('aa', 'p1', btn);
        assert(args === null, 'deleted on the first click');
        assert(btn.textContent === 'Delete?', btn.textContent);
        await sandbox.deletePotfileEntry('aa', 'p1', btn);
        assert(JSON.stringify(args) === '["aa","p1"]', JSON.stringify(args));
        assert(toasts.some(([m]) => /Entry deleted/.test(m)), JSON.stringify(toasts));
    },
    // An unreadable wordlist is flagged next to its name; Clear rules only with rules.
    async payload_flags_unreadable_files() {
        api.check_files = async (paths) => ({ success: true, error: null,
            data: Object.fromEntries(paths.map((p) => [p, !p.startsWith('C:')])) });
        vm.runInContext("store.wordlistPath = 'C:\\\\W\\\\rockyou.txt'; store.rulePaths = []", sandbox);
        sandbox.setPayloadValue('wordlist-path', vm.runInContext('store.wordlistPath', sandbox));
        vm.runInContext('store.updateRuleLabel()', sandbox);
        await frame();
        assert(!byId('wordlist-path-warn').classList.contains('hidden'), 'no warning');
        assert(byId('wordlist-path').classList.contains('is-missing'), 'name not marked');
        assert(byId('btn-clear-rules').classList.contains('hidden'), 'Clear rules shown with no rules');
        vm.runInContext("store.wordlistPath = '/w/rockyou.txt'; store.rulePaths = ['/r/best64.rule']", sandbox);
        sandbox.setPayloadValue('wordlist-path', '/w/rockyou.txt');
        vm.runInContext('store.updateRuleLabel()', sandbox);
        await frame();
        assert(byId('wordlist-path-warn').classList.contains('hidden'), 'warning stayed');
        assert(!byId('btn-clear-rules').classList.contains('hidden'), 'Clear rules hidden with a rule');
    },
    // The profile the queue holds shows as Selected; editing the queue clears it.
    async active_profile_marked() {
        const steps = [{ attack_mode: '3', mask: '?a?a' }];
        vm.runInContext(`laddersCache = ${JSON.stringify([{ name: 'Short brute force', builtin: true, steps }])}`, sandbox);
        const card = makeCard('Short brute force');
        byId('profiles-grid').children = [card];
        vm.runInContext(`queue.steps = ${JSON.stringify(steps)}`, sandbox);
        sandbox.markActiveProfile();
        assert(card.classList.contains('is-active') && card._useBtn.textContent === 'Selected', card._useBtn.textContent);
        vm.runInContext("queue.steps.push({ attack_mode: '3', mask: '?d' })", sandbox);
        sandbox.markActiveProfile();
        assert(!card.classList.contains('is-active') && card._useBtn.textContent === 'Use', card._useBtn.textContent);
    },
    // At most three toasts stay on screen.
    async toasts_capped() {
        const real = vm.runInContext('(' + REAL_TOAST + ')', sandbox);
        const box = byId('toast-container');
        box.children = [];
        box.appendChild = (n) => {
            n.remove = () => { box.children = box.children.filter((c) => c !== n); };
            box.children.push(n);
            return n;
        };
        for (let i = 0; i < 6; i++) real(`t${i}`, 'info', 60000);
        assert(box.children.length === 3, `${box.children.length} toasts`);
    },
    // Settings lists the SecLists wordlists; a finished download becomes the wordlist.
    async wordlists_render_and_use() {
        api.list_wordlists = async () => ({ success: true, error: null, data: { lists: [
            { id: 'rockyou', name: 'rockyou', words: '14.3 million', size: '134 MB', about: 'x', path: null },
            { id: 'ncsc-100k', name: 'NCSC', words: '100,000', size: '0.8 MB', about: 'y', path: '/d/wordlists/ncsc.txt' }] } });
        let asked = null;
        api.download_wordlist = async (id) => { asked = id; return { success: true, error: null, data: {} }; };
        await sandbox.refreshWordlists();
        const rows = byId('wordlist-catalog').children;
        assert(rows.length === 2, `${rows.length} rows`);
        assert(rows[1].children[1].textContent === 'Use', rows[1].children[1].textContent);
        await sandbox.downloadWordlist('rockyou', 'rockyou');
        assert(asked === 'rockyou', String(asked));
        vm.runInContext('store.wordlistPath = null', sandbox);
        sandbox.onWordlistDone('rockyou', true, '/d/wordlists/rockyou.txt');
        assert(vm.runInContext('store.wordlistPath', sandbox) === '/d/wordlists/rockyou.txt', 'not set as wordlist');
        assert(byId('wl-progress').classList.contains('hidden'), 'progress still shown');
    },
    // A found password keeps Start on screen for the next run.
    async result_keeps_start() {
        sandbox.showResult('password');
        assert(!byId('cracked-reveal').classList.contains('hidden'), 'reveal hidden');
        assert(!sandbox.document.querySelector('.actions').classList.contains('hidden'), 'Start hidden after a result');
        sandbox.setRunUI('running');
        assert(sandbox.document.querySelector('.actions').classList.contains('hidden'), 'Start shown while running');
    },
    // A run that tried everything and found nothing says so.
    async exhausted_run_shows_not_found() {
        vm.runInContext('isCracking = true', sandbox);
        sandbox.resetResults();
        await sandbox.onCrackDone('exhausted');
        assert(!byId('cracked-reveal').classList.contains('hidden'), 'no end card');
        assert(byId('result-label').textContent === 'No password found', byId('result-label').textContent);
        assert(byId('btn-copy-result').classList.contains('hidden'), 'Copy shown with no password');
        // With Skip or Limit set only that range was tried.
        byId('set-limit').value = '1000';
        vm.runInContext('isCracking = true', sandbox);
        sandbox.setRunUI('running');
        await sandbox.onCrackDone('exhausted');
        assert(/Skip \/ Limit range/.test(byId('cracked-password-display').textContent),
               byId('cracked-password-display').textContent);
        byId('set-limit').value = '';
        // A Stop is not "not found".
        vm.runInContext('isCracking = true', sandbox);
        sandbox.setRunUI('running');
        await sandbox.onCrackDone('stopped');
        assert(byId('cracked-reveal').classList.contains('hidden'), 'end card after a Stop');
        // hashcat's "finished" (everything cracked) with no rows is not "not found".
        vm.runInContext('isCracking = true', sandbox);
        sandbox.setRunUI('running');
        await sandbox.onCrackDone('finished');
        assert(byId('cracked-reveal').classList.contains('hidden'), 'end card for finished');
    },
    // A found password shows which hash it is.
    async result_shows_hash_caption() {
        sandbox.showResult('pw', false, { account: 'bob', hash: 'aa11' });
        assert(byId('result-caption').textContent === 'bob  ·  aa11', byId('result-caption').textContent);
        assert(byId('result-label').textContent === 'Password found', 'label');
    },
    // Load saved queue lists only the user's queues; delete takes two clicks.
    async saved_queue_menu() {
        let deleted = null;
        api.get_ladders = async () => ({ success: true, error: null, data: { ladders: [
            { name: 'Quick check', builtin: true, steps: [{}], problems: [] },
            { name: 'mine', builtin: false, steps: [{}, {}], problems: [] }] } });
        api.delete_ladder = async (n) => { deleted = n; return { success: true, error: null, data: {} }; };
        byId('ladder-menu').classList.add('hidden');
        await sandbox.toggleLadderMenu();
        const rows = byId('ladder-menu').children;
        assert(rows.length === 1, `${rows.length} rows`);
        const del = rows[0].children[1];
        await del.onclick();
        assert(deleted === null && del.textContent === 'Delete?', 'deleted on the first click');
        await del.onclick();
        assert(deleted === 'mine', String(deleted));
    },
    // Profiles stay off with John: they are hashcat queues.
    async profiles_disabled_for_john() {
        setupProfiles({ hps: 1e9, total_phrase: 'x' });
        vm.runInContext("effectiveEngine = () => 'jtr'", sandbox);
        await sandbox.refreshProfiles();
        assert(byId('profiles-grid').children[0]._useBtn.disabled, 'Use enabled with John');
    },
    // Potfile: filter narrows the rows and shows the count.
    async potfile_filter() {
        api.get_potfile = async () => ({ success: true, error: null, data: [
            { hash: 'aa', password: 'alpha' }, { hash: 'bb', password: 'beta' }] });
        await sandbox.refreshPotfile();
        assert(byId('potfile-count').textContent === '2', byId('potfile-count').textContent);
        byId('potfile-filter').value = 'bet';
        sandbox.renderPotfileRows();
        assert(byId('potfile-tbody').children.length === 1, `${byId('potfile-tbody').children.length} rows`);
        // While filtering the count says how many match, out of how many.
        assert(byId('potfile-count').textContent === '1 / 2', byId('potfile-count').textContent);
        byId('potfile-filter').value = 'zzz';
        sandbox.renderPotfileRows();
        assert(byId('potfile-count').textContent === '0 / 2', byId('potfile-count').textContent);
    },
    // Stop gives visible feedback even with the event log closed.
    async stop_shows_toast() {
        // The toast and status come before the backend answers.
        let answered = false;
        api.stop_crack = async () => { await frame(); answered = true; return { success: true, data: {}, error: null }; };
        api.is_running = async () => ({ success: true, data: null, error: null });
        const p = sandbox.stopCrack();
        assert(!answered && toasts.some(([m]) => /stopping/i.test(m)), `no early toast: ${JSON.stringify(toasts)}`);
        assert(byId('run-status').textContent === 'Stopping…', byId('run-status').textContent);
        await p;
        // A refused stop puts the status back.
        api.stop_crack = async () => ({ success: false, data: null, error: 'nope' });
        await sandbox.stopCrack();
        assert(byId('run-status').textContent === 'Running', byId('run-status').textContent);
        console.log('OK');
        process.exit(0);  // stopCrack leaves a watchdog interval running
    },
};

const name = process.argv[2];
if (!scenarios[name]) throw new Error(`unknown scenario ${name}`);
await scenarios[name]();
console.log('OK');
process.exit(0);   // a run's timers (elapsed clock, stop watchdog) would keep Node alive
