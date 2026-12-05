// js/profiles.js — Attack profiles and time estimates.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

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
    // The note above the cards says to measure; no need to say it four times.
    if (est.hps === null || est.hps === undefined) return '—';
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
        card.dataset.profile = l.name;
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
        // Profiles are hashcat queues: with John they would load and then
        // be refused at Start.
        const needsHashcat = effectiveEngine() !== 'hashcat';
        use.disabled = queue.running || needsHashcat;
        if (needsHashcat) use.title = 'Profiles run with hashcat: set the engine to Hashcat';
        use.onclick = () => useProfile(l.name);
        card._useBtn = use;
        card.append(name, desc, time, use);
        cards.push(card);
    }
    document.getElementById('profiles-grid').replaceChildren(...cards);
    markActiveProfile();
    renderProfilesNote(mode, info);
}

/** The profile whose steps the queue holds, unchanged, shows as Selected. */
function markActiveProfile() {
    const key = JSON.stringify(queue.steps);
    const active = queue.steps.length
        ? laddersCache.find((l) => l.builtin && JSON.stringify(l.steps) === key) : null;
    for (const card of document.getElementById('profiles-grid').children) {
        const on = !!active && card.dataset.profile === active.name;
        card.classList.toggle('is-active', on);
        const btn = card._useBtn;
        if (btn) {
            btn.textContent = on ? 'Selected' : 'Use';
            if (!btn.disabled) {
                btn.title = on ? 'Selected: press again to go back to a single attack'
                               : `Load ${card.dataset.profile} into the queue`;
            }
            btn.setAttribute('aria-pressed', String(on));
        }
    }
}

// Common hashcat modes without a salt: a list of these costs no more per
// hash, so the note about salted lists stays off for them.
const UNSALTED_MODES = new Set(['0', '100', '300', '600', '900', '1000', '1300', '1400', '1700',
    '3000', '5100', '6000', '6900', '10800', '17300', '17400', '17500', '17600', '17700',
    '17800', '17900', '18000', '31000']);

function renderProfilesNote(mode, info) {
    const note = document.getElementById('profiles-note');
    const btn = document.getElementById('btn-measure-speed');
    const hps = info && info.hps;
    let text;
    if (!mode) {
        text = effectiveEngine() === 'hashcat'
            ? 'Set the hash mode to see how long each profile takes.'
            : 'Profiles run with hashcat: set the engine to Hashcat and enter the mode (-m) to use them.';
    } else if (info && info.limited) {
        text = 'Times are not shown while Skip or Limit is set: each step stops early.';
    } else if (hps) {
        text = `Speed for mode ${mode} on this device: ${formatSpeed(hps)}.`;
        if (info.approx) text += ' Measured with optimized kernels (-O); runs without -O are slower.';
    } else {
        text = `Times need this device's speed for mode ${mode}.`;
    }
    const s = store.getSettingsObject();
    if (mode && !UNSALTED_MODES.has(String(mode)) && (s.hash_file_path || /\n\s*\S/.test(s.hash))) {
        text += ' Hash lists with salts take longer with every hash.';
    }
    note.textContent = text;
    btn.classList.toggle('hidden', !mode);
    if (!measuringSpeed) {
        btn.textContent = !hps ? 'Measure speed' : info.approx ? 'Measure without -O' : 'Measure again';
    }
}

/** Use loads the profile into the queue (the card then reads Selected);
 *  pressing Selected again empties the queue, back to a single attack. */
async function useProfile(name) {
    if (queue.running) return;
    const card = [...document.getElementById('profiles-grid').children]
        .find((c) => c.dataset.profile === name);
    if (card && card.classList.contains('is-active')) {
        clearQueue();
        return;
    }
    await loadLadder(name, { quiet: true });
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
