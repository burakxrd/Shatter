// js/run.js — Running: start, restore, stop, pause, checkpoint, benchmark; end of a run.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

function dismissReveal() {
    setRunUI('idle');
}

window.onCrackDone = async function (outcome) {
    const took = formatElapsed(elapsedNow());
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
        showResult(r.password, r.empty, r);
        return;
    }
    // A run that tried everything and found nothing says so: for a learner
    // it is the most common ending, and silence reads as a crash.
    if (!results.rows.length && outcome === 'exhausted') {
        // Skip or Limit cut the keyspace: only that part was tried.
        const s = store.getSettingsObject();
        showNotFound(took, !!(s.skip || s.limit) && effectiveEngine() === 'hashcat');
        return;
    }
    setRunUI('idle');
    if (results.rows.length) {
        const clean = outcome === 'exhausted' || outcome === 'finished';
        showToast(clean ? `${results.cracked} of ${results.total} cracked.`
                        : `${results.cracked} of ${results.total} cracked before the run ended.`,
                  clean ? 'success' : 'info');
        document.getElementById('results-panel').scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
    }
};

/** From the not-found card to the profiles, which try more. */
function showProfiles() {
    dismissReveal();
    if (store.profilesHidden) toggleProfiles();
    document.getElementById('profiles-panel').scrollIntoView?.({ block: 'start', behavior: 'smooth' });
}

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
    // A suspended hashcat prints no status: don't leave its last speed up.
    // The first status line after Resume brings the real value back.
    if (paused) {
        document.getElementById('run-speed').textContent = '0 H/s';
        document.getElementById('log-speed').textContent = '0 H/s';
    }
    setElapsedPaused(paused);
}

async function startCrack() {
    const engine = effectiveEngine();
    const missing = missingToolReason()
        || (engine === 'hashcat' && !hcAvailable() ? 'Hashcat is not set up. Pick its folder in Settings.' : '')
        || (engine === 'jtr' && !jtrAvailable() ? 'John the Ripper is not set up. Pick its folder in Settings.' : '');
    if (missing) {
        showToast(missing, 'warning', 6000);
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

async function stopCrack() {
    // Say so at once: the backend's answer can wait behind a busy event
    // stream (and a pending Start), and hashcat may take a moment to exit.
    document.getElementById('run-status').textContent = 'Stopping…';
    showToast('Stopping cracking…', 'info');
    try {
        if (pendingStart) await pendingStart;
        if (await bridge.stopCrack() === null) {
            // Refused (its error toast says why): nothing is stopping.
            setPausedUI(document.getElementById('btn-pause').classList.contains('is-active'));
            return;
        }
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
    const res = await bridge.checkpointCrack();
    // hashcat may take a moment to reach a restore point; say it is saving.
    if (res && res.requested) document.getElementById('run-status').textContent = 'Saving…';
    // Refused (no session name, or hashcat not started yet): say why, also
    // with the event log closed.
    else if (res && res.reason) showToast(res.reason, 'warning', 7000);
}

let isBenchmarking = false;

async function runBenchmark() {
    if (isCracking || isBenchmarking) return;
    const device = document.getElementById('device-select').value;
    const btn = document.getElementById('btn-speedtest');

    isBenchmarking = true;
    terminal.open();
    // Unlike a crack, a speed test keeps the event log; its final "Stopped"
    // must still count when the previous run also ended "Stopped".
    terminal.resetStatus();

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

// ── Keyboard ──
// Ctrl+Enter (Cmd+Enter) starts from anywhere on the Crack view; Escape
// closes the event log when no dialog has it.
document.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
        if (isCracking || isBenchmarking || _closeConfirm) return;
        if (document.getElementById('view-dashboard').classList.contains('hidden')) return;
        e.preventDefault();
        startCrack();
    } else if (e.key === 'Escape' && !_closeConfirm
               && document.getElementById('logs-panel').classList.contains('open')) {
        toggleLogs();
    }
});
