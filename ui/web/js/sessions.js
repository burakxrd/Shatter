// js/sessions.js — Saved sessions view.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

// ── Sessions view ──

function sessionDate(saved) {
    return new Date(saved * 1000).toLocaleString(undefined,
        { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function sessionSummary(r) {
    const kind = r.kind === 'queue' ? `Queue · step ${r.step} of ${r.steps}` : 'Run';
    return [kind, r.mode ? `-m ${r.mode}` : null, r.attack].filter(Boolean).join(' · ');
}

function sessionDetails(r) {
    if (r.damaged) return `${r.problem} Delete it, or try it with Open file… if you know it is good.`;
    const parts = [];
    if (r.target) parts.push(r.target === 'pasted' ? 'pasted hashes' : r.target);
    if (r.hashes !== null && r.hashes !== undefined) parts.push(`${r.hashes} hash${r.hashes === 1 ? '' : 'es'}`);
    if (r.progress !== null && r.progress !== undefined) {
        parts.push(`${r.progress_approx ? '≈' : ''}${r.progress}% done`);
    }
    parts.push(`saved ${sessionDate(r.saved)}`);
    const text = parts.join(' · ');
    return r.problem ? `${text}. ${r.problem}` : text;
}

async function refreshSessions() {
    const res = await bridge.listSessions();
    const rows = res ? res.sessions : [];
    const list = document.getElementById('sessions-list');
    list.replaceChildren(...rows.map((r) => {
        const row = document.createElement('div');
        row.className = `session-row${r.damaged ? ' is-damaged' : ''}`;
        const info = document.createElement('div');
        info.className = 'session-info';
        const name = document.createElement('div');
        name.className = 'session-name mono';
        name.textContent = r.name;
        const summary = document.createElement('div');
        summary.className = 'session-summary';
        summary.textContent = r.damaged ? 'Damaged' : sessionSummary(r);
        const details = document.createElement('div');
        details.className = 'session-details';
        details.textContent = sessionDetails(r);
        info.append(name, summary, details);
        const actions = document.createElement('div');
        actions.className = 'session-actions';
        const resume = document.createElement('button');
        resume.className = 'btn btn-sm';
        resume.textContent = 'Resume';
        resume.disabled = r.damaged || isCracking;
        resume.onclick = () => resumeSession(r.path);
        const del = document.createElement('button');
        del.className = 'btn btn-sm btn-ghost';
        del.textContent = 'Delete';
        del.title = `Delete the checkpoint ${r.name} (found passwords are kept)`;
        if (r.deletable === false) {
            del.disabled = true;
            del.title = 'This file name is not one Shatter writes: delete it in the sessions folder.';
        }
        del.onclick = () => deleteSession(r.name, del);
        actions.append(resume, del);
        row.append(info, actions);
        return row;
    }));
    document.getElementById('sessions-empty').classList.toggle('hidden', rows.length > 0);
}

async function resumeSession(path) {
    if (isCracking || isBenchmarking) {
        showToast('A run is in progress: stop it first.', 'warning');
        return;
    }
    nav('dashboard');
    await startRestore(path);
}

/** Delete needs a second click within 4 seconds (no browser dialogs in pywebview). */
async function deleteSession(name, btn) {
    if (btn.dataset.confirm !== '1') {
        btn.dataset.confirm = '1';
        btn.textContent = 'Delete?';
        btn.classList.add('btn-danger');
        setTimeout(() => {
            if (btn.dataset.confirm !== '1') return;
            delete btn.dataset.confirm;
            btn.textContent = 'Delete';
            btn.classList.remove('btn-danger');
        }, 4000);
        return;
    }
    delete btn.dataset.confirm;
    btn.textContent = 'Delete';
    btn.classList.remove('btn-danger');
    if (await bridge.deleteSession(name) !== null) {
        showToast(`Deleted ${name}.`, 'info');
        await refreshSessions();
    }
}
