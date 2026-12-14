// js/command.js — Command preview panel.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

// ── Command preview ──

let _commandSeq = 0;
let commandExplainOpen = false;
let commandTexts = [];

/** Ask the backend for the command(s) Start would run, and show them. */
async function refreshCommand() {
    if (store.commandHidden) return;
    const seq = ++_commandSeq;
    const steps = queue.steps.length ? queue.steps : null;
    const res = await bridge.previewCommand(store.getSettingsObject(), steps);
    if (seq !== _commandSeq || !res) return;
    renderCommand(res);
}

function renderCommand(res) {
    const list = document.getElementById('command-list');
    const blocks = res.commands.map((c) => {
        const block = document.createElement('div');
        block.className = 'command-block';
        const label = document.createElement('div');
        label.className = 'command-label';
        label.textContent = c.label || '';
        label.classList.toggle('hidden', !c.label);
        const code = document.createElement('code');
        code.className = 'command-text mono';
        if (c.tokens && c.tokens.length) {
            // Flags and their values stand out; long paths step back.
            const spans = [];
            c.tokens.forEach((tok, i) => {
                if (i) spans.push(document.createTextNode(' '));
                const span = document.createElement('span');
                span.className = `tok-${tok.k}`;
                span.textContent = tok.t;
                spans.push(span);
            });
            code.replaceChildren(...spans);
        } else {
            code.textContent = c.text;
        }
        const explain = document.createElement('dl');
        explain.className = 'command-explain';
        explain.classList.toggle('hidden', !commandExplainOpen);
        explain.replaceChildren(...c.parts.map((p) => {
            const row = document.createElement('div');
            row.className = 'command-part';
            const dt = document.createElement('dt');
            dt.className = 'mono';
            dt.textContent = p.text;
            const dd = document.createElement('dd');
            dd.textContent = p.help;
            row.append(dt, dd);
            return row;
        }));
        block.append(label, code, explain);
        return block;
    });
    list.replaceChildren(...blocks);
    commandTexts = res.commands.map((c) => c.text);
    const err = document.getElementById('command-error');
    err.textContent = res.error || '';
    err.classList.toggle('hidden', !res.error);
    document.getElementById('command-notes').textContent = (res.notes || []).join(' ');
    document.getElementById('btn-copy-command').disabled = commandTexts.length === 0;
    document.getElementById('btn-explain-command').disabled = commandTexts.length === 0;
}

async function copyCommand() {
    // The panel refreshes shortly after a change: ask for the command of the
    // form as it is now, so Copy never gives the previous one.
    const seq = ++_commandSeq;
    const steps = queue.steps.length ? queue.steps : null;
    const res = await bridge.previewCommand(store.getSettingsObject(), steps);
    if (res && seq === _commandSeq) renderCommand(res);
    const texts = res ? res.commands.map((c) => c.text) : commandTexts;
    if (!texts.length) return;
    await copyText(texts.join('\n'));
    showToast(texts.length > 1 ? 'Commands copied.' : 'Command copied.', 'success');
}

function toggleCommandExplain() {
    commandExplainOpen = !commandExplainOpen;
    document.getElementById('btn-explain-command').setAttribute('aria-pressed', String(commandExplainOpen));
    for (const b of document.getElementById('command-list').children) {
        b.children[2].classList.toggle('hidden', !commandExplainOpen);
    }
}

function applyCommandHidden() {
    const hidden = !!store.commandHidden;
    document.getElementById('command-body').classList.toggle('hidden', hidden);
    const btn = document.getElementById('btn-command-toggle');
    btn.textContent = hidden ? 'Show' : 'Hide';
    btn.setAttribute('aria-expanded', String(!hidden));
    document.getElementById('btn-copy-command').classList.toggle('hidden', hidden);
    document.getElementById('btn-explain-command').classList.toggle('hidden', hidden);
}

function toggleCommandPanel() {
    store.commandHidden = !store.commandHidden;
    applyCommandHidden();
    if (!store.commandHidden) refreshCommand();
    store.save();
}
