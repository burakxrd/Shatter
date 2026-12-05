// js/bridge.js — HashcatBridge: async wrapper over window.pywebview.api with one error path.
// Classic script: shares the page's global scope with the other js/ files
// (index.html loads them in order).

class HashcatBridge {
    /**
     * Central API call wrapper — handles the standard response envelope.
     * @returns {Promise<*>} The `data` field on success, or null on error.
     */
    async _call(method, ...args) {
        try {
            const res = await window.pywebview.api[method](...args);
            // Standard envelope: { success, data, error }
            if (res && typeof res.success !== 'undefined') {
                if (!res.success) {
                    if (res.error) showToast(res.error, 'error');
                    return null;
                }
                return res.data;
            }
            // Fallback for methods that don't return the envelope
            return res;
        } catch (e) {
            console.error(`API call failed: ${method}`, e);
            showToast(`API Error: ${e.message || e}`, 'error');
            return null;
        }
    }

    detectHash(val, usernames) { return this._call('detect_hash', val, usernames); }
    detectHashFile(path, usernames) { return this._call('detect_hash_file', path, usernames); }
    rememberMode(signature, mode) { return this._call('remember_mode', signature, mode); }
    extractHash() { return this._call('extract_hash'); }
    loadHashFile() { return this._call('load_hash_file'); }
    selectWordlist() { return this._call('select_wordlist'); }
    addRule() { return this._call('add_rule'); }
    startCrack(settings) { return this._call('start_crack', settings); }
    restoreCrack(session) { return this._call('restore_crack', session); }
    startQueue(settings, steps) { return this._call('start_queue', settings, steps); }
    getLadders(wordlist) { return this._call('get_ladders', wordlist); }
    saveLadder(name, steps, replace) { return this._call('save_ladder', name, steps, replace); }
    deleteLadder(name) { return this._call('delete_ladder', name); }
    estimateSteps(steps, mode, device, opts) { return this._call('estimate_steps', steps, mode, device, opts); }
    measureSpeed(mode, device, optimized) { return this._call('measure_speed', mode, device, optimized); }
    previewCommand(settings, steps) { return this._call('preview_command', settings, steps); }
    listSessions() { return this._call('list_sessions'); }
    deleteSession(name) { return this._call('delete_session', name); }
    stopCrack() { return this._call('stop_crack'); }
    pauseCrack() { return this._call('pause_crack'); }
    resumeCrack() { return this._call('resume_crack'); }
    checkpointCrack() { return this._call('checkpoint_crack'); }
    isRunning() { return this._call('is_running'); }
    getDevices() { return this._call('get_devices'); }
    runBenchmark(deviceId) { return this._call('run_benchmark', deviceId); }
    browseFolder() { return this._call('browse_folder'); }
    browseRestoreFile() { return this._call('browse_restore_file'); }
    getConfig() { return this._call('get_config'); }
    saveConfig(cfg) { return this._call('save_config', cfg); }
    setToolPaths(hc, jtr) { return this._call('set_tool_paths', hc, jtr); }
    getPotfile() { return this._call('get_potfile'); }
    clearPotfile() { return this._call('clear_potfile'); }
    checkFiles(paths) { return this._call('check_files', paths); }
    listWordlists() { return this._call('list_wordlists'); }
    toolInstallDirs() { return this._call('tool_install_dirs'); }
    downloadWordlist(id) { return this._call('download_wordlist', id); }
    cancelWordlistDownload() { return this._call('cancel_wordlist_download'); }
    deletePotfileEntry(hash, password) { return this._call('delete_potfile_entry', hash, password); }
    downloadHashcat() { return this._call('download_hashcat'); }
    downloadJtr() { return this._call('download_jtr'); }
    cancelDownload(tool) { return this._call('cancel_download', tool); }
    exportResults(fmt) { return this._call('export_results', fmt); }
    resultsText() { return this._call('results_text'); }
}

// ═══════════════════════════════════════════════
//  SettingsStore
// ═══════════════════════════════════════════════
