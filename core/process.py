import logging
import os
import signal
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
import psutil

log = logging.getLogger(__name__)

# hashcat's [c]heckpoint key quits at the next restore point; if none comes
# within this many seconds (a mask with a large amplifier), fall back to the
# signal, which keeps the position hashcat last wrote (about once a minute).
CHECKPOINT_KEY_GRACE_S = 20.0

_CREATE_SUSPENDED = 0x00000004


class _Job:
    """A Windows job object holding a run's process and everything it starts.

    John's Windows build is a launcher: john.exe starts a process that starts
    the CPU build (john-avx2-omp.exe) and exits, so the worker's parent is
    gone and no process tree leads to it. A job keeps every descendant, and
    with KILL_ON_JOB_CLOSE they also end when Shatter does."""

    _KILL_ON_JOB_CLOSE = 0x2000
    _EXTENDED_LIMIT_INFORMATION = 9
    _BASIC_PROCESS_ID_LIST = 3

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        class _Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class _Extended(ctypes.Structure):
            _fields_ = [("Basic", _Basic),
                        ("IoInfo", ctypes.c_uint64 * 6),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        self._ctypes = ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
        k32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
        k32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        k32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
        k32.QueryInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                  wintypes.DWORD, ctypes.c_void_p)
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        self._k32 = k32
        # Pause and Stop use the job from other threads while the run's own
        # thread closes it: a closed (NULL) handle would mean "the calling
        # process's job", that is Shatter's own launcher job.
        self._lock = threading.Lock()
        self._handle = k32.CreateJobObjectW(None, None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        info = _Extended()
        info.Basic.LimitFlags = self._KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(self._handle, self._EXTENDED_LIMIT_INFORMATION,
                                           ctypes.byref(info), ctypes.sizeof(info)):
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

    def assign(self, proc: subprocess.Popen) -> None:
        if not self._k32.AssignProcessToJobObject(self._handle, int(proc._handle)):  # type: ignore[attr-defined]
            raise self._ctypes.WinError(self._ctypes.get_last_error())

    def pids(self) -> list[int]:
        ctypes = self._ctypes
        n = 1024

        class _List(ctypes.Structure):
            _fields_ = [("Assigned", ctypes.c_uint32), ("InList", ctypes.c_uint32),
                        ("Ids", ctypes.c_size_t * n)]
        buf = _List()
        with self._lock:
            if not self._handle or not self._k32.QueryInformationJobObject(
                    self._handle, self._BASIC_PROCESS_ID_LIST,
                    ctypes.byref(buf), ctypes.sizeof(buf), None):
                return []
        return [int(buf.Ids[i]) for i in range(buf.InList)]

    def terminate(self) -> None:
        with self._lock:
            if self._handle:
                self._k32.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        """Close the job; with KILL_ON_JOB_CLOSE this ends what is left in it."""
        with self._lock:
            if self._handle:
                self._k32.CloseHandle(self._handle)
                self._handle = None


def _start_in_job(proc: subprocess.Popen, job: "_Job | None") -> None:
    """Put a process created suspended into its job, then let it run."""
    if job is not None:
        try:
            job.assign(proc)
        except OSError as e:
            log.warning("Could not put the process in a job (%s); Stop may miss its children.", e)
    psutil.Process(proc.pid).resume()


def _tree_pids(proc: subprocess.Popen, job: "_Job | None" = None) -> list[int]:
    """The process and every process it started, parent first: the job's
    members on Windows, else the process tree."""
    if job is not None:
        pids = job.pids()
        if pids:
            return [proc.pid] + [p for p in pids if p != proc.pid]
    try:
        parent = psutil.Process(proc.pid)
        return [proc.pid] + [c.pid for c in parent.children(recursive=True)]
    except psutil.Error:
        return []


def _suspend_tree(proc: subprocess.Popen, job: "_Job | None" = None) -> None:
    pids = _tree_pids(proc, job)
    if not pids:
        raise psutil.NoSuchProcess(proc.pid)
    done: list[int] = []
    try:
        for pid in pids:
            try:
                psutil.Process(pid).suspend()
                done.append(pid)
            except psutil.NoSuchProcess:
                pass
    except psutil.Error:
        # Pause reports failure: leave nothing half paused.
        for pid in reversed(done):
            try:
                psutil.Process(pid).resume()
            except psutil.Error:
                pass
        raise


def _resume_tree(proc: subprocess.Popen, job: "_Job | None" = None) -> None:
    for pid in reversed(_tree_pids(proc, job)):
        try:
            psutil.Process(pid).resume()
        except psutil.NoSuchProcess:
            pass


def _kill_tree(proc: subprocess.Popen, job: "_Job | None" = None) -> None:
    """Kill proc and the processes it started. Without a job the children
    are listed before the parent dies: afterwards it no longer leads to them."""
    if job is not None:
        job.terminate()
    children = _tree_pids(proc)[1:]
    try:
        proc.kill()
    except OSError:
        pass
    for pid in children:
        try:
            psutil.Process(pid).kill()
        except psutil.NoSuchProcess:
            pass


class ManagedProcess:
    """
    Manages a subprocess lifecycle (start, pause, resume, checkpoint, kill).
    Generic enough to run Hashcat, John the Ripper, or any other binary.
    """
    def __init__(self):
        self._active_proc: subprocess.Popen | None = None
        self._paused: bool = False
        self._proc_lock = threading.Lock()
        # Set by stop(); a process spawned while it is set is killed at once,
        # so a Stop pressed during "Starting..." is not lost.
        self._stop_requested: bool = False
        # Set by checkpoint(), so the caller can tell Save & exit from a
        # failure or exhaustion by the exit code alone.
        self._checkpoint_requested: bool = False
        # POSIX: the pty master behind the process's stdin, when it was
        # started with key_input=True (hashcat reads its keys from a tty only).
        self._key_fd: int | None = None
        self._on_output: Callable[[str], None] | None = None
        # True from the [c] key until the process exits: hashcat is waiting
        # for its next restore point to save and quit.
        self._key_pending: bool = False
        # Windows: the job of the stored process (see _Job).
        self._job: _Job | None = None

    def arm(self) -> None:
        """Clear an earlier stop or checkpoint request before a new run starts."""
        with self._proc_lock:
            self._stop_requested = False
            self._checkpoint_requested = False
            self._key_pending = False

    @property
    def checkpoint_requested(self) -> bool:
        """True once checkpoint() was called and before the next arm()."""
        with self._proc_lock:
            return self._checkpoint_requested

    @property
    def stop_requested(self) -> bool:
        """True once stop() was called and before the next arm()."""
        with self._proc_lock:
            return self._stop_requested

    @property
    def checkpoint_by_key(self) -> bool:
        """True when Save & exit presses hashcat's [c] key (a key pty, POSIX);
        False when it can only send the signal (Windows, unnamed runs)."""
        with self._proc_lock:
            return self._key_fd is not None

    def _current_proc(self) -> subprocess.Popen | None:
        with self._proc_lock:
            return self._active_proc

    def stream_process(
        self,
        cmd: list[str],
        cwd: str | Path,
        on_output: Callable[[str], None],
        on_done: Callable[[], None],
        *,
        creation_flags: int = 0,
        store_proc: bool = False,
        key_input: bool = False,
    ) -> int:
        """Run a subprocess and stream its stdout line-by-line.

        key_input (POSIX): give the process a pseudo-terminal as stdin, so
        checkpoint() can press hashcat's [c]heckpoint key. hashcat ignores
        keys from a pipe.

        on_done is called exactly once, whatever happens.
        """
        stored = False
        key_fd = slave_fd = None
        job: _Job | None = None
        try:
            if key_input and os.name == "posix":
                import pty
                key_fd, slave_fd = pty.openpty()
                kwargs_stdin = {"stdin": slave_fd}
            else:
                kwargs_stdin = {"stdin": subprocess.DEVNULL} if key_input else {}
            # On Windows: hide the console window via STARTUPINFO instead of
            # CREATE_NO_WINDOW.  CREATE_NO_WINDOW detaches the process from any
            # console, which prevents hashcat's SetConsoleCtrlHandler from
            # receiving CTRL_BREAK_EVENT (used for graceful checkpoint quit).
            # SW_HIDE keeps the console alive (so the handler works) while
            # still not showing a visible window to the user.
            kwargs: dict = {}
            if sys.platform == "win32":
                si = subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                si.wShowWindow = 0  # SW_HIDE
                kwargs["startupinfo"] = si

            if sys.platform == "win32":
                try:
                    job = _Job()
                except OSError as e:
                    log.warning("No job object (%s); Stop may miss the engine's children.", e)
                # Created suspended, so nothing it starts escapes the job.
                creation_flags |= _CREATE_SUSPENDED

            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                errors="replace",
                creationflags=creation_flags,
                **kwargs_stdin,
                **kwargs,
            )
            if sys.platform == "win32":
                _start_in_job(proc, job)
            if slave_fd is not None:
                os.close(slave_fd)   # the child holds its own copy
                slave_fd = None

            if store_proc:
                with self._proc_lock:
                    if self._active_proc is not None and self._active_proc.poll() is None:
                        proc.kill()
                        proc.wait()
                        on_output("[!] Another process is already running.\n")
                        return -1
                    self._active_proc = proc
                    self._job = job
                    self._paused = False
                    self._key_fd = key_fd
                    self._on_output = on_output
                    stored = True
                    if self._stop_requested:
                        _kill_tree(proc, job)
                        log.info("Stop was requested before the process started; killed.")

            for line in proc.stdout:  # type: ignore[union-attr]
                on_output(line)

            proc.wait()
            return proc.returncode

        except FileNotFoundError:
            on_output(f"[!] Executable not found: {cmd[0]}\n")
            return -1
        except Exception as e:
            on_output(f"[!] Process error: {e}\n")
            return -1
        finally:
            # Closed under the lock checkpoint() writes under, so a key press
            # never lands on a closed (or reused) descriptor.
            with self._proc_lock:
                if stored:
                    self._active_proc = None
                    self._job = None
                    self._paused = False
                    self._key_fd = None
                    self._on_output = None
                    self._key_pending = False
                if job is not None:
                    job.close()
                for fd in (slave_fd, key_fd):
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
            try:
                on_done()
            except Exception as e:
                log.error("on_done callback raised an exception: %s", e)

    @staticmethod
    def run_quiet(cmd: list[str], cwd: str | Path, timeout: int = 15) -> subprocess.CompletedProcess:
        """Run a subprocess quietly and return the result. No streaming."""
        kwargs: dict = {}
        if sys.platform == "win32":
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0  # SW_HIDE
            kwargs["startupinfo"] = si
        return subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",   # not the Windows ANSI code page
            timeout=timeout,
            errors="replace",
            **kwargs,
        )

    def stop(self) -> None:
        """Kill the active process immediately (or as soon as it starts).

        While a Save & exit is waiting for hashcat's restore point, Stop
        sends the checkpoint signal at once instead: the run ends now and
        keeps the position hashcat last wrote, rather than losing it.
        """
        with self._proc_lock:
            proc = self._active_proc
            job = self._job
            pending = self._key_pending and proc is not None and proc.poll() is None
            if not pending:
                self._stop_requested = True
        if pending:
            log.info("Stop during Save & exit: ending with the checkpoint signal.")
            self._signal_checkpoint(proc)
            return
        if proc is None:
            return
        if proc.poll() is not None:
            if job is not None:
                job.terminate()   # the engine is gone, a child of it may not be
            return
        try:
            if self._paused:
                _resume_tree(proc, job)
                self._paused = False
            _kill_tree(proc, job)
            log.info("Process killed.")
        except Exception as e:
            log.warning("Failed to stop process: %s", e)

    def pause(self) -> bool:
        """Suspend the process. Returns True if paused successfully."""
        proc = self._current_proc()
        if proc is None or proc.poll() is not None or self._paused:
            return False
        try:
            _suspend_tree(proc, self._job)
            self._paused = True
            log.info("Process paused.")
            return True
        except Exception as e:
            log.warning("Failed to pause process: %s", e)
            return False

    def resume(self) -> bool:
        """Resume a paused process. Returns True if resumed successfully."""
        proc = self._current_proc()
        if proc is None or proc.poll() is not None or not self._paused:
            return False
        try:
            _resume_tree(proc, self._job)
            self._paused = False
            log.info("Process resumed.")
            return True
        except Exception as e:
            log.warning("Failed to resume process: %s", e)
            return False

    def checkpoint(self) -> bool:
        """Ask the process to save its state and quit (Save & exit).

        With a key pty (POSIX, key_input=True) this presses hashcat's
        [c]heckpoint key: hashcat saves its exact position at the next
        restore point and quits. If it is still running after
        CHECKPOINT_KEY_GRACE_S, or without a key pty, a signal is sent
        (SIGINT, or CTRL_BREAK on Windows), which keeps the position hashcat
        last wrote on its own. A second call does nothing: the key toggles,
        so pressing it twice would cancel the checkpoint.
        """
        proc = self._current_proc()
        if proc is None or proc.poll() is not None:
            return False   # nothing running yet (or any more) to save
        self._resume_if_paused(proc)
        with self._proc_lock:
            if self._key_pending:
                return True   # the key toggles: a second press would cancel it
            self._checkpoint_requested = True
            if self._key_fd is not None and self._active_proc is proc:
                try:
                    os.write(self._key_fd, b"c")
                    self._key_pending = True
                except OSError as e:
                    log.warning("Checkpoint key failed (%s); using the signal.", e)
        if self._key_pending:
            log.info("Checkpoint key sent; hashcat quits at its next restore point.")
            threading.Thread(target=self._checkpoint_fallback, args=(proc,),
                             daemon=True).start()
            return True
        # Without a key pty (Windows, unnamed runs): the signal, sent again on
        # every press in case an earlier one was missed.
        self._signal_checkpoint(proc)
        return True

    def _resume_if_paused(self, proc: subprocess.Popen) -> None:
        if self._paused:
            try:
                _resume_tree(proc, self._job)
            except Exception as e:
                log.warning("Failed to resume before checkpoint: %s", e)
            self._paused = False

    def _signal_checkpoint(self, proc: subprocess.Popen) -> None:
        self._resume_if_paused(proc)   # a stopped process would hold the signal
        try:
            self._send_checkpoint_signal(proc)
        except Exception as e:
            log.warning("Failed to checkpoint process: %s", e)
            try:
                _kill_tree(proc, self._job)
            except Exception:
                pass

    def _checkpoint_fallback(self, proc: subprocess.Popen) -> None:
        """After the key, wait for hashcat's restore point; then the signal."""
        try:
            proc.wait(timeout=CHECKPOINT_KEY_GRACE_S)
            return
        except subprocess.TimeoutExpired:
            pass
        if self._current_proc() is not proc or proc.poll() is not None:
            return
        out = self._on_output
        if out:
            out(f"[*] hashcat reached no restore point within {CHECKPOINT_KEY_GRACE_S:.0f} s; "
                "ending it with the signal. It keeps the position it last wrote, if any.\n")
        self._signal_checkpoint(proc)

    @staticmethod
    def _send_checkpoint_signal(proc: subprocess.Popen) -> None:
        if sys.platform == "win32":
            # os.kill with CTRL_BREAK_EVENT works reliably with
            # CREATE_NEW_PROCESS_GROUP even when CREATE_NO_WINDOW is set,
            # unlike GenerateConsoleCtrlEvent which needs a console.
            os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
        else:
            proc.send_signal(signal.SIGINT)
        log.info("Checkpoint signal sent.")

    @property
    def is_running(self) -> bool:
        """True while this object's own process is alive."""
        proc = self._current_proc()
        return proc is not None and proc.poll() is None

    @property
    def is_paused(self) -> bool:
        """Check if the active process is paused."""
        return self._paused
