"""core/engine_base.py — Abstract base for all cracking engines.

Provides the lifecycle contract that every engine (Hashcat, JtR, …) must follow:

  - Lifecycle: stop / pause / resume / checkpoint
  - State:     is_running / is_paused
  - Cleanup:   context manager (__enter__ / __exit__) for guaranteed process kill
  - Events:    on_output / on_done callbacks registered via set_callbacks()

run_crack() is intentionally NOT in the base class — each engine
has engine-specific parameters (m_value, jtr_format, etc.).
"""

from abc import ABC, abstractmethod
from collections.abc import Callable


class BaseEngine(ABC):
    """Common minimum interface for all cracking engines.

    Usage as a context manager guarantees process cleanup::

        with HashcatEngine(...) as engine:
            engine.run_crack(...)
        # engine.stop() called automatically, even on crash
    """

    # ── Callback registration ──

    def __init__(self) -> None:
        super().__init__()
        self._on_output: Callable[[str], None] | None = None
        self._on_done: Callable[[], None] | None = None

    def set_callbacks(
        self,
        on_output: Callable[[str], None],
        on_done: Callable[[], None] | None = None,
    ) -> None:
        """Register callbacks that receive raw stdout lines during a run.

        Args:
            on_output: Called for every line of engine stdout (progress, cracked, etc.).
            on_done:   Called once when the engine finishes (success, error, or abort).
        """
        self._on_output = on_output
        self._on_done = on_done

    # ── Context manager for guaranteed cleanup ──

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Ensure the engine process is killed if the application crashes."""
        self.stop()
        return False  # don't suppress exceptions

    # ── Lifecycle (abstract) ──

    @abstractmethod
    def stop(self) -> None:
        """Safely stops the engine. If it doesn't respond, force-kills."""
        pass

    @abstractmethod
    def pause(self) -> bool:
        """Pauses the engine."""
        pass

    @abstractmethod
    def resume(self) -> bool:
        """Resumes the engine."""
        pass

    @abstractmethod
    def checkpoint(self) -> bool:
        """Asks the engine to save and stop; True if a process got the request."""
        return False

    @abstractmethod
    def check_potfile(self, hash_value: str, mode: str, settings: dict) -> str | None:
        """Check the engine's potfile for an already-cracked password.

        Args:
            hash_value: The target hash string.
            mode:       Hash mode (m_value for hashcat, jtr_format for JtR).
            settings:   Full settings dict (checked for disable_potfile, hash_file_path, etc.).

        Returns:
            The cracked password string if found, or None.
        """
        pass

    # ── State (abstract) ──

    @property
    @abstractmethod
    def is_running(self) -> bool:
        """Is the engine running?"""
        pass

    @property
    @abstractmethod
    def is_paused(self) -> bool:
        """Is the engine paused?"""
        pass
