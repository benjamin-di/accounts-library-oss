"""In-memory interactive fetch job tracking and typed relay handle composition."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime
from typing import Any

log = logging.getLogger(__name__)

TERMINAL_JOB_STATES = frozenset({"completed", "failed", "cancelled", "timeout", "error", "done", "succeeded"})


class FetchJobManager:
    """Thread-safe in-memory store for interactive laptop/android fetch jobs with terminal-first eviction."""

    def __init__(self, *, max_jobs: int = 20) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._max_jobs = max(1, int(max_jobs))

    def put(self, job_id: str, job: dict[str, Any]) -> None:
        with self._lock:
            self._jobs[job_id] = dict(job)
            self._evict_locked()

    def _evict_locked(self) -> None:
        if len(self._jobs) <= self._max_jobs:
            return
        overflow = len(self._jobs) - self._max_jobs
        # Prefer evicting oldest terminal jobs before touching any active/running job.
        terminal_keys = sorted(
            (k for k, v in self._jobs.items() if str(v.get("state") or "").lower() in TERMINAL_JOB_STATES),
            key=lambda k: str(self._jobs[k].get("started_at") or ""),
        )
        for old_k in terminal_keys[:overflow]:
            self._jobs.pop(old_k, None)
            overflow -= 1
        if overflow > 0:
            remaining = sorted(
                self._jobs,
                key=lambda k: str(self._jobs[k].get("started_at") or ""),
            )
            for old_k in remaining[:overflow]:
                self._jobs.pop(old_k, None)

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._jobs.get(job_id)
            return dict(row) if row is not None else None

    def list_for_owner(self, owner: str) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._jobs.values() if v.get("owner") == owner]

    def has_active_for_runner(self, owner: str, runner_id: str) -> bool:
        with self._lock:
            return any(
                v.get("owner") == owner
                and v.get("runner") == runner_id
                and str(v.get("state") or "").lower() not in TERMINAL_JOB_STATES
                for v in self._jobs.values()
            )

    def update(self, job_id: str, **fields: Any) -> dict[str, Any] | None:
        with self._lock:
            row = self._jobs.get(job_id)
            if row is None:
                return None
            row.update(fields)
            return dict(row)

    def mark_cancelled(self, job_id: str, *, note: str) -> tuple[dict[str, Any] | None, bool]:
        """Mark a job cancelled, returning ``(snapshot, newly_completed)``."""
        with self._lock:
            row = self._jobs.get(job_id)
            if row is None:
                return None, False
            row["state"] = "cancelled"
            row["status_note"] = note
            row["finished_at"] = datetime.now(UTC).isoformat(timespec="seconds")
            newly_completed = not bool(row.get("_completion_applied"))
            if newly_completed:
                row["_completion_applied"] = True
            return dict(row), newly_completed

    @property
    def lock(self) -> threading.Lock:
        return self._lock

    @property
    def raw_jobs(self) -> dict[str, dict[str, Any]]:
        return self._jobs


class RelayHandle:
    """Typed composition wrapper around a ``signin_window.relay.Relay`` and its companion state."""

    def __init__(
        self,
        relay: Any,
        *,
        capabilities_cache: Any = None,
        state_lock: threading.Lock | None = None,
        requested_accounts: dict[str, tuple[str, float]] | None = None,
        completed_receipts: dict[str, tuple[dict[str, Any], float]] | None = None,
        link_meta: dict[str, tuple[dict[str, Any], float]] | None = None,
        recovery_callback: Callable[[], Awaitable[int]] | None = None,
        recovery_poll_interval: float = 3.0,
        recovery_max_wait: float = 900.0,
    ) -> None:
        self.relay = relay
        self.capabilities_cache = capabilities_cache
        self.state_lock = state_lock or threading.Lock()
        self.requested_accounts: dict[str, tuple[str, float]] = (
            requested_accounts if requested_accounts is not None else {}
        )
        self.completed_receipts: dict[str, tuple[dict[str, Any], float]] = (
            completed_receipts if completed_receipts is not None else {}
        )
        self.link_meta: dict[str, tuple[dict[str, Any], float]] = (
            link_meta if link_meta is not None else {}
        )
        self._recovery_callback = recovery_callback
        self._recovery_poll_interval = max(0.05, float(recovery_poll_interval))
        self._recovery_max_wait = max(1.0, float(recovery_max_wait))

    async def recover_pending_windows_once(self) -> int:
        """Run one pass of orphaned VNC window recovery; returns count of still-pending windows."""
        if self._recovery_callback is None:
            return 0
        return int(await self._recovery_callback())

    @asynccontextmanager
    async def lifespan(self):
        async with AsyncExitStack() as stack:
            if hasattr(self.relay, "lifespan"):
                await stack.enter_async_context(self.relay.lifespan())
            recovery_task: asyncio.Task[None] | None = None
            if self._recovery_callback is not None:
                async def _recovery_loop() -> None:
                    deadline = time.monotonic() + self._recovery_max_wait
                    while True:
                        try:
                            remaining = await self.recover_pending_windows_once()
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            log.warning("pending vnc window recovery pass failed: %s", exc)
                            remaining = 1
                        if remaining <= 0 or time.monotonic() >= deadline:
                            return
                        await asyncio.sleep(self._recovery_poll_interval)

                recovery_task = asyncio.create_task(_recovery_loop(), name="accounts-library-vnc-recovery")
            try:
                yield
            finally:
                if recovery_task is not None and not recovery_task.done():
                    recovery_task.cancel()
                    try:
                        await recovery_task
                    except asyncio.CancelledError:
                        pass

    def record_receipt(self, link_id: str, payload: dict[str, Any], *, ttl_seconds: float = 3600.0) -> None:
        if not link_id:
            return
        now_mono = time.monotonic()
        with self.state_lock:
            for old_k, (_old_r, ts) in list(self.completed_receipts.items()):
                if (now_mono - ts) > ttl_seconds:
                    self.completed_receipts.pop(old_k, None)
            self.completed_receipts[link_id] = (
                {**payload, "finished_at": datetime.now(UTC).isoformat(timespec="seconds")},
                now_mono,
            )

    def __getattr__(self, name: str) -> Any:
        return getattr(self.relay, name)
