"""Stage-aware dynamic ETA estimator for NetProbe Quick and Full scans."""

from __future__ import annotations

import math
import time
from typing import Dict, Optional

SCAN_STAGES = ("lan", "wan", "ixp", "performance", "estimations", "apply")
_TERMINAL_STATES = frozenset(("done", "failed", "skipped"))

# Conservative cold-start stage priors (seconds) grounded in probe timeouts and structure.
DEFAULT_QUICK_PRIORS: Dict[str, float] = {
    "lan": 1.5,
    "wan": 2.5,
    "performance": 3.5,
    "ixp": 10.0,
    "estimations": 0.5,
    "apply": 0.2,
}

DEFAULT_FULL_PRIORS: Dict[str, float] = {
    "lan": 2.5,
    "wan": 3.5,
    "ixp": 8.0,
    "performance": 24.0,
    "estimations": 1.5,
    "apply": 0.3,
}

MIN_ACTIVE_REMAINING_S = 0.5
CALC_HOLD_MAX_S = 2.0
CALC_MIN_SUB_PCT = 10
EXTRAP_MIN_SUB_PCT = 15
EXTRAP_MIN_ELAPSED_S = 0.5
OVERRUN_ELAPSED_FACTOR = 0.25


class _StageState:
    __slots__ = ("status", "start_t", "end_t", "sub_pct")

    def __init__(self) -> None:
        self.status: str = "pending"
        self.start_t: Optional[float] = None
        self.end_t: Optional[float] = None
        self.sub_pct: Optional[int] = None


class ScanEtaEstimator:
    """Estimate remaining seconds until the scan report is visible in the TUI.

    Models the actual execution dependencies of each mode:
    - Quick Scan: lan -> max(wan, performance) -> ixp -> estimations -> apply
    - Full Scan:  lan -> wan -> ixp -> performance -> estimations -> apply
      (capped by ``deadline_s - elapsed`` when a deadline is active)

    All timestamps must come from a monotonic clock (``time.monotonic()``).
    """

    def __init__(
        self,
        *,
        quick: bool,
        started_monotonic: Optional[float] = None,
        deadline_s: Optional[float] = None,
        priors: Optional[Dict[str, float]] = None,
    ) -> None:
        self.quick = bool(quick)
        self.started_monotonic = (
            time.monotonic() if started_monotonic is None else float(started_monotonic)
        )
        self.deadline_s = float(deadline_s) if deadline_s is not None else None
        base_priors = DEFAULT_QUICK_PRIORS if self.quick else DEFAULT_FULL_PRIORS
        self.priors: Dict[str, float] = {k: float(v) for k, v in base_priors.items()}
        if priors:
            for key, value in priors.items():
                if key in self.priors and value >= 0.0:
                    self.priors[key] = float(value)

        self.stages: Dict[str, _StageState] = {key: _StageState() for key in SCAN_STAGES}
        self._last_pct: int = 0
        self._last_display: Optional[int] = None
        self._saw_stage_event: bool = False

    def elapsed_s(self, now: Optional[float] = None) -> float:
        current = time.monotonic() if now is None else float(now)
        return max(0.0, current - self.started_monotonic)

    def on_stage_event(
        self,
        event: str,
        stage_key: str,
        sub_pct: Optional[int] = None,
        now: Optional[float] = None,
    ) -> None:
        if stage_key not in self.stages:
            return
        current = time.monotonic() if now is None else float(now)
        state = self.stages[stage_key]
        self._saw_stage_event = True

        if event == "start":
            if state.status not in _TERMINAL_STATES:
                state.status = "active"
                if state.start_t is None:
                    state.start_t = current
        elif event == "progress":
            if state.status not in _TERMINAL_STATES:
                state.status = "active"
                if state.start_t is None:
                    state.start_t = current
                if sub_pct is not None:
                    bounded = max(0, min(100, int(sub_pct)))
                    if state.sub_pct is None or bounded >= state.sub_pct:
                        state.sub_pct = bounded
        elif event in _TERMINAL_STATES:
            state.status = event
            if state.start_t is None:
                state.start_t = current
            state.end_t = current
            if event == "done":
                state.sub_pct = 100

    def on_progress(self, pct: int, now: Optional[float] = None) -> None:
        """Record overall monotonic progress percentage as a fallback signal."""
        del now
        bounded = max(0, min(100, int(pct)))
        if bounded > self._last_pct:
            self._last_pct = bounded

    def has_sufficient_evidence(self, now: Optional[float] = None) -> bool:
        """Return True once there is enough evidence to replace 'Calculating…'."""
        current = time.monotonic() if now is None else float(now)
        if any(s.status in _TERMINAL_STATES for s in self.stages.values()):
            return True
        if any(
            s.status == "active"
            and s.sub_pct is not None
            and s.sub_pct >= CALC_MIN_SUB_PCT
            and s.start_t is not None
            and (current - s.start_t) >= 1.0
            for s in self.stages.values()
        ):
            return True
        if self.elapsed_s(current) >= CALC_HOLD_MAX_S:
            return True
        return False

    def _stage_remaining(self, stage_key: str, current: float) -> float:
        state = self.stages[stage_key]
        prior = self.priors[stage_key]

        if state.status in _TERMINAL_STATES:
            return 0.0
        if state.status == "pending":
            return prior

        stage_elapsed = max(0.0, current - (state.start_t if state.start_t is not None else current))

        if (
            state.sub_pct is not None
            and state.sub_pct >= EXTRAP_MIN_SUB_PCT
            and stage_elapsed >= EXTRAP_MIN_ELAPSED_S
        ):
            extrap_total = stage_elapsed * (100.0 / float(state.sub_pct))
            weight = min(1.0, max(0.0, (state.sub_pct - 10.0) / 50.0))
            expected_total = (1.0 - weight) * prior + weight * extrap_total
            return max(MIN_ACTIVE_REMAINING_S, expected_total - stage_elapsed)

        if stage_elapsed <= prior:
            return max(MIN_ACTIVE_REMAINING_S, prior - stage_elapsed)

        # Stage is running slower than its prior: ramp smoothly without a step jump.
        overrun = stage_elapsed - prior
        return MIN_ACTIVE_REMAINING_S + OVERRUN_ELAPSED_FACTOR * overrun

    def estimate(self, now: Optional[float] = None) -> Optional[float]:
        """Return estimated seconds remaining, or None while still calculating."""
        current = time.monotonic() if now is None else float(now)
        if not self.has_sufficient_evidence(current):
            return None

        elapsed = self.elapsed_s(current)
        if self._saw_stage_event:
            r_lan = self._stage_remaining("lan", current)
            r_wan = self._stage_remaining("wan", current)
            r_ixp = self._stage_remaining("ixp", current)
            r_perf = self._stage_remaining("performance", current)
            r_est = self._stage_remaining("estimations", current)
            r_apply = self._stage_remaining("apply", current)

            if self.quick:
                remaining = r_lan + max(r_wan, r_perf) + r_ixp + r_est + r_apply
            else:
                remaining = r_lan + r_wan + r_ixp + r_perf + r_est + r_apply
        else:
            # Fallback when only coarse overall progress callbacks are available.
            nominal_total = (
                self.priors["lan"]
                + max(self.priors["wan"], self.priors["performance"])
                + self.priors["ixp"]
                + self.priors["estimations"]
                + self.priors["apply"]
                if self.quick
                else sum(self.priors.values())
            )
            if self._last_pct >= 15 and elapsed >= EXTRAP_MIN_ELAPSED_S:
                remaining = max(0.0, elapsed * (100.0 - self._last_pct) / float(self._last_pct))
            else:
                remaining = max(0.0, nominal_total - elapsed)

        if self.deadline_s is not None:
            remaining = min(remaining, max(0.0, self.deadline_s - elapsed))
        return max(0.0, remaining)

    def display_seconds(self, now: Optional[float] = None) -> Optional[int]:
        """Return smoothed integer seconds for display, or None while calculating."""
        current = time.monotonic() if now is None else float(now)
        raw = self.estimate(current)
        if raw is None:
            return None

        rounded = max(0, int(round(raw)))
        if raw <= 0.0:
            self._last_display = 0
            return 0

        if self._last_display is None:
            shown = rounded
        else:
            delta = raw - float(self._last_display)
            if delta >= 1.0 or delta <= -0.5:
                shown = rounded
            else:
                shown = self._last_display

        if self.deadline_s is not None:
            cap = max(0, int(math.ceil(max(0.0, self.deadline_s - self.elapsed_s(current)))))
            shown = min(shown, cap)

        shown = max(0, shown)
        self._last_display = shown
        return shown
