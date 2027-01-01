"""Shared full-scan orchestration with monotonic progress and deadline budget."""

from __future__ import annotations

import concurrent.futures
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.i18n import t

FULL_SCAN_DEADLINE_S = 90.0
DEFAULT_ASSEMBLY_RESERVE_S = 1.5

STAGE_ORDER = ("lan", "wan", "ixp", "performance", "estimations")

_UNSET = object()
_LOCAL = threading.local()


def stage_label(stage_key: str) -> str:
    """Return the localized display label for a scan stage."""
    labels = {
        "lan": t("Rilevamento LAN e Wi-Fi/Ethernet"),
        "wan": t("Probe WAN, STUN e NAT"),
        "ixp": t("Analisi IXP e traceroute"),
        "performance": t("Test latenza, bufferbloat e velocità"),
        "estimations": t("Modellazione fisica e stime"),
    }
    return labels.get(stage_key, stage_key)


class ScanContext:
    """Thread-safe budget, cancellation, and subprocess tracking for one scan."""

    def __init__(
        self,
        started_monotonic: Optional[float] = None,
        deadline_s: Optional[float] = None,
        reserve_s: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> None:
        self.started_monotonic = time.monotonic() if started_monotonic is None else float(started_monotonic)
        self.deadline_s = float(deadline_s) if deadline_s is not None else None
        if self.deadline_s is not None:
            if reserve_s is None:
                reserve = min(DEFAULT_ASSEMBLY_RESERVE_S, max(0.0, self.deadline_s * 0.15))
            else:
                reserve = max(0.0, float(reserve_s))
            self.reserve_s = min(reserve, self.deadline_s)
            self.collection_deadline: Optional[float] = self.started_monotonic + max(0.0, self.deadline_s - self.reserve_s)
        else:
            self.reserve_s = 0.0
            self.collection_deadline = None

        self.cancel_event = cancel_event or threading.Event()
        self.deadline_event = threading.Event()
        self.finalized = threading.Event()
        self._lock = threading.Lock()
        self._active_procs: set = set()

    def elapsed_s(self) -> float:
        return max(0.0, time.monotonic() - self.started_monotonic)

    def remaining_collection_s(self) -> Optional[float]:
        if self.collection_deadline is None:
            return None
        return max(0.0, self.collection_deadline - time.monotonic())

    def remaining_total_s(self) -> Optional[float]:
        if self.deadline_s is None:
            return None
        return max(0.0, (self.started_monotonic + self.deadline_s) - time.monotonic())

    def is_cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def is_collection_expired(self) -> bool:
        if self.deadline_event.is_set():
            return True
        if self.collection_deadline is not None and time.monotonic() >= self.collection_deadline:
            self.deadline_event.set()
            return True
        return False

    def should_stop(self) -> bool:
        return self.is_cancelled() or self.is_collection_expired() or self.finalized.is_set()

    def register_proc(self, proc: Any) -> bool:
        if proc is None:
            return True
        with self._lock:
            if self.should_stop():
                terminate = True
            else:
                self._active_procs.add(proc)
                terminate = False
        if terminate:
            self._terminate_proc(proc)
            return False
        return True

    def unregister_proc(self, proc: Any) -> None:
        if proc is None:
            return
        with self._lock:
            self._active_procs.discard(proc)

    def abort_active_procs(self) -> None:
        with self._lock:
            procs = list(self._active_procs)
            self._active_procs.clear()
        for proc in procs:
            self._terminate_proc(proc)

    def cancel(self) -> None:
        self.cancel_event.set()
        self.abort_active_procs()

    def mark_deadline_expired(self) -> None:
        self.deadline_event.set()
        self.abort_active_procs()

    @staticmethod
    def _terminate_proc(proc: Any) -> None:
        try:
            if proc.poll() is not None:
                return
        except Exception:
            pass
        try:
            from core.platform_info import _kill_and_reap
            _kill_and_reap(proc)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def get_active_scan_context() -> Optional[ScanContext]:
    """Return the ScanContext bound to the current thread, if any."""
    return getattr(_LOCAL, "scan_context", None)


def _set_active_scan_context(ctx: Optional[ScanContext]) -> Optional[ScanContext]:
    prev = get_active_scan_context()
    _LOCAL.scan_context = ctx
    return prev


class ScanThreadPoolExecutor:
    """ThreadPoolExecutor wrapper that propagates ScanContext and avoids exit hangs."""

    def __init__(self, max_workers: int, ctx: Optional[ScanContext] = None) -> None:
        self._ctx = get_active_scan_context() if ctx is None else ctx
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(max_workers)))

    def submit(self, fn: Callable[..., Any], *args: Any, **kwargs: Any):
        ctx = self._ctx

        def _wrapped():
            prev = _set_active_scan_context(ctx)
            try:
                return fn(*args, **kwargs)
            finally:
                _set_active_scan_context(prev)

        return self._pool.submit(_wrapped)

    def map(self, fn: Callable[..., Any], *iterables: Any, timeout: Optional[float] = None, chunksize: int = 1):
        ctx = self._ctx

        def _wrapped(*args: Any):
            prev = _set_active_scan_context(ctx)
            try:
                return fn(*args)
            finally:
                _set_active_scan_context(prev)

        return self._pool.map(_wrapped, *iterables, timeout=timeout, chunksize=chunksize)

    def shutdown(self, wait: bool = True, cancel_futures: bool = False) -> None:
        if self._ctx is not None and self._ctx.should_stop():
            self._pool.shutdown(wait=False, cancel_futures=True)
        else:
            self._pool.shutdown(wait=wait, cancel_futures=cancel_futures)

    def __enter__(self) -> "ScanThreadPoolExecutor":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        self.shutdown(wait=True)
        return False


def spawn_daemon_thread(
    target: Callable[..., Any],
    args: Tuple[Any, ...] = (),
    kwargs: Optional[Dict[str, Any]] = None,
    ctx: Optional[ScanContext] = None,
) -> threading.Thread:
    """Create a daemon thread that inherits the caller's ScanContext."""
    active_ctx = get_active_scan_context() if ctx is None else ctx
    kw = dict(kwargs or {})

    def _wrapped() -> Any:
        prev = _set_active_scan_context(active_ctx)
        try:
            return target(*args, **kw)
        finally:
            _set_active_scan_context(prev)

    return threading.Thread(target=_wrapped, daemon=True)


class _MonotonicProgress:
    """Ensure progress percentages never move backward or fire after finalization."""

    def __init__(
        self,
        user_cb: Optional[Callable[[str, int, Optional[Dict[str, Any]]], None]],
        ctx: ScanContext,
    ) -> None:
        self._user_cb = user_cb
        self._ctx = ctx
        self._lock = threading.Lock()
        self._max_pct = 0

    def emit(self, phase: str, pct: int, live: Optional[Dict[str, Any]] = None) -> None:
        if self._user_cb is None:
            return
        if self._ctx.finalized.is_set() or self._ctx.is_cancelled():
            return
        with self._lock:
            clamped = max(self._max_pct, min(100, int(pct)))
            self._max_pct = clamped
        self._user_cb(phase, clamped, live)

    def stage_cb(
        self, start_pct: int, end_pct: int
    ) -> Callable[[str, int, Optional[Dict[str, Any]]], None]:
        span = max(0, end_pct - start_pct)

        def _cb(phase: str, sub_pct: int, live: Optional[Dict[str, Any]] = None) -> None:
            bounded = max(0, min(100, int(sub_pct)))
            mapped = start_pct + int((bounded / 100.0) * span)
            self.emit(phase, mapped, live=live)

        return _cb


def _run_stage(
    fn: Callable[[], Any],
    ctx: ScanContext,
) -> Tuple[bool, Any, bool, Optional[str]]:
    """Execute one collection stage, returning (completed, result, timed_out, error)."""
    if ctx.is_cancelled():
        return False, None, False, None
    if ctx.is_collection_expired():
        ctx.mark_deadline_expired()
        return False, None, True, None

    if ctx.deadline_s is None:
        prev = _set_active_scan_context(ctx)
        try:
            return True, fn(), False, None
        finally:
            _set_active_scan_context(prev)

    done = threading.Event()
    outcome: Dict[str, Any] = {"result": None, "exc": None}

    def _worker() -> None:
        prev = _set_active_scan_context(ctx)
        try:
            outcome["result"] = fn()
        except BaseException as exc:
            outcome["exc"] = exc
        finally:
            _set_active_scan_context(prev)
            done.set()

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()

    while not done.is_set():
        if ctx.is_cancelled():
            ctx.abort_active_procs()
            return False, None, False, None
        remaining = ctx.remaining_collection_s()
        if remaining is not None and remaining <= 0.0:
            ctx.mark_deadline_expired()
            return False, None, True, None
        wait_slice = 0.05 if remaining is None else min(0.05, remaining)
        done.wait(timeout=wait_slice)

    if outcome["exc"] is not None:
        if ctx.is_cancelled():
            return False, None, False, None
        if ctx.is_collection_expired():
            return False, None, True, None
        if isinstance(outcome["exc"], Exception):
            return False, None, False, str(outcome["exc"])
        raise outcome["exc"]

    return True, outcome["result"], False, None


def run_full_scan(
    *,
    quick: bool = False,
    full_ixp: Optional[bool] = None,
    deadline_s: Any = _UNSET,
    reserve_s: Optional[float] = None,
    started_monotonic: Optional[float] = None,
    progress_cb: Optional[Callable[[str, int, Optional[Dict[str, Any]]], None]] = None,
    stage_cb: Optional[Callable[[str, str, Optional[int]], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    storage: Any = None,
    ingest: bool = True,
) -> Dict[str, Any]:
    """Run the NetProbe diagnostic pipeline for CLI or TUI with optional deadline."""
    import core.estimators
    import core.ingestion
    import core.ixp_analyzer
    import core.lan_scanner
    import core.platform_info
    import core.performance
    import core.provenance
    import core.validators
    import core.wan_probe

    if full_ixp is None:
        full_ixp = not quick

    if deadline_s is _UNSET:
        resolved_deadline = None if quick else FULL_SCAN_DEADLINE_S
    else:
        resolved_deadline = deadline_s

    ctx = ScanContext(
        started_monotonic=started_monotonic,
        deadline_s=resolved_deadline,
        reserve_s=reserve_s,
        cancel_event=cancel_event,
    )
    progress = _MonotonicProgress(progress_cb, ctx)

    def _emit_stage(event: str, stage_key: str, sub_pct: Optional[int] = None) -> None:
        if stage_cb is None or ctx.is_cancelled() or ctx.finalized.is_set():
            return
        try:
            stage_cb(event, stage_key, sub_pct)
        except Exception:
            pass

    def _make_stage_progress_cb(
        stage_key: str,
        start_pct: int,
        end_pct: int,
        *,
        use_sub_pct: bool = True,
    ) -> Optional[Callable[[str, int, Optional[Dict[str, Any]]], None]]:
        if progress_cb is None and stage_cb is None:
            return None
        mapped_cb = progress.stage_cb(start_pct, end_pct) if progress_cb is not None else None

        def _cb(phase: str, sub_pct: int, live: Optional[Dict[str, Any]] = None) -> None:
            bounded = max(0, min(100, int(sub_pct)))
            _emit_stage("progress", stage_key, bounded if use_sub_pct else None)
            if mapped_cb is not None:
                mapped_cb(phase, bounded, live)

        return _cb

    sys_summary = core.platform_info.get_system_summary()

    completed_stages: List[str] = []
    incomplete_stages: List[str] = []
    stage_durations_s: Dict[str, float] = {}
    stage_errors: Dict[str, str] = {}
    timed_out = False

    lan_data: Dict[str, Any] = {}
    wan_data: Dict[str, Any] = {}
    ixp_data: Dict[str, Any] = {}
    perf_data: Dict[str, Any] = {}

    # 1. LAN Scanner
    progress.emit(t("Scansione hardware LAN, Wi-Fi e switch..."), 5)
    _emit_stage("start", "lan")
    t_stage = time.monotonic()
    ok, res, stage_timed_out, stage_err = _run_stage(
        lambda: core.lan_scanner.LanScanner().scan_all(quick_scan=quick),
        ctx,
    )
    stage_durations_s["lan"] = round(time.monotonic() - t_stage, 3)
    if ok and isinstance(res, dict):
        lan_data = res
        completed_stages.append("lan")
        _emit_stage("done", "lan")
    else:
        timed_out = timed_out or stage_timed_out
        if stage_err is not None:
            stage_errors["lan"] = stage_err
        incomplete_stages.append("lan")
        _emit_stage("failed" if stage_err is not None else "skipped", "lan")

    p_iface = lan_data.get("primary_interface") or {}
    local_ip = p_iface.get("ipv4")
    gw_info = lan_data.get("gateway") or {}
    gateway_ip = gw_info.get("ipv4")

    if quick:
        # In Quick Scan, WAN and idle latency measurement are independent once LAN completes.
        # IXP still runs after WAN completes so it receives wan_data and avoids concurrent burst interference.
        if not ctx.should_stop():
            progress.emit(t("Interrogazione WAN, STUN RFC 5389 e CGNAT..."), 20)
            perf_cb = _make_stage_progress_cb("performance", 20, 55)

            def _run_wan_timed():
                _emit_stage("start", "wan")
                t0 = time.monotonic()
                res = _run_stage(
                    lambda: core.wan_probe.WanProbe().probe_all(local_ip=local_ip, gateway_ip=gateway_ip),
                    ctx,
                )
                dur = round(time.monotonic() - t0, 3)
                _emit_stage("done" if (res[0] and isinstance(res[1], dict)) else ("failed" if res[3] is not None else "skipped"), "wan")
                return res, dur

            def _run_perf_timed():
                _emit_stage("start", "performance")
                t0 = time.monotonic()
                res = _run_stage(
                    lambda: core.performance.PerformanceTester().test_all(
                        gateway_ip=gateway_ip,
                        run_speed_test=False,
                        progress_cb=perf_cb,
                    ),
                    ctx,
                )
                dur = round(time.monotonic() - t0, 3)
                _emit_stage("done" if (res[0] and isinstance(res[1], dict)) else ("failed" if res[3] is not None else "skipped"), "performance")
                return res, dur

            with ScanThreadPoolExecutor(max_workers=2, ctx=ctx) as pool:
                f_wan = pool.submit(_run_wan_timed)
                f_perf = pool.submit(_run_perf_timed)
                (wan_ok, wan_res, wan_to, wan_err), wan_dur = f_wan.result()
                (perf_ok, perf_res, perf_to, perf_err), perf_dur = f_perf.result()

            stage_durations_s["wan"] = wan_dur
            if wan_ok and isinstance(wan_res, dict):
                wan_data = wan_res
                completed_stages.append("wan")
            else:
                timed_out = timed_out or wan_to
                if wan_err is not None:
                    stage_errors["wan"] = wan_err
                incomplete_stages.append("wan")

            perf_result_tuple = (perf_ok, perf_res, perf_to, perf_err, perf_dur)
        else:
            timed_out = timed_out or ctx.is_collection_expired()
            incomplete_stages.append("wan")
            _emit_stage("skipped", "wan")
            perf_result_tuple = None

        # IXP & Traceroute (depends on wan_data)
        if not ctx.should_stop():
            progress.emit(t("Analisi Peering IXP/PNI e burst BNG Hop 2..."), 55)
            ixp_cb = _make_stage_progress_cb("ixp", 55, 92, use_sub_pct=False)
            _emit_stage("start", "ixp")
            t_stage = time.monotonic()
            ok, res, stage_timed_out, stage_err = _run_stage(
                lambda: core.ixp_analyzer.IXPAnalyzer().analyze_ixp_and_bng(
                    wan_data, progress_cb=ixp_cb, full_scan=full_ixp
                ),
                ctx,
            )
            stage_durations_s["ixp"] = round(time.monotonic() - t_stage, 3)
            if ok and isinstance(res, dict):
                ixp_data = res
                completed_stages.append("ixp")
                _emit_stage("done", "ixp")
            else:
                timed_out = timed_out or stage_timed_out
                if stage_err is not None:
                    stage_errors["ixp"] = stage_err
                incomplete_stages.append("ixp")
                _emit_stage("failed" if stage_err is not None else "skipped", "ixp")
        else:
            timed_out = timed_out or ctx.is_collection_expired()
            incomplete_stages.append("ixp")
            _emit_stage("skipped", "ixp")

        if perf_result_tuple is not None:
            perf_ok, perf_res, perf_to, perf_err, perf_dur = perf_result_tuple
            stage_durations_s["performance"] = perf_dur
            if perf_ok and isinstance(perf_res, dict):
                perf_data = perf_res
                completed_stages.append("performance")
            else:
                timed_out = timed_out or perf_to
                if perf_err is not None:
                    stage_errors["performance"] = perf_err
                incomplete_stages.append("performance")
        else:
            timed_out = timed_out or ctx.is_collection_expired()
            incomplete_stages.append("performance")
            _emit_stage("skipped", "performance")
    else:
        # 2. WAN Probe
        if not ctx.should_stop():
            progress.emit(t("Interrogazione WAN, STUN RFC 5389 e CGNAT..."), 20)
            _emit_stage("start", "wan")
            t_stage = time.monotonic()
            ok, res, stage_timed_out, stage_err = _run_stage(
                lambda: core.wan_probe.WanProbe().probe_all(local_ip=local_ip, gateway_ip=gateway_ip),
                ctx,
            )
            stage_durations_s["wan"] = round(time.monotonic() - t_stage, 3)
            if ok and isinstance(res, dict):
                wan_data = res
                completed_stages.append("wan")
                _emit_stage("done", "wan")
            else:
                timed_out = timed_out or stage_timed_out
                if stage_err is not None:
                    stage_errors["wan"] = stage_err
                incomplete_stages.append("wan")
                _emit_stage("failed" if stage_err is not None else "skipped", "wan")
        else:
            timed_out = timed_out or ctx.is_collection_expired()
            incomplete_stages.append("wan")
            _emit_stage("skipped", "wan")

        # 3. IXP & Traceroute
        if not ctx.should_stop():
            progress.emit(t("Analisi Peering IXP/PNI e burst BNG Hop 2..."), 35)
            ixp_cb = _make_stage_progress_cb("ixp", 35, 55, use_sub_pct=False)
            _emit_stage("start", "ixp")
            t_stage = time.monotonic()
            ok, res, stage_timed_out, stage_err = _run_stage(
                lambda: core.ixp_analyzer.IXPAnalyzer().analyze_ixp_and_bng(
                    wan_data, progress_cb=ixp_cb, full_scan=full_ixp
                ),
                ctx,
            )
            stage_durations_s["ixp"] = round(time.monotonic() - t_stage, 3)
            if ok and isinstance(res, dict):
                ixp_data = res
                completed_stages.append("ixp")
                _emit_stage("done", "ixp")
            else:
                timed_out = timed_out or stage_timed_out
                if stage_err is not None:
                    stage_errors["ixp"] = stage_err
                incomplete_stages.append("ixp")
                _emit_stage("failed" if stage_err is not None else "skipped", "ixp")
        else:
            timed_out = timed_out or ctx.is_collection_expired()
            incomplete_stages.append("ixp")
            _emit_stage("skipped", "ixp")

        # 4. Performance Tester
        if not ctx.should_stop():
            progress.emit(t("Misurazione latenza multi-target e bufferbloat..."), 55)
            perf_cb = _make_stage_progress_cb("performance", 55, 92)
            _emit_stage("start", "performance")
            t_stage = time.monotonic()
            ok, res, stage_timed_out, stage_err = _run_stage(
                lambda: core.performance.PerformanceTester().test_all(
                    gateway_ip=gateway_ip,
                    run_speed_test=(not quick),
                    progress_cb=perf_cb,
                ),
                ctx,
            )
            stage_durations_s["performance"] = round(time.monotonic() - t_stage, 3)
            if ok and isinstance(res, dict):
                perf_data = res
                completed_stages.append("performance")
                _emit_stage("done", "performance")
            else:
                timed_out = timed_out or stage_timed_out
                if stage_err is not None:
                    stage_errors["performance"] = stage_err
                incomplete_stages.append("performance")
                _emit_stage("failed" if stage_err is not None else "skipped", "performance")
        else:
            timed_out = timed_out or ctx.is_collection_expired()
            incomplete_stages.append("performance")
            _emit_stage("skipped", "performance")

    # 5. Final analysis, validation, provenance, and ingestion
    if not ctx.is_cancelled():
        progress.emit(t("Modellazione fisica e stime probabilistiche..."), 95)
        _emit_stage("start", "estimations")

    t_analysis = time.perf_counter()
    if resolved_deadline is None:
        est_data = core.estimators.NetworkEstimator().calculate_all(
            lan_data, wan_data, perf_data, ixp_data=ixp_data
        )
        completed_stages.append("estimations")
    else:
        try:
            est_data = core.estimators.NetworkEstimator().calculate_all(
                lan_data, wan_data, perf_data, ixp_data=ixp_data
            )
            completed_stages.append("estimations")
        except Exception as exc:
            est_data = {}
            stage_errors["estimations"] = str(exc)
            incomplete_stages.append("estimations")

    full_report: Dict[str, Any] = {
        "timestamp": time.time(),
        "formatted_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "quick_scan": quick,
        "system": sys_summary,
        "lan": lan_data,
        "wan": wan_data,
        "ixp": ixp_data,
        "performance": perf_data,
        "estimations": est_data,
        "diagnostics": {"arp": lan_data.get("diagnostics_arp", {})},
    }

    core.validators.validate_scan_results(full_report)
    full_report["field_status"] = core.provenance.build_field_provenance(full_report)

    if resolved_deadline is not None:
        analysis_ms = round((time.perf_counter() - t_analysis) * 1000.0, 2)
        full_report["scan_status"] = {
            "complete": not bool(incomplete_stages) and not ctx.is_cancelled(),
            "partial": bool(incomplete_stages),
            "timed_out": bool(timed_out),
            "cancelled": bool(ctx.is_cancelled()),
            "deadline_s": resolved_deadline,
            "elapsed_s": round(ctx.elapsed_s(), 3),
            "analysis_ms": analysis_ms,
            "completed_stages": completed_stages,
            "incomplete_stages": incomplete_stages,
            "stage_durations_s": stage_durations_s,
            "stage_errors": stage_errors,
        }

    if ingest and not ctx.is_cancelled():
        if storage is not None:
            core.ingestion.ingest_report(full_report, storage=storage)
        else:
            core.ingestion.ingest_report(full_report)

    if not ctx.is_cancelled():
        _emit_stage("failed" if "estimations" in stage_errors else "done", "estimations")

    if not ctx.is_cancelled():
        if incomplete_stages:
            if timed_out:
                progress.emit(t("Scansione parziale completata al limite temporale."), 100)
            else:
                progress.emit(t("Scansione parziale completata con errori."), 100)
        else:
            progress.emit(t("Scansione completata con successo!"), 100)

    ctx.finalized.set()
    return full_report
