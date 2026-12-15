"""Focused tests for §5 full-scan 90s deadline, monotonic progress, and cleanup."""

import contextlib
import copy
import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from textual.widgets import Button, Label

from core.i18n import set_language
from core.platform_info import run_cmd
from core.scan_runner import (
    FULL_SCAN_DEADLINE_S,
    ScanContext,
    ScanThreadPoolExecutor,
    _set_active_scan_context,
    run_full_scan,
    spawn_daemon_thread,
)
from core.storage import StorageManager
from netprobe import run_cli_scan
from tui.app import NetProbeTUIApp

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "real_wifi_fttc.anon.json"


def _load_fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


class FullScanDeadlineTests(unittest.TestCase):
    def tearDown(self):
        set_language()

    def _patch_probes(self, stack, data, *, ixp_side_effect=None, perf_side_effect=None):
        stack.enter_context(patch("core.ingestion.ingest_report"))
        stack.enter_context(patch("core.platform_info.get_system_summary", return_value=copy.deepcopy(data["system"])))
        stack.enter_context(patch("core.lan_scanner.LanScanner")).return_value.scan_all.return_value = copy.deepcopy(data["lan"])
        stack.enter_context(patch("core.wan_probe.WanProbe")).return_value.probe_all.return_value = copy.deepcopy(data["wan"])

        ixp_mock = stack.enter_context(patch("core.ixp_analyzer.IXPAnalyzer")).return_value
        if ixp_side_effect is not None:
            ixp_mock.analyze_ixp_and_bng.side_effect = ixp_side_effect
        else:
            ixp_mock.analyze_ixp_and_bng.return_value = copy.deepcopy(data["ixp"])

        perf_mock = stack.enter_context(patch("core.performance.PerformanceTester")).return_value
        if perf_side_effect is not None:
            perf_mock.test_all.side_effect = perf_side_effect
        else:
            perf_mock.test_all.return_value = copy.deepcopy(data["performance"])

    def test_normal_full_scan_monotonic_progress_and_metadata(self):
        data = _load_fixture()
        events = []

        def fake_ixp(wan_data, progress_cb=None, full_scan=True):
            # Simulate legacy backward IXP percentages (10, 15, 20, 25, 35)
            for pct in (10, 15, 20, 25, 35):
                if progress_cb:
                    progress_cb("IXP subphase", pct)
            return copy.deepcopy(data["ixp"])

        def fake_perf(gateway_ip=None, run_speed_test=True, progress_cb=None):
            for pct in (10, 25, 35, 70, 100):
                if progress_cb:
                    progress_cb("Perf subphase", pct)
            return copy.deepcopy(data["performance"])

        with contextlib.ExitStack() as stack:
            self._patch_probes(stack, data, ixp_side_effect=fake_ixp, perf_side_effect=fake_perf)
            report = run_full_scan(
                quick=False,
                full_ixp=True,
                deadline_s=FULL_SCAN_DEADLINE_S,
                progress_cb=lambda phase, pct, live=None: events.append((phase, pct)),
                ingest=False,
            )

        pcts = [pct for _, pct in events]
        self.assertTrue(pcts)
        self.assertEqual(pcts, sorted(pcts), f"Progress went backward: {events}")
        self.assertEqual(pcts[-1], 100)
        status = report["scan_status"]
        self.assertTrue(status["complete"])
        self.assertFalse(status["partial"])
        self.assertFalse(status["timed_out"])
        self.assertEqual(status["incomplete_stages"], [])
        self.assertIn("analysis_ms", status)
        self.assertGreaterEqual(status["analysis_ms"], 0.0)

    def test_stalled_probe_hits_deadline_preserves_partial_data_and_localizes(self):
        data = _load_fixture()
        release = threading.Event()

        def stalled_perf(*args, **kwargs):
            release.wait(timeout=3.0)
            return copy.deepcopy(data["performance"])

        try:
            for lang, expected_phrase in (
                ("it", "Report parziale al limite temporale"),
                ("en", "Partial report at time limit"),
            ):
                set_language(lang)
                with self.subTest(lang=lang), contextlib.ExitStack() as stack:
                    self._patch_probes(stack, data, perf_side_effect=stalled_perf)
                    buf = io.StringIO()
                    t0 = time.monotonic()
                    with contextlib.redirect_stdout(buf):
                        run_cli_scan(quick=False, full=True, no_color=True, deadline_s=0.35)
                    elapsed = time.monotonic() - t0
                    self.assertLess(elapsed, 1.2)
                    output = buf.getvalue()
                    self.assertIn(expected_phrase, output)
                    self.assertIn(data["lan"]["primary_interface"]["ipv4"], output)
        finally:
            release.set()

    def test_cli_json_partial_report_on_deadline(self):
        data = _load_fixture()
        release = threading.Event()

        def stalled_ixp(*args, **kwargs):
            release.wait(timeout=3.0)
            return copy.deepcopy(data["ixp"])

        try:
            with contextlib.ExitStack() as stack:
                self._patch_probes(stack, data, ixp_side_effect=stalled_ixp)
                buf = io.StringIO()
                t0 = time.monotonic()
                with contextlib.redirect_stdout(buf):
                    run_cli_scan(quick=False, full=True, json_output=True, deadline_s=0.30)
                elapsed = time.monotonic() - t0

            self.assertLess(elapsed, 1.0)
            report = json.loads(buf.getvalue())
            self.assertEqual(report["lan"]["primary_interface"]["ipv4"], data["lan"]["primary_interface"]["ipv4"])
            self.assertEqual(report["wan"]["public_ipv4"], data["wan"]["public_ipv4"])
            self.assertTrue(report["scan_status"]["partial"])
            self.assertTrue(report["scan_status"]["timed_out"])
            self.assertEqual(report["scan_status"]["incomplete_stages"], ["ixp", "performance"])
        finally:
            release.set()

    def test_subprocess_cleanup_on_deadline_expiry(self):
        ctx = ScanContext(deadline_s=0.25, reserve_s=0.05)
        prev = _set_active_scan_context(ctx)
        try:
            t0 = time.monotonic()
            code, out, err = run_cmd([sys.executable, "-c", "import time; time.sleep(5)"], timeout=5.0)
            elapsed = time.monotonic() - t0
        finally:
            _set_active_scan_context(prev)

        self.assertEqual(code, -1)
        self.assertLess(elapsed, 1.0)
        self.assertEqual(len(ctx._active_procs), 0)

    def test_quick_scan_preserves_existing_behavior(self):
        data = _load_fixture()
        with contextlib.ExitStack() as stack:
            self._patch_probes(stack, data)
            report = run_full_scan(quick=True, ingest=False)
        self.assertTrue(report["quick_scan"])
        self.assertNotIn("scan_status", report)

    def test_nested_executor_and_daemon_thread_propagate_context_and_kill_subprocs(self):
        ctx = ScanContext(deadline_s=0.35, reserve_s=0.05)
        other_ctx = ScanContext(deadline_s=10.0, reserve_s=0.5)
        prev = _set_active_scan_context(ctx)
        try:
            t0 = time.monotonic()
            with ScanThreadPoolExecutor(max_workers=2) as pool:
                fut = pool.submit(run_cmd, [sys.executable, "-c", "import time; time.sleep(5)"], 5.0)
                daemon_res = {}
                th = spawn_daemon_thread(
                    lambda: daemon_res.setdefault(
                        "out", run_cmd([sys.executable, "-c", "import time; time.sleep(5)"], 5.0)
                    )
                )
                th.start()
                code, _, _ = fut.result(timeout=2.0)
                th.join(timeout=2.0)
            elapsed = time.monotonic() - t0
        finally:
            _set_active_scan_context(prev)

        self.assertEqual(code, -1)
        self.assertEqual(daemon_res["out"][0], -1)
        self.assertLess(elapsed, 1.5)
        self.assertEqual(len(ctx._active_procs), 0)
        self.assertFalse(other_ctx.is_cancelled())

    def test_register_proc_race_near_cancellation_and_unrelated_isolation(self):
        ctx = ScanContext(deadline_s=5.0, reserve_s=0.5)
        ctx.cancel()
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        registered = ctx.register_proc(proc)
        self.assertFalse(registered)
        self.assertIsNotNone(proc.poll())
        self.assertEqual(len(ctx._active_procs), 0)

        # Unrelated process outside ScanContext runs normally without interference
        code, out, _ = run_cmd([sys.executable, "-c", "print('unrelated-ok')"], timeout=2.0)
        self.assertEqual(code, 0)
        self.assertEqual(out, "unrelated-ok")

    def test_stage_exception_recovers_with_partial_report_in_both_languages(self):
        data = _load_fixture()

        def failing_ixp(*args, **kwargs):
            raise RuntimeError("ixp probe boom")

        for lang, expected_banner in (
            ("it", "Report parziale (errore in alcune fasi)"),
            ("en", "Partial report (stage error)"),
        ):
            set_language(lang)
            with self.subTest(lang=lang), contextlib.ExitStack() as stack:
                self._patch_probes(stack, data, ixp_side_effect=failing_ixp)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    run_cli_scan(quick=False, full=True, no_color=True, deadline_s=10.0)
                output = buf.getvalue()
                self.assertIn(expected_banner, output)
                self.assertIn(data["lan"]["primary_interface"]["ipv4"], output)
                self.assertIn(data["wan"]["public_ipv4"], output)

        with contextlib.ExitStack() as stack:
            self._patch_probes(stack, data, ixp_side_effect=failing_ixp)
            report = run_full_scan(quick=False, full_ixp=True, deadline_s=10.0, ingest=False)
        status = report["scan_status"]
        self.assertTrue(status["partial"])
        self.assertFalse(status["timed_out"])
        self.assertEqual(status["incomplete_stages"], ["ixp"])
        self.assertIn("ixp", status["stage_errors"])
        self.assertIn("ixp probe boom", status["stage_errors"]["ixp"])
        self.assertIn("lan", status["completed_stages"])
        self.assertIn("wan", status["completed_stages"])
        self.assertIn("performance", status["completed_stages"])

    def test_cli_wall_clock_exit_with_stalled_nested_probe(self):
        script = """
import contextlib, io, json, sys, time
from unittest.mock import patch
from core.platform_info import run_cmd
from core.scan_runner import ScanThreadPoolExecutor
from netprobe import run_cli_scan

data = json.load(open('tests/fixtures/real_wifi_fttc.anon.json'))

def stalled_nested_perf(*args, **kwargs):
    with ScanThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(run_cmd, [sys.executable, '-c', 'import time; time.sleep(15)'], 15.0).result()

with patch('core.ingestion.ingest_report'), \\
     patch('core.platform_info.get_system_summary', return_value=data['system']), \\
     patch('core.lan_scanner.LanScanner') as lan, \\
     patch('core.wan_probe.WanProbe') as wan, \\
     patch('core.ixp_analyzer.IXPAnalyzer') as ixp, \\
     patch('core.performance.PerformanceTester') as perf:
    lan.return_value.scan_all.return_value = data['lan']
    wan.return_value.probe_all.return_value = data['wan']
    ixp.return_value.analyze_ixp_and_bng.return_value = data['ixp']
    perf.return_value.test_all.side_effect = stalled_nested_perf
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        run_cli_scan(quick=False, full=True, json_output=True, deadline_s=0.4)
    rep = json.loads(buf.getvalue())
    print('WALL_EXIT_OK', rep['scan_status']['partial'], rep['scan_status']['timed_out'])
"""
        t0 = time.monotonic()
        res = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=6)
        elapsed = time.monotonic() - t0
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("WALL_EXIT_OK True True", res.stdout)
        self.assertLess(elapsed, 2.0)


class TUIDeadlineAndCancellationTests(unittest.IsolatedAsyncioTestCase):
    def tearDown(self):
        set_language()

    async def test_tui_partial_scan_responsive_and_localized(self):
        data = _load_fixture()
        release = threading.Event()

        def stalled_perf(*args, **kwargs):
            release.wait(timeout=3.0)
            return copy.deepcopy(data["performance"])

        try:
            for lang, expected_status in (("it", "PARZIALE"), ("en", "PARTIAL")):
                set_language(lang)
                with self.subTest(lang=lang), tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
                    stack.enter_context(patch("core.ingestion.ingest_report"))
                    stack.enter_context(patch("core.platform_info.get_system_summary", return_value=copy.deepcopy(data["system"])))
                    stack.enter_context(patch("core.lan_scanner.LanScanner")).return_value.scan_all.return_value = copy.deepcopy(data["lan"])
                    stack.enter_context(patch("core.wan_probe.WanProbe")).return_value.probe_all.return_value = copy.deepcopy(data["wan"])
                    stack.enter_context(patch("core.ixp_analyzer.IXPAnalyzer")).return_value.analyze_ixp_and_bng.return_value = copy.deepcopy(data["ixp"])
                    stack.enter_context(patch("core.performance.PerformanceTester")).return_value.test_all.side_effect = stalled_perf

                    storage = StorageManager(Path(directory) / "test.db")
                    app = NetProbeTUIApp(storage=storage)
                    app.scan_deadline_s = 0.30

                    async with app.run_test(size=(100, 30)) as pilot:
                        app.action_start_full_scan()
                        deadline = time.monotonic() + 2.0
                        while time.monotonic() < deadline:
                            await pilot.pause(0.05)
                            if not app.is_scanning and app.scan_data is not None:
                                break
                        self.assertFalse(app.is_scanning)
                        self.assertIsNotNone(app.scan_data)
                        self.assertTrue(app.scan_data["scan_status"]["partial"])
                        status_text = app.query_one("#status-label", Label).render_line(0).text
                        self.assertIn(expected_status, status_text)
                        self.assertFalse(app.query_one("#btn-full", Button).disabled)
        finally:
            release.set()

    async def test_late_or_cancelled_result_cannot_overwrite_later_run(self):
        data = _load_fixture()
        with tempfile.TemporaryDirectory() as directory:
            storage = StorageManager(Path(directory) / "test.db")
            app = NetProbeTUIApp(storage=storage)
            async with app.run_test(size=(100, 30)):
                app._begin_scan(quick=True)
                stale_run_id = app._scan_run_id

                # Start a newer run and complete it with newer data
                app._begin_scan(quick=True)
                fresh_run_id = app._scan_run_id
                fresh_report = copy.deepcopy(data)
                fresh_report["wan"]["public_ipv4"] = "203.0.113.10"
                app._on_scan_success(fresh_report, run_id=fresh_run_id)

                # Late result from stale_run_id arrives and must be ignored
                stale_report = copy.deepcopy(data)
                stale_report["wan"]["public_ipv4"] = "198.51.100.99"
                app._on_scan_success(stale_report, run_id=stale_run_id)
                app._on_scan_error("late error", run_id=stale_run_id)

                self.assertEqual(app.scan_data["wan"]["public_ipv4"], "203.0.113.10")
                self.assertFalse(app.is_scanning)

    async def test_tui_stage_exception_recovers_partial_report_in_both_languages(self):
        data = _load_fixture()

        def failing_perf(*args, **kwargs):
            raise RuntimeError("perf boom")

        for lang, expected_phrase in (("it", "Errore in alcune fasi"), ("en", "Stage error")):
            set_language(lang)
            with self.subTest(lang=lang), tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
                stack.enter_context(patch("core.ingestion.ingest_report"))
                stack.enter_context(patch("core.platform_info.get_system_summary", return_value=copy.deepcopy(data["system"])))
                stack.enter_context(patch("core.lan_scanner.LanScanner")).return_value.scan_all.return_value = copy.deepcopy(data["lan"])
                stack.enter_context(patch("core.wan_probe.WanProbe")).return_value.probe_all.return_value = copy.deepcopy(data["wan"])
                stack.enter_context(patch("core.ixp_analyzer.IXPAnalyzer")).return_value.analyze_ixp_and_bng.return_value = copy.deepcopy(data["ixp"])
                stack.enter_context(patch("core.performance.PerformanceTester")).return_value.test_all.side_effect = failing_perf

                storage = StorageManager(Path(directory) / "test.db")
                app = NetProbeTUIApp(storage=storage)
                async with app.run_test(size=(100, 30)) as pilot:
                    app.action_start_full_scan()
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        await pilot.pause(0.05)
                        if not app.is_scanning and app.scan_data is not None:
                            break
                    self.assertFalse(app.is_scanning)
                    self.assertTrue(app.scan_data["scan_status"]["partial"])
                    self.assertFalse(app.scan_data["scan_status"]["timed_out"])
                    self.assertEqual(app.scan_data["scan_status"]["incomplete_stages"], ["performance"])
                    status_text = app.query_one("#status-label", Label).render_line(0).text
                    self.assertIn(expected_phrase, status_text)
