"""Focused tests for §8 dynamic scan ETA estimation and stage-event tracking."""

import contextlib
import copy
import json
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from core.scan_eta import ScanEtaEstimator
from core.scan_runner import FULL_SCAN_DEADLINE_S, run_full_scan

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "real_wifi_fttc.anon.json"


def _load_fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


class ScanEtaUnitTests(unittest.TestCase):
    def test_calculating_hold_and_transition(self):
        est = ScanEtaEstimator(quick=True, started_monotonic=100.0)
        est.on_stage_event("start", "lan", now=100.0)
        self.assertIsNone(est.estimate(now=100.0))
        self.assertIsNone(est.display_seconds(now=100.5))
        # Finishing LAN exits calculating immediately
        est.on_stage_event("done", "lan", now=100.8)
        self.assertIsNotNone(est.estimate(now=100.8))
        self.assertIsNotNone(est.display_seconds(now=100.8))

    def test_calculating_exits_after_max_hold_on_slow_lan(self):
        est = ScanEtaEstimator(quick=False, started_monotonic=50.0, deadline_s=90.0)
        est.on_stage_event("start", "lan", now=50.0)
        self.assertIsNone(est.estimate(now=51.9))
        self.assertIsNotNone(est.estimate(now=52.0))

    def test_quick_scan_parallel_group_uses_max_remaining(self):
        priors = {
            "lan": 1.0,
            "wan": 4.0,
            "performance": 6.0,
            "ixp": 2.0,
            "estimations": 0.5,
            "apply": 0.2,
        }
        est = ScanEtaEstimator(quick=True, started_monotonic=0.0, priors=priors)
        est.on_stage_event("start", "lan", now=0.0)
        est.on_stage_event("done", "lan", now=1.0)
        est.on_stage_event("start", "wan", now=1.0)
        est.on_stage_event("start", "performance", now=1.0)
        # At t=2.0: wan rem=3.0, perf rem=5.0 -> max=5.0 + ixp(2.0) + est(0.5) + apply(0.2) = 7.7
        self.assertAlmostEqual(est.estimate(now=2.0), 7.7, places=2)
        # When wan finishes early, remaining is still governed by performance
        est.on_stage_event("done", "wan", now=2.0)
        self.assertAlmostEqual(est.estimate(now=2.0), 7.7, places=2)
        # When performance finishes early too, parallel group collapses to 0
        est.on_stage_event("done", "performance", now=2.5)
        self.assertAlmostEqual(est.estimate(now=2.5), 2.7, places=2)

    def test_slow_stage_overrun_increases_eta(self):
        est = ScanEtaEstimator(quick=False, started_monotonic=0.0, deadline_s=90.0)
        est.on_stage_event("done", "lan", now=1.0)
        est.on_stage_event("start", "wan", now=1.0)
        at_prior = est.estimate(now=4.5)
        # Stalled well past wan prior (3.5s) -> estimate rises smoothly instead of freezing at 0
        later = est.estimate(now=18.5)
        self.assertGreater(later, at_prior)

    def test_overrun_transition_is_continuous_at_prior(self):
        for stage, start_t, prior in (("ixp", 3.5, 8.0), ("performance", 10.0, 24.0)):
            with self.subTest(stage=stage):
                est = ScanEtaEstimator(quick=False, started_monotonic=0.0, deadline_s=90.0)
                est.on_stage_event("done", "lan", now=1.0)
                est.on_stage_event("done", "wan", now=3.5)
                if stage == "performance":
                    est.on_stage_event("done", "ixp", now=start_t)
                est.on_stage_event("start", stage, now=start_t)
                before = est.estimate(now=start_t + prior - 0.01)
                at_boundary = est.estimate(now=start_t + prior)
                after = est.estimate(now=start_t + prior + 0.01)
                self.assertLess(abs(at_boundary - before), 0.1)
                self.assertLess(abs(after - at_boundary), 0.1)
                # Sustained stall continues rising gently
                self.assertGreater(est.estimate(now=start_t + prior + 12.0), after)

    def test_skipped_and_failed_stages_collapse_remaining(self):
        est = ScanEtaEstimator(quick=False, started_monotonic=0.0, deadline_s=90.0)
        est.on_stage_event("done", "lan", now=1.0)
        est.on_stage_event("done", "wan", now=2.0)
        est.on_stage_event("skipped", "ixp", now=2.0)
        est.on_stage_event("failed", "performance", now=2.0)
        # Only estimations (1.5) + apply (0.3) remain
        self.assertAlmostEqual(est.estimate(now=2.0), 1.8, places=2)

    def test_full_scan_deadline_cap_never_exceeds_remaining_budget(self):
        est = ScanEtaEstimator(quick=False, started_monotonic=0.0, deadline_s=90.0)
        est.on_stage_event("done", "lan", now=2.0)
        est.on_stage_event("done", "wan", now=5.0)
        est.on_stage_event("start", "ixp", now=5.0)
        # Even when stalled at t=80s, ETA cannot exceed 90 - 80 = 10s
        self.assertLessEqual(est.estimate(now=80.0), 10.0)
        self.assertLessEqual(est.display_seconds(now=80.0), 10)
        self.assertEqual(est.estimate(now=90.0), 0.0)
        self.assertEqual(est.display_seconds(now=95.0), 0)

    def test_sub_progress_extrapolation_adjusts_for_slow_probe(self):
        est = ScanEtaEstimator(quick=False, started_monotonic=0.0, deadline_s=90.0)
        est.on_stage_event("done", "lan", now=1.0)
        est.on_stage_event("done", "wan", now=3.0)
        est.on_stage_event("done", "ixp", now=8.0)
        est.on_stage_event("start", "performance", now=8.0)
        # After 20s only 25% of performance is done -> blends prior (24s) with implied total (80s)
        est.on_stage_event("progress", "performance", sub_pct=25, now=28.0)
        rem = est.estimate(now=28.0)
        self.assertGreater(rem, 20.0)
        self.assertLessEqual(rem, 62.0)


class ScanRunnerStageEventsTests(unittest.TestCase):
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

    def test_quick_scan_emits_stage_events_including_parallel_completion(self):
        data = _load_fixture()
        events = []
        with contextlib.ExitStack() as stack:
            self._patch_probes(stack, data)
            run_full_scan(
                quick=True,
                stage_cb=lambda ev, stage, sub=None: events.append((ev, stage, sub)),
                ingest=False,
            )
        stage_pairs = [(ev, stage) for ev, stage, _ in events]
        self.assertIn(("start", "lan"), stage_pairs)
        self.assertIn(("done", "lan"), stage_pairs)
        self.assertIn(("done", "wan"), stage_pairs)
        self.assertIn(("done", "performance"), stage_pairs)
        self.assertIn(("done", "ixp"), stage_pairs)
        self.assertIn(("done", "estimations"), stage_pairs)
        # IXP starts only after LAN and WAN have completed
        self.assertLess(stage_pairs.index(("done", "lan")), stage_pairs.index(("start", "ixp")))
        self.assertLess(stage_pairs.index(("done", "wan")), stage_pairs.index(("start", "ixp")))

    def test_partial_report_at_deadline_marks_incomplete_stage_skipped(self):
        data = _load_fixture()
        events = []
        release = threading.Event()

        def stalled_perf(*args, **kwargs):
            release.wait(timeout=3.0)
            return copy.deepcopy(data["performance"])

        try:
            with contextlib.ExitStack() as stack:
                self._patch_probes(stack, data, perf_side_effect=stalled_perf)
                report = run_full_scan(
                    quick=False,
                    deadline_s=0.35,
                    stage_cb=lambda ev, stage, sub=None: events.append((ev, stage)),
                    ingest=False,
                )
        finally:
            release.set()

        self.assertTrue(report["scan_status"]["partial"])
        self.assertTrue(report["scan_status"]["timed_out"])
        self.assertIn(("skipped", "performance"), events)
        self.assertIn(("done", "estimations"), events)

    def test_cancellation_stops_subsequent_stage_events(self):
        data = _load_fixture()
        cancel = threading.Event()
        events = []

        def cancel_in_ixp(*args, **kwargs):
            cancel.set()
            return copy.deepcopy(data["ixp"])

        with contextlib.ExitStack() as stack:
            self._patch_probes(stack, data, ixp_side_effect=cancel_in_ixp)
            run_full_scan(
                quick=False,
                deadline_s=FULL_SCAN_DEADLINE_S,
                cancel_event=cancel,
                stage_cb=lambda ev, stage, sub=None: events.append((ev, stage)),
                ingest=False,
            )
        self.assertNotIn(("start", "performance"), events)
        self.assertNotIn(("done", "estimations"), events)

    def test_ixp_coarse_milestones_do_not_drive_eta_extrapolation(self):
        data = _load_fixture()

        def fake_ixp(wan_data, progress_cb=None, full_scan=True):
            for pct in (10, 30, 50, 75, 90):
                if progress_cb:
                    progress_cb("IXP milestone", pct)
            return copy.deepcopy(data["ixp"])

        for quick, expected_high in ((True, 88), (False, 53)):
            with self.subTest(quick=quick):
                stage_events = []
                overall_pcts = []
                with contextlib.ExitStack() as stack:
                    self._patch_probes(stack, data, ixp_side_effect=fake_ixp)
                    run_full_scan(
                        quick=quick,
                        deadline_s=(None if quick else FULL_SCAN_DEADLINE_S),
                        progress_cb=lambda _phase, pct, _live=None: overall_pcts.append(pct),
                        stage_cb=lambda ev, stage, sub=None: stage_events.append((ev, stage, sub)),
                        ingest=False,
                    )
                ixp_prog = [sub for ev, stage, sub in stage_events if ev == "progress" and stage == "ixp"]
                self.assertEqual(ixp_prog, [None] * 5)
                # Overall progress bar advances through the IXP band instead of stalling at 42% / 67%
                self.assertIn(expected_high, overall_pcts)
