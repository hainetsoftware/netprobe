"""Sanitized regression tests for download/upload HTTP 429 handling, provenance, and validity."""
import email.utils
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from core.performance import (
    PerformanceTester,
    _parse_retry_after,
    recompute_speed_agreement_and_limit,
)
from core.scan_runner import ScanContext, _set_active_scan_context
from core.validators import validate_scan_results


class _StubServer:
    """Loopback HTTP server for deterministic download/upload transport tests."""

    def __init__(self, handler_cls):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


class RetryAfterParsingTests(unittest.TestCase):
    def test_numeric_delay_seconds(self):
        self.assertEqual(_parse_retry_after("2"), 2.0)
        self.assertEqual(_parse_retry_after("0.5"), 0.5)
        self.assertEqual(_parse_retry_after("0"), 0.0)
        self.assertEqual(_parse_retry_after(" 10 "), 10.0)

    def test_http_date(self):
        future = datetime.now(timezone.utc) + timedelta(seconds=5)
        header = email.utils.format_datetime(future, usegmt=True)
        parsed = _parse_retry_after(header)
        self.assertIsNotNone(parsed)
        self.assertGreater(parsed, 1.0)
        self.assertLessEqual(parsed, 6.0)

    def test_past_http_date_clamps_to_zero(self):
        past = datetime.now(timezone.utc) - timedelta(seconds=30)
        header = email.utils.format_datetime(past, usegmt=True)
        self.assertEqual(_parse_retry_after(header), 0.0)

    def test_invalid_headers_return_none(self):
        for value in (None, "", "  ", "-1", "nan", "inf", "not-a-date"):
            with self.subTest(value=value):
                self.assertIsNone(_parse_retry_after(value))


class DownloadRateLimitTests(unittest.TestCase):
    def test_download_429_with_retry_after_stops_promptly_without_hammering(self):
        hits = []
        hit_lock = threading.Lock()

        class RateLimitHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with hit_lock:
                    hits.append(time.monotonic())
                self.send_response(429, "Too Many Requests")
                self.send_header("Retry-After", "30")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def log_message(self, *args):
                pass

        with _StubServer(RateLimitHandler) as stub:
            tester = PerformanceTester()
            tester.speed_host = "127.0.0.1"
            tester.speed_port = stub.port
            tester.speed_scheme = "http"
            tester.warmup_duration = 0.05
            ep = {
                "host": "127.0.0.1",
                "port": stub.port,
                "scheme": "http",
                "path": "/100MB.bin",
                "is_dynamic": False,
            }
            with patch.object(tester, "ping_host", return_value={}):
                t0 = time.perf_counter()
                stats, _ = tester.measure_download_stream(duration=5.0, workers=4, endpoint=ep)
                elapsed = time.perf_counter() - t0

        self.assertFalse(stats["valid"])
        self.assertEqual(stats["status"], "invalid")
        self.assertTrue(stats["rate_limited"])
        self.assertGreaterEqual(stats["rate_limit_count"], 1)
        self.assertEqual(stats["retry_after_s"], 30.0)
        self.assertLessEqual(len(hits), 4)
        self.assertLess(elapsed, 2.0)

    def test_download_429_without_retry_after_after_payload_marks_partial(self):
        hits = []
        hit_lock = threading.Lock()
        payload = b"x" * (256 * 1024)

        class PartialRateLimitHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with hit_lock:
                    idx = len(hits)
                    hits.append(idx)
                if idx == 0:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload) * 10))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for _ in range(10):
                        self.wfile.write(payload)
                else:
                    self.send_response(429, "Too Many Requests")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()

            def log_message(self, *args):
                pass

        with _StubServer(PartialRateLimitHandler) as stub:
            tester = PerformanceTester()
            tester.warmup_duration = 0.05
            ep = {
                "host": "127.0.0.1",
                "port": stub.port,
                "scheme": "http",
                "path": "/100MB.bin",
                "is_dynamic": False,
            }
            with patch.object(tester, "ping_host", return_value={}):
                stats, _ = tester.measure_download_stream(duration=5.0, workers=2, endpoint=ep)

        self.assertTrue(stats["valid"])
        self.assertEqual(stats["status"], "partial")
        self.assertTrue(stats["rate_limited"])
        self.assertGreaterEqual(stats["total_bytes"], 2 * 1024 * 1024)
        self.assertGreaterEqual(stats["rate_limit_count"], 1)
        # Must not hammer the endpoint with dozens of retries.
        self.assertLessEqual(stats["rate_limit_count"], 4)
        self.assertLessEqual(len(hits), 5)


class UploadRateLimitTests(unittest.TestCase):
    def test_upload_429_stops_workers_and_records_structured_metadata(self):
        connections = []

        class RateLimitUploadConn:
            def __init__(self, *args, **kwargs):
                self.sock = self
                self.length = 0
                connections.append(self)

            def connect(self):
                pass

            def setsockopt(self, *args):
                pass

            def settimeout(self, timeout):
                pass

            def putrequest(self, method, path):
                pass

            def putheader(self, name, value):
                if name == "Content-Length":
                    self.length = int(value)

            def endheaders(self):
                pass

            def send(self, data):
                return len(data)

            def getresponse(self):
                resp = Mock(status=429, reason="Too Many Requests", will_close=True)
                resp.getheader.side_effect = lambda name, default=None: "12" if name == "Retry-After" else default
                resp.read.return_value = b""
                return resp

            def shutdown(self, how):
                pass

            def close(self):
                pass

        tester = PerformanceTester()
        tester.speed_scheme = "http"
        with patch("http.client.HTTPConnection", RateLimitUploadConn), \
                patch.object(tester, "ping_host", return_value={}):
            result, _ = tester.measure_upload_stream(duration=1.0, workers=2)

        self.assertFalse(result["valid"])
        self.assertEqual(result["status"], "invalid")
        self.assertTrue(result["rate_limited"])
        self.assertGreaterEqual(result["rate_limit_count"], 1)
        self.assertEqual(result["retry_after_s"], 12.0)
        self.assertEqual(result["errors"][0]["status"], 429)
        self.assertEqual(result["errors"][0]["retry_after_s"], 12.0)


class SecondaryEndpointAndProvenanceTests(unittest.TestCase):
    def test_secondary_endpoint_uses_100mb_range_and_handles_429(self):
        captured = {}

        def fake_urlopen(req, timeout=2.5):
            captured["range"] = req.get_header("Range")
            err = urllib.error.HTTPError(
                req.full_url, 429, "Too Many Requests",
                hdrs={"Retry-After": "15"}, fp=None,
            )
            raise err

        tester = PerformanceTester()
        tester.speed_host = "speed.example.test"
        tester.speed_port = 443
        ep = {"host": "secondary.example.test", "url": "https://secondary.example.test/100MB.bin"}
        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res = tester._measure_secondary_endpoint(endpoint=ep)

        self.assertEqual(captured["range"], "bytes=0-104857599")
        self.assertIsNotNone(res)
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "invalid")
        self.assertTrue(res["rate_limited"])
        self.assertEqual(res["retry_after_s"], 15.0)

    def test_headline_steady_state_matches_headline_server_and_validator_flags_429(self):
        primary = "primary.example.test"
        secondary = "secondary.example.test"
        dl_res = {
            "sustained_mbps": 140.0,
            "peak_mbps": 150.0,
            "stability_pct": 94.0,
            "samples": [(1.0, 140.0), (2.0, 140.0), (3.0, 140.0), (4.0, 140.0)],
            "total_bytes": 100 * 1024 * 1024,
            "duration_s": 8.0,
            "valid": True,
            "status": "partial",
            "rate_limited": True,
            "rate_limit_count": 2,
            "retry_after_s": 10.0,
            "errors": [{"direction": "down", "server": primary, "status": 429, "error": "HTTP 429 Too Many Requests"}],
        }
        sec_res = {
            "sustained_mbps": 420.0,
            "peak_mbps": 460.0,
            "samples": [380.0, 410.0, 425.0, 430.0, 420.0],
            "server": secondary,
            "total_bytes": 50 * 1024 * 1024,
            "duration_s": 1.0,
        }
        ul_res = {
            "sustained_mbps": 290.0,
            "peak_mbps": 295.0,
            "stability_pct": 99.0,
            "samples": [(1.0, 290.0), (2.0, 290.0), (3.0, 290.0)],
            "total_bytes": 280 * 1024 * 1024,
            "duration_s": 8.0,
            "valid": True,
            "status": "ok",
            "rate_limited": False,
            "rate_limit_count": 0,
            "server": "upload.example.test",
            "errors": [],
        }
        tester = PerformanceTester()
        idle = {"Cloudflare DNS": {"host": "1.1.1.1", "median_ms": 10.0, "type": "anycast", "reachable": True, "samples": [10.0]}}
        with patch("core.performance._HAS_PSUTIL", False), \
                patch.object(tester, "measure_all_targets", return_value=idle), \
                patch.object(tester, "measure_tool_ceiling", return_value=5000.0), \
                patch.object(tester, "select_best_endpoints", return_value=({"host": primary, "name": "Primary"}, {"host": secondary, "name": "Secondary"})), \
                patch.object(tester, "measure_download_stream", return_value=(dl_res, 11.0)), \
                patch.object(tester, "_measure_secondary_endpoint", return_value=sec_res), \
                patch.object(tester, "measure_upload_stream", return_value=(ul_res, 18.0)):
            perf = tester.test_all()

        speed = perf["speed"]
        self.assertEqual(speed["status"], "partial")
        self.assertEqual(speed["download"]["status"], "partial")
        self.assertTrue(speed["download"]["rate_limited"])
        self.assertEqual(speed["upload"]["status"], "ok")
        self.assertEqual(speed["headline_download_server"], secondary)
        self.assertEqual(speed["download_mbps"], 420.0)
        # Top-level download_samples and steady-state must match the headline server,
        # while speed["download"]["samples"] retains the primary server's own samples.
        self.assertEqual(speed["download_samples"], sec_res["samples"])
        self.assertEqual(speed["download_samples_server"], secondary)
        self.assertEqual(speed["download"]["samples"], dl_res["samples"])
        self.assertGreater(speed["steady_state_download_mbps"], 380.0)
        self.assertIs(speed["endpoints_agreement"], False)
        self.assertEqual(speed, recompute_speed_agreement_and_limit(speed))
        # Bookkeeping sums both download servers and upload cleanly.
        self.assertEqual(speed["bytes_downloaded"], dl_res["total_bytes"] + sec_res["total_bytes"])
        self.assertEqual(speed["bytes_uploaded"], ul_res["total_bytes"])
        self.assertEqual(speed["bytes_transferred"], speed["bytes_downloaded"] + speed["bytes_uploaded"])

        validated = validate_scan_results({"performance": perf})
        self.assertFalse(validated["data_quality"]["valid"])
        self.assertTrue(any("429" in i["issue"] for i in validated["data_quality"]["issues"]))

    def test_secondary_429_metadata_retained_and_flagged(self):
        primary = "primary.example.test"
        secondary = "secondary.example.test"
        dl_res = {
            "sustained_mbps": 200.0,
            "peak_mbps": 210.0,
            "stability_pct": 95.0,
            "samples": [(1.0, 200.0), (2.0, 200.0), (3.0, 200.0), (4.0, 200.0)],
            "total_bytes": 100 * 1024 * 1024,
            "duration_s": 8.0,
            "valid": True,
            "status": "ok",
            "rate_limited": False,
            "rate_limit_count": 0,
            "errors": [],
        }
        sec_res = {
            "sustained_mbps": 0.0,
            "peak_mbps": 0.0,
            "samples": [],
            "server": secondary,
            "total_bytes": 0,
            "duration_s": 0.0,
            "valid": False,
            "status": "invalid",
            "rate_limited": True,
            "rate_limit_count": 1,
            "retry_after_s": 25.0,
            "error": "HTTP 429 Too Many Requests",
        }
        ul_res = {
            "sustained_mbps": 150.0,
            "peak_mbps": 155.0,
            "stability_pct": 97.0,
            "samples": [(1.0, 150.0), (2.0, 150.0), (3.0, 150.0)],
            "total_bytes": 140 * 1024 * 1024,
            "duration_s": 8.0,
            "valid": True,
            "status": "ok",
            "rate_limited": False,
            "rate_limit_count": 0,
            "server": "upload.example.test",
            "errors": [],
        }
        tester = PerformanceTester()
        idle = {"Cloudflare DNS": {"host": "1.1.1.1", "median_ms": 10.0, "type": "anycast", "reachable": True, "samples": [10.0]}}
        with patch("core.performance._HAS_PSUTIL", False), \
                patch.object(tester, "measure_all_targets", return_value=idle), \
                patch.object(tester, "measure_tool_ceiling", return_value=5000.0), \
                patch.object(tester, "select_best_endpoints", return_value=({"host": primary, "name": "Primary"}, {"host": secondary, "name": "Secondary"})), \
                patch.object(tester, "measure_download_stream", return_value=(dl_res, 11.0)), \
                patch.object(tester, "_measure_secondary_endpoint", return_value=sec_res), \
                patch.object(tester, "measure_upload_stream", return_value=(ul_res, 18.0)):
            perf = tester.test_all()

        speed = perf["speed"]
        sec_detail = speed["server_details"][secondary]
        self.assertTrue(sec_detail["rate_limited"])
        self.assertEqual(sec_detail["status"], "invalid")
        self.assertEqual(sec_detail["rate_limit_count"], 1)
        self.assertEqual(sec_detail["retry_after_s"], 25.0)
        self.assertTrue(any(e.get("server") == secondary and e.get("status") == 429 for e in speed["errors"]))
        # Primary download and upload remain valid.
        self.assertTrue(speed["download"]["valid"])
        self.assertEqual(speed["download"]["mbps"], 200.0)
        self.assertTrue(speed["upload"]["valid"])
        self.assertEqual(speed["upload"]["mbps"], 150.0)

        validated = validate_scan_results({"performance": perf})
        self.assertFalse(validated["data_quality"]["valid"])
        self.assertTrue(any(i["field"] == f"performance.speed.server_details.{secondary}" for i in validated["data_quality"]["issues"]))

    def test_rate_limited_primary_uses_one_alternate_endpoint_and_informs_upload_profile(self):
        primary = "primary.example.test"
        alternate = "alternate.example.test"
        rl_dl = {
            "sustained_mbps": 0.0,
            "peak_mbps": 0.0,
            "stability_pct": 0.0,
            "samples": [],
            "total_bytes": 131072,
            "duration_s": 0.4,
            "valid": False,
            "status": "invalid",
            "rate_limited": True,
            "rate_limit_count": 2,
            "retry_after_s": 20.0,
            "errors": [{"direction": "down", "server": primary, "status": 429, "retry_after_s": 20.0, "error": "HTTP 429 Too Many Requests"}],
        }
        alt_dl = {
            "sustained_mbps": 420.0,
            "peak_mbps": 450.0,
            "stability_pct": 96.0,
            "samples": [(1.0, 410.0), (2.0, 420.0), (3.0, 425.0), (4.0, 420.0)],
            "total_bytes": 400 * 1024 * 1024,
            "duration_s": 8.0,
            "valid": True,
            "status": "ok",
            "rate_limited": False,
            "rate_limit_count": 0,
            "errors": [],
        }
        ul_res = {
            "sustained_mbps": 285.0,
            "peak_mbps": 292.0,
            "stability_pct": 98.0,
            "samples": [(1.0, 285.0), (2.0, 285.0), (3.0, 285.0)],
            "total_bytes": 280 * 1024 * 1024,
            "duration_s": 8.0,
            "valid": True,
            "status": "ok",
            "rate_limited": False,
            "rate_limit_count": 0,
            "server": alternate,
            "errors": [],
        }
        tester = PerformanceTester()
        tester.stream_duration = 8.0
        idle = {"Cloudflare DNS": {"host": "1.1.1.1", "median_ms": 10.0, "type": "anycast", "reachable": True, "samples": [10.0]}}
        scan_ctx = ScanContext(deadline_s=90.0)
        prev_ctx = _set_active_scan_context(scan_ctx)
        self.addCleanup(_set_active_scan_context, prev_ctx)
        with patch("core.performance._HAS_PSUTIL", False), \
                patch.object(tester, "measure_all_targets", return_value=idle), \
                patch.object(tester, "measure_tool_ceiling", return_value=5000.0), \
                patch.object(tester, "select_best_endpoints", return_value=({"host": primary, "name": "Primary"}, {"host": alternate, "name": "Alternate"})), \
                patch.object(tester, "measure_download_stream", side_effect=[(rl_dl, None), (alt_dl, 12.0)]) as dl_mock, \
                patch.object(tester, "_measure_secondary_endpoint") as sec_mock, \
                patch.object(tester, "measure_upload_stream", return_value=(ul_res, 18.0)) as ul_mock:
            perf = tester.test_all()

        self.assertEqual(dl_mock.call_count, 2)
        self.assertEqual(dl_mock.call_args_list[0].kwargs["endpoint"]["host"], primary)
        self.assertEqual(dl_mock.call_args_list[1].kwargs["endpoint"]["host"], alternate)
        sec_mock.assert_not_called()
        self.assertEqual(ul_mock.call_args.kwargs["download_mbps"], 420.0)

        speed = perf["speed"]
        self.assertTrue(speed["valid"])
        self.assertEqual(speed["status"], "partial")
        self.assertEqual(speed["download"]["server"], alternate)
        self.assertEqual(speed["download"]["status"], "ok")
        self.assertEqual(speed["headline_download_server"], alternate)
        self.assertEqual(speed["download_samples_server"], alternate)
        self.assertEqual(speed["download_samples"], alt_dl["samples"])
        self.assertEqual(speed["download_mbps"], 420.0)
        self.assertGreater(speed["steady_state_download_mbps"], 400.0)
        self.assertIsNone(speed["endpoints_agreement"])
        self.assertEqual(speed["probable_limit"], "indeterminato")
        self.assertEqual(speed["bytes_downloaded"], rl_dl["total_bytes"] + alt_dl["total_bytes"])
        self.assertEqual(speed["download_duration_s"], 8.4)
        self.assertEqual(speed["bytes_transferred"], speed["bytes_downloaded"] + ul_res["total_bytes"])
        self.assertTrue(speed["server_details"][primary]["rate_limited"])
        self.assertFalse(speed["server_details"][primary]["valid"])
        self.assertEqual(speed["server_details"][primary]["retry_after_s"], 20.0)
        self.assertEqual(speed["server_details"][primary]["bytes"], rl_dl["total_bytes"])
        self.assertTrue(any(e.get("server") == primary and e.get("status") == 429 for e in speed["errors"]))
        self.assertEqual(speed, recompute_speed_agreement_and_limit(speed))

        validated = validate_scan_results({"performance": perf})
        self.assertFalse(validated["data_quality"]["valid"])
        self.assertTrue(any(i["field"] == f"performance.speed.server_details.{primary}" for i in validated["data_quality"]["issues"]))

    def test_rate_limited_primary_skips_alternate_when_scan_budget_insufficient(self):
        primary = "primary.example.test"
        alternate = "alternate.example.test"
        rl_dl = {
            "sustained_mbps": 0.0,
            "peak_mbps": 0.0,
            "stability_pct": 0.0,
            "samples": [],
            "total_bytes": 0,
            "duration_s": 0.4,
            "valid": False,
            "status": "invalid",
            "rate_limited": True,
            "rate_limit_count": 1,
            "retry_after_s": 30.0,
            "errors": [{"direction": "down", "server": primary, "status": 429, "error": "HTTP 429 Too Many Requests"}],
        }
        ul_res = {
            "sustained_mbps": 200.0,
            "peak_mbps": 205.0,
            "stability_pct": 95.0,
            "samples": [(1.0, 200.0), (2.0, 200.0), (3.0, 200.0)],
            "total_bytes": 190 * 1024 * 1024,
            "duration_s": 8.0,
            "valid": True,
            "status": "ok",
            "rate_limited": False,
            "rate_limit_count": 0,
            "server": primary,
            "errors": [],
        }
        tester = PerformanceTester()
        tester.stream_duration = 8.0
        idle = {"Cloudflare DNS": {"host": "1.1.1.1", "median_ms": 10.0, "type": "anycast", "reachable": True, "samples": [10.0]}}
        scan_ctx = ScanContext(deadline_s=10.0)
        prev_ctx = _set_active_scan_context(scan_ctx)
        self.addCleanup(_set_active_scan_context, prev_ctx)
        with patch("core.performance._HAS_PSUTIL", False), \
                patch.object(tester, "measure_all_targets", return_value=idle), \
                patch.object(tester, "measure_tool_ceiling", return_value=5000.0), \
                patch.object(tester, "select_best_endpoints", return_value=({"host": primary, "name": "Primary"}, {"host": alternate, "name": "Alternate"})), \
                patch.object(tester, "measure_download_stream", return_value=(rl_dl, None)) as dl_mock, \
                patch.object(tester, "measure_upload_stream", return_value=(ul_res, 18.0)) as ul_mock:
            perf = tester.test_all()

        dl_mock.assert_called_once()
        self.assertIsNone(ul_mock.call_args.kwargs["download_mbps"])
        speed = perf["speed"]
        self.assertFalse(speed["valid"])
        self.assertEqual(speed["status"], "invalid")
        self.assertTrue(speed["download"]["rate_limited"])
        self.assertEqual(speed["download"]["server"], primary)

    def test_rate_limited_primary_and_short_burst_alternate_stay_invalid(self):
        primary = "primary.example.test"
        alternate = "alternate.example.test"
        rl_dl = {
            "sustained_mbps": 0.0,
            "peak_mbps": 0.0,
            "stability_pct": 0.0,
            "samples": [],
            "total_bytes": 65536,
            "duration_s": 0.3,
            "valid": False,
            "status": "invalid",
            "rate_limited": True,
            "rate_limit_count": 2,
            "errors": [{"direction": "down", "server": primary, "status": 429, "error": "HTTP 429 Too Many Requests"}],
        }
        short_alt = {
            "sustained_mbps": 350.0,
            "peak_mbps": 360.0,
            "stability_pct": 0.0,
            "samples": [(0.1, 350.0)],
            "total_bytes": 512 * 1024,
            "duration_s": 0.1,
            "valid": False,
            "status": "invalid",
            "rate_limited": False,
            "rate_limit_count": 0,
            "errors": [],
        }
        ul_res = {
            "sustained_mbps": 200.0,
            "peak_mbps": 205.0,
            "stability_pct": 95.0,
            "samples": [(1.0, 200.0), (2.0, 200.0), (3.0, 200.0)],
            "total_bytes": 190 * 1024 * 1024,
            "duration_s": 8.0,
            "valid": True,
            "status": "ok",
            "rate_limited": False,
            "rate_limit_count": 0,
            "server": alternate,
            "errors": [],
        }
        tester = PerformanceTester()
        tester.stream_duration = 8.0
        idle = {"Cloudflare DNS": {"host": "1.1.1.1", "median_ms": 10.0, "type": "anycast", "reachable": True, "samples": [10.0]}}
        with patch("core.performance._HAS_PSUTIL", False), \
                patch.object(tester, "measure_all_targets", return_value=idle), \
                patch.object(tester, "measure_tool_ceiling", return_value=5000.0), \
                patch.object(tester, "select_best_endpoints", return_value=({"host": primary, "name": "Primary"}, {"host": alternate, "name": "Alternate"})), \
                patch.object(tester, "measure_download_stream", side_effect=[(rl_dl, None), (short_alt, None)]) as dl_mock, \
                patch.object(tester, "measure_upload_stream", return_value=(ul_res, 18.0)):
            perf = tester.test_all()

        self.assertEqual(dl_mock.call_count, 2)
        speed = perf["speed"]
        self.assertFalse(speed["valid"])
        self.assertEqual(speed["status"], "invalid")
        self.assertIsNone(speed["download_mbps"])
        self.assertFalse(speed["download"]["valid"])
        self.assertTrue(speed["server_details"][primary]["rate_limited"])
        self.assertFalse(speed["server_details"][alternate]["valid"])
        self.assertEqual(speed["bytes_downloaded"], rl_dl["total_bytes"] + short_alt["total_bytes"])

    def test_invalid_non_429_speed_result_is_flagged_while_retaining_valid_direction(self):
        report = {
            "performance": {
                "speed": {
                    "valid": False,
                    "status": "invalid",
                    "invalid_reason": "Download insufficiente (< 2 MB trasferiti: 0.0 MB)",
                    "download_mbps": None,
                    "download_peak_mbps": None,
                    "upload_mbps": 290.0,
                    "upload_peak_mbps": 295.0,
                    "download": {
                        "server": "primary.example.test",
                        "valid": False,
                        "status": "invalid",
                        "invalid_reason": "Download insufficiente (< 2 MB trasferiti: 0.0 MB)",
                        "bytes": 0,
                        "duration_s": 8.0,
                    },
                    "upload": {
                        "server": "upload.example.test",
                        "valid": True,
                        "status": "ok",
                        "mbps": 290.0,
                        "peak_mbps": 295.0,
                        "bytes": 280 * 1024 * 1024,
                        "duration_s": 8.0,
                    },
                }
            }
        }
        validated = validate_scan_results(report)
        self.assertFalse(validated["data_quality"]["valid"])
        fields = [i["field"] for i in validated["data_quality"]["issues"]]
        self.assertIn("performance.speed.download", fields)
        self.assertNotIn("performance.speed.upload", fields)
        # Valid independent upload measurement is retained intact.
        self.assertEqual(validated["performance"]["speed"]["upload"]["mbps"], 290.0)
        self.assertEqual(validated["performance"]["speed"]["upload_mbps"], 290.0)


@unittest.skipUnless(shutil.which("openssl"), "openssl is required for real TLS loopback test")
class HttpsUnderScanContextTests(unittest.TestCase):
    def test_https_download_and_upload_work_inside_active_scan_context(self):
        tmpdir = tempfile.mkdtemp(prefix="netprobe_tls_test_")
        self.addCleanup(shutil.rmtree, tmpdir, True)
        cert_path = os.path.join(tmpdir, "localhost.pem")
        key_path = os.path.join(tmpdir, "localhost.key")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", key_path, "-out", cert_path, "-days", "1",
                "-subj", "/CN=localhost",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        chunk = b"a" * (128 * 1024)

        class TlsStubHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(chunk) * 24))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    for _ in range(24):
                        self.wfile.write(chunk)
                except OSError:
                    pass

            def do_POST(self):
                remaining = int(self.headers.get("Content-Length", "0"))
                try:
                    while remaining > 0:
                        data = self.rfile.read(min(remaining, 65536))
                        if not data:
                            break
                        remaining -= len(data)
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ssl.load_cert_chain(certfile=cert_path, keyfile=key_path)
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TlsStubHandler)
        httpd.socket = server_ssl.wrap_socket(httpd.socket, server_side=True)
        port = httpd.server_port
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)

        # Trust only the temporary cert via SSL_CERT_FILE so ssl.create_default_context()
        # keeps full CERT_REQUIRED + check_hostname=True verification enabled.
        observed_contexts = []
        orig_create_default_context = ssl.create_default_context

        def checking_create_default_context(*args, **kwargs):
            sctx = orig_create_default_context(*args, **kwargs)
            observed_contexts.append((sctx.verify_mode, sctx.check_hostname))
            return sctx

        scan_ctx = ScanContext(deadline_s=30.0)
        prev_ctx = _set_active_scan_context(scan_ctx)
        self.addCleanup(_set_active_scan_context, prev_ctx)

        with patch.dict(os.environ, {"SSL_CERT_FILE": cert_path}), \
                patch("ssl.create_default_context", side_effect=checking_create_default_context):
            tester = PerformanceTester()
            tester.speed_host = "127.0.0.1"
            tester.speed_port = port
            tester.speed_scheme = "https"
            tester.warmup_duration = 0.05
            ep = {
                "host": "127.0.0.1",
                "port": port,
                "scheme": "https",
                "path": "/100MB.bin",
                "is_dynamic": False,
            }
            with patch.object(tester, "ping_host", return_value={}):
                dl_stats, _ = tester.measure_download_stream(duration=0.6, workers=2, endpoint=ep)
                ul_stats, _ = tester.measure_upload_stream(duration=0.6, workers=2)

        self.assertGreaterEqual(len(observed_contexts), 2)
        for verify_mode, check_hostname in observed_contexts:
            self.assertEqual(verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(check_hostname)
        self.assertTrue(dl_stats["valid"], msg=dl_stats.get("errors"))
        self.assertEqual(dl_stats["status"], "ok")
        self.assertGreaterEqual(dl_stats["total_bytes"], 2 * 1024 * 1024)
        self.assertEqual(dl_stats["errors"], [])
        self.assertTrue(ul_stats["valid"], msg=ul_stats.get("errors"))
        self.assertEqual(ul_stats["status"], "ok")
        self.assertGreaterEqual(ul_stats["total_bytes"], 2 * 1024 * 1024)
        self.assertEqual(ul_stats["errors"], [])


if __name__ == "__main__":
    unittest.main()
