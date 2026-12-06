import contextlib
import io
import os
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

import dns.resolver

from cli.terminal_ui import TerminalUI
from core.dnssec_validator import validate_dnssec_resolvers
from core.lan_scanner import LanScanner
from core.performance import PerformanceTester, recompute_speed_agreement_and_limit


from core.i18n import set_language


def setUpModule():
    set_language("it")


def tearDownModule():
    set_language()


class TestSpeedEndpoints(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.tester = PerformanceTester()
        self.cloudflare = self.tester.CANDIDATE_DOWNLOAD_ENDPOINTS[0]
        self.mirror = self.tester.CANDIDATE_DOWNLOAD_ENDPOINTS[-1]
        self.stream_result = {
            "sustained_mbps": 100.0, "peak_mbps": 105.0, "stability_pct": 99.0,
            "samples": [], "total_bytes": 4 * 1024 * 1024, "duration_s": 1.0,
        }

    def run_speed_test(self):
        idle = {"Cloudflare DNS": {"host": "1.1.1.1", "median_ms": 10.0}}
        with patch("core.performance._HAS_PSUTIL", False), \
                patch.object(self.tester, "measure_all_targets", return_value=idle), \
                patch.object(self.tester, "measure_tool_ceiling", return_value=1000.0), \
                patch.object(self.tester, "ping_host", return_value={}):
            return self.tester.test_all()["speed"]

    def test_preflight_routes_mirror_get_and_cloudflare_post(self):
        def preflight(request, timeout):
            if request.full_url == self.mirror["probe_url"]:
                return contextlib.nullcontext(Mock(status=206))
            raise OSError("Unreachable in fixture")

        response = Mock(status=200)
        response.getheader.return_value = "close"

        def read_chunk(buffer):
            time.sleep(0.001)
            return len(buffer)

        response.readinto.side_effect = read_chunk
        download_conn = Mock()
        download_conn.getresponse.return_value = response
        upload_conn = Mock()
        upload_conn.sock.send.side_effect = len
        upload_conn.getresponse.return_value = Mock(status=403, reason="Fixture rejection")
        upload_conn.getresponse.return_value.read.return_value = b""
        self.tester.stream_duration = 0.3
        self.tester.warmup_duration = 0.05

        with patch("urllib.request.urlopen", side_effect=preflight), \
                patch("http.client.HTTPConnection", return_value=download_conn) as download, \
                patch("http.client.HTTPSConnection", return_value=upload_conn) as upload, \
                patch.object(self.tester, "_measure_secondary_endpoint") as secondary:
            speed = self.run_speed_test()

        download.assert_called_with(self.mirror["host"], self.mirror["port"], timeout=5)
        self.assertEqual(download_conn.request.call_args.args[:2], ("GET", self.mirror["path"]))
        self.assertEqual(upload.call_args.args, (self.cloudflare["host"], 443))
        upload_conn.putrequest.assert_called_with("POST", "/__up")
        secondary.assert_not_called()
        self.assertEqual(speed["download"]["server"], self.mirror["host"])
        self.assertEqual(speed["upload"]["server"], self.cloudflare["host"])
        self.assertTrue(speed["download"]["valid"])
        self.assertEqual(speed["download_servers"], [self.mirror["host"]])
        self.assertIsNone(speed["endpoints_agreement"])

    def test_secondary_measurement_requires_valid_download(self):
        secondary = self.tester.CANDIDATE_DOWNLOAD_ENDPOINTS[1]
        comparison = dict(self.stream_result, server=secondary["host"],
                          sustained_mbps=150.0, peak_mbps=160.0, samples=[98.0] * 4)
        for metadata, expected in (({}, True), ({"valid": True}, True),
                                   ({"valid": False}, False), ({"total_bytes": 1}, False)):
            with self.subTest(metadata=metadata), \
                    patch.object(self.tester, "select_best_endpoints", return_value=(self.mirror, secondary)), \
                    patch.object(self.tester, "measure_download_stream",
                                 return_value=(dict(self.stream_result, **metadata), None)), \
                    patch.object(self.tester, "measure_upload_stream", return_value=(self.stream_result, None)), \
                    patch.object(self.tester, "_measure_secondary_endpoint", return_value=comparison) as measure:
                speed = self.run_speed_test()
                if expected:
                    measure.assert_called_once_with(endpoint=secondary)
                    self.assertEqual(speed["download_mbps"], 150.0)
                    self.assertEqual(speed["download_peak_mbps"], 160.0)
                    self.assertEqual(speed["headline_download_server"], secondary["host"])
                    self.assertEqual(speed["download"]["mbps"], 100.0)
                    self.assertEqual(speed["servers_used"], [self.mirror["host"], secondary["host"], self.cloudflare["host"]])
                    self.assertEqual(speed["server_details"][secondary["host"]]["samples"], [98.0] * 4)
                    self.assertEqual(speed["bytes_transferred"], 3 * self.stream_result["total_bytes"])
                    self.assertIs(speed["endpoints_agreement"], True)
                    self.assertEqual(speed, recompute_speed_agreement_and_limit(speed))
                else:
                    measure.assert_not_called()
                    self.assertIsNone(speed["endpoints_agreement"])

    def test_recompute_with_legacy_or_incomplete_endpoint_metadata(self):
        primary = self.mirror["host"]
        secondary = self.cloudflare["host"]
        speed = {"download_mbps": 200.0, "servers_used": [primary, secondary],
                 "server_details": {primary: {"download_sustained_mbps": 100.0},
                                    secondary: {"download_sustained_mbps": 200.0}}}
        result = recompute_speed_agreement_and_limit(speed)
        self.assertIs(result["endpoints_agreement"], False)
        self.assertEqual(result["steady_state_download_mbps"], 100.0)
        self.assertEqual(result["probable_limit"], "server")
        for metadata in (
            {"server_details": {}},
            {"server_details": {secondary: {"download_sustained_mbps": 200.0}}},
            {"server_details": {secondary: {"valid": False, "download_sustained_mbps": 100.0}}},
            {"server_details": {secondary: {"download_sustained_mbps": 0.0}}},
            {"download_servers": [primary]},
            {"download_servers": [primary, primary]},
            {"valid": False},
        ):
            with self.subTest(metadata=metadata):
                result = recompute_speed_agreement_and_limit(dict(speed, **metadata))
                self.assertIsNone(result["endpoints_agreement"])
                self.assertEqual(result["probable_limit"], "indeterminato")


class TestDNSAddressFamilies(unittest.TestCase):
    def test_dnssec_binds_each_resolver_with_a_compatible_source(self):
        v4, v6 = "192.0.2.53", "2001:db8::53"
        control = "2001:db8::54"
        for source, expected in (("192.0.2.10", {v4: "192.0.2.10", v6: None, control: None}),
                                 ("2001:db8::10", {v4: None, v6: "2001:db8::10", control: "2001:db8::10"})):
            calls = []

            def resolver():
                instance = Mock()

                def resolve(zone, record_type, source=None):
                    calls.append((instance.nameservers[0], zone, source))
                    if zone == "fallback.test":
                        raise dns.resolver.NXDOMAIN()
                    return MagicMock(response=None)

                instance.resolve.side_effect = resolve
                return instance

            with self.subTest(source=source), patch("dns.resolver.Resolver", side_effect=resolver):
                result = validate_dnssec_resolvers(
                    [v4, v6], good_zone="good.test", broken_zone="broken.test",
                    fallback_broken_zone="fallback.test", control_servers=[control], source=source,
                )
                self.assertTrue(result["control_verified"])
                self.assertEqual(result["overall_status"], "VALIDANTE")
                self.assertEqual({ip for ip, _, _ in calls}, set(expected))
                for ip, _, bind in calls:
                    self.assertEqual(bind, expected[ip])

    def test_benchmark_preserves_mixed_list_for_os_source_selection(self):
        scanner = LanScanner()
        scanner._primary_ip = "192.0.2.10"
        for resolvers, expected in ((["192.0.2.53", "2001:db8::53"], None),
                                    (["192.0.2.53"], scanner._primary_ip)):
            with self.subTest(resolvers=resolvers), \
                    patch("dns.resolver.Resolver") as resolver, \
                    patch("core.lan_scanner.validate_dnssec_resolvers", return_value={}) as dnssec:
                result = scanner.benchmark_dns(resolvers)
                self.assertEqual(resolver.return_value.nameservers, resolvers)
                self.assertIsNotNone(result["system_resolver_latency_ms"])
                self.assertEqual(len(resolver.return_value.resolve.call_args_list), 4)
                for call in resolver.return_value.resolve.call_args_list:
                    self.assertEqual(call.kwargs["source"], expected)
                dnssec.assert_called_once_with(resolvers, timeout=0.5, source=scanner._primary_ip)


class TestSpeedErrorRendering(unittest.TestCase):
    def test_direction_takes_precedence_and_phase_is_a_legacy_fallback(self):
        errors = [
            {"direction": "up", "phase": "ignored", "status": 403, "error": "Rejected"},
            {"phase": "download", "error": "Legacy error"},
            {"error": "Missing direction"},
        ]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            TerminalUI(no_color=True).render_full_report({"performance": {"speed": {"errors": errors}}})
        self.assertIn("up HTTP 403 (Rejected)", output.getvalue())
        self.assertIn("download: Legacy error", output.getvalue())
        self.assertIn("stream: Missing direction", output.getvalue())
