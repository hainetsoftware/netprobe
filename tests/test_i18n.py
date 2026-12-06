"""Exercise the language decision and the normal presentation entry points."""
import contextlib
import copy
from http.server import ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.request import Request, urlopen

from textual.widgets import Button, Label

from core.i18n import resolve_language, set_language, t
from core.storage import StorageManager
from netprobe import export_report
from old.gui.web.server import NetProbeDataCache, NetProbeHTTPRequestHandler
from tui.app import NetProbeTUIApp


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "real_wifi_fttc.anon.json"


class LocaleTests(unittest.TestCase):
    def test_explicit_locale_stops_at_first_signal(self):
        for value, expected in (
            ("it-IT", "it"), ("it_CH.UTF-8@euro", "it"), ("en-US", "en"),
            ("en_GB.UTF-8", "en"), ("fr_FR", "en"), ("C.UTF-8", "en"), ("POSIX", "en"),
        ):
            with self.subTest(value=value):
                self.assertEqual(resolve_language({"LC_ALL": value, "LC_MESSAGES": "it_IT"}), expected)
        self.assertEqual(resolve_language({"LC_ALL": "", "LC_MESSAGES": "it_IT", "LANG": "en"}), "it")
        self.assertEqual(resolve_language({"LANG": "it_IT"}), "it")

    @patch("core.i18n.locale.getlocale", return_value=(None, None))
    def test_native_fallback_and_unavailable_locale(self, _):
        with patch("core.i18n._native_locale", return_value="it-CH") as native:
            self.assertEqual(resolve_language({}, "darwin"), "it")
            native.assert_called_once_with("darwin")
        with patch("core.i18n._native_locale", return_value=None):
            self.assertEqual(resolve_language({}, "darwin"), "en")
        self.assertEqual(resolve_language({}, "linux"), "en")

    def test_cli_help_and_argument_errors(self):
        for locale, usage, option, argument, missing in (
            ("it_IT.UTF-8", "uso:", "opzioni:", "argomenti non riconosciuti", "è richiesto un argomento"),
            ("en_GB", "usage:", "options:", "unrecognized arguments", "expected one argument"),
            ("xx_YY", "usage:", "options:", "unrecognized arguments", "expected one argument"),
        ):
            with self.subTest(locale=locale):
                env = dict(os.environ, LC_ALL=locale)
                run = lambda flag: subprocess.run(
                    [sys.executable, str(ROOT / "netprobe.py"), flag],
                    env=env, capture_output=True, text=True, check=False,
                )
                help_result = run("--help")
                self.assertEqual(help_result.returncode, 0)
                self.assertIn(usage, help_result.stdout)
                self.assertTrue(option in help_result.stdout or (
                    option == "options:" and "optional arguments:" in help_result.stdout
                ))
                self.assertIn("--non-interactive", help_result.stdout)
                for flag, error in (("--invalid-flag", argument), ("--export", missing)):
                    failed = run(flag)
                    self.assertEqual(failed.returncode, 2)
                    self.assertIn(error, failed.stderr)


class PresentationTests(unittest.TestCase):
    def tearDown(self):
        set_language()

    def test_cli_fixture_report_is_identical_in_json_mode(self):
        from netprobe import main
        from core.access_performance import analyze_access_performance

        data = json.loads(FIXTURE.read_text())
        data["estimations"]["access_performance"] = analyze_access_performance(
            data["lan"], data["wan"], data["performance"], data["estimations"]["physical_medium"],
        )
        machine_reports = []
        for language, header in (("it", "Condizioni di accesso e prestazioni"), ("en", "Access conditions and performance")):
            set_language(language)
            for json_output in (False, True):
                with self.subTest(language=language, json_output=json_output), contextlib.ExitStack() as stack:
                    stack.enter_context(patch("core.bootstrap.ensure_dependencies"))
                    stack.enter_context(patch("core.privileges.announce_restrictions"))
                    stack.enter_context(patch("core.ingestion.ingest_report"))
                    stack.enter_context(patch("core.platform_info.get_system_summary", return_value=copy.deepcopy(data["system"])))
                    stack.enter_context(patch("core.lan_scanner.LanScanner")).return_value.scan_all.return_value = copy.deepcopy(data["lan"])
                    stack.enter_context(patch("core.wan_probe.WanProbe")).return_value.probe_all.return_value = copy.deepcopy(data["wan"])
                    stack.enter_context(patch("core.ixp_analyzer.IXPAnalyzer")).return_value.analyze_ixp_and_bng.return_value = copy.deepcopy(data["ixp"])
                    stack.enter_context(patch("core.performance.PerformanceTester")).return_value.test_all.return_value = copy.deepcopy(data["performance"])
                    stack.enter_context(patch("core.estimators.NetworkEstimator")).return_value.calculate_all.return_value = copy.deepcopy(data["estimations"])
                    argv = ["netprobe.py", "--quick", "--non-interactive", "--no-color"]
                    if json_output:
                        argv.append("--json")
                    stack.enter_context(patch.object(sys, "argv", argv))
                    output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    main()
                    content = output.getvalue()
                    if json_output:
                        report = json.loads(content)
                        report.pop("timestamp")
                        report.pop("formatted_time")
                        machine_reports.append(report)
                    else:
                        self.assertIn(header.upper(), content)
                        self.assertIn(t("Sistema & Interfaccia Attiva").upper(), content.upper())
        self.assertEqual(len(machine_reports), 2)
        self.assertEqual(machine_reports[0], machine_reports[1])

    def test_http_and_offline_reports_use_host_language(self):
        data = {"system": {"hostname": "A < B </script>"}, "formatted_time": "00:00"}
        with tempfile.TemporaryDirectory() as directory:
            for language, browser, label in (("it", "en-US", "Scansione rapida"), ("en", "it-IT", "Quick scan")):
                with self.subTest(language=language):
                    set_language(language)
                    with patch.object(NetProbeDataCache, "_instance", NetProbeDataCache()):
                        with ThreadingHTTPServer(("127.0.0.1", 0), NetProbeHTTPRequestHandler) as server:
                            server_worker = Thread(target=server.serve_forever)
                            server_worker.start()
                            try:
                                url = "http://127.0.0.1:" + str(server.server_port)
                                with urlopen(Request(url, headers={"Accept-Language": browser}), timeout=5) as response:
                                    self.assertEqual(response.headers["Content-Language"], language)
                                    page = response.read().decode("utf-8")
                                    self.assertIn(label, page)
                                    self.assertIn(f'<html lang="{language}">', page)
                                with urlopen(url + "/api/status", timeout=5) as response:
                                    state = json.load(response)
                                    self.assertEqual(state["phase"], "idle")
                                    self.assertEqual(state["message"], "Pronto" if language == "it" else "Ready")
                            finally:
                                server.shutdown()
                                server_worker.join()
                    report = Path(directory) / "report.html"
                    export_report(data, str(report))
                    page = report.read_text(encoding="utf-8")
                    self.assertIn(f'<html lang="{language}">', page)
                    self.assertIn(label, page)
                    self.assertNotIn('<script src=', page)
                    preloaded = page.split("window.PRELOADED_NETPROBE_DATA = ", 1)[1].split(";</script>", 1)[0]
                    self.assertEqual(json.loads(preloaded), data)


class TextualLanguageTests(unittest.IsolatedAsyncioTestCase):
    async def test_language_at_normal_and_narrow_widths(self):
        self.addCleanup(set_language)
        for language, labels in (
            ("it", ("Pronto.", "Rapida", "GESTIONE", "Fase:", "Errore durante la scansione")),
            ("en", ("Ready.", "Quick", "MANAGEMENT", "Phase:", "Scan failed")),
        ):
            set_language(language)
            for size in ((120, 40), (80, 24)):
                with self.subTest(language=language, size=size), tempfile.TemporaryDirectory() as directory:
                    storage = StorageManager(Path(directory) / "test.db")
                    app = NetProbeTUIApp(storage=storage)
                    ready, quick, menu, phase, error = labels
                    async with app.run_test(size=size) as pilot:
                        status = app.query_one("#status-label", Label)
                        self.assertIn(ready, status.render_line(0).text)
                        self.assertIn(quick, str(app.query_one("#btn-quick", Button).label))
                        await pilot.press("M")
                        self.assertIn(menu, str(app.screen.query(Label).first().render()))
                        button = app.screen.query_one("#manage-5", Button)
                        self.assertLessEqual(len(str(button.label)), button.content_region.width)
                        await pilot.press("q")
                        app._on_scan_start(quick=True)
                        self.assertIn(phase, status.render_line(0).text)
                        app._on_scan_error("fixture error")
                        self.assertIn(error, status.render_line(0).text)
