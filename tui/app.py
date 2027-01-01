"""
Applicazione principale TUI moderna Textual per NetProbe di Hai Network.
Fornisce una dashboard reattiva, resiliente al ridimensionamento e navigabile a schede.
Supporta esecuzione asincrona non-bloccante tramite worker background thread.
"""

from core.build_info import snapshot_token
from core.i18n import t
from ui.localization import localize_bindings, theme_label

import os
import sys
import time
import json
import sqlite3
import logging
import threading
from core.ingestion import ingest_report
from core.scan_eta import ScanEtaEstimator
from core.scan_runner import FULL_SCAN_DEADLINE_S, run_full_scan, stage_label
from core.storage import StorageManager, THEMES
from ui.menu import ManagementMenu
from typing import Optional, Dict, Any, List

from rich.console import Group
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.events import Resize
from textual.theme import Theme
from textual.widgets import Header, Footer, TabbedContent, TabPane, Button, ProgressBar, Label, DataTable
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.reactive import reactive

from core.platform_info import get_system_summary
from core.lan_scanner import LanScanner
from core.wan_probe import WanProbe
from core.ixp_analyzer import IXPAnalyzer
from core.performance import PerformanceTester
from core.estimators import NetworkEstimator
from core.validators import validate_scan_results
from core.provenance import build_field_provenance
from tui.views import (
    DashboardView,
    WifiView,
    EthernetView,
    LanView,
    WanView,
    PerformanceView,
    MediumView,
    IxpView,
    DevicesView
)

TAB_IDS: List[str] = [
    "tab-dashboard",
    "tab-wifi",
    "tab-ethernet",
    "tab-lan",
    "tab-wan",
    "tab-performance",
    "tab-medium",
    "tab-ixp",
    "tab-devices",
]

CUSTOM_THEMES: List[Theme] = [
    Theme(name="midnight-slate", primary="#9bb8ce", secondary="#718ba3", accent="#9bb8ce",
          foreground="#f1f5f9", background="#0b0f17", surface="#131b26", panel="#202d3d",
          success="#54c78a", warning="#f5ba56", error="#f08d91", dark=True),
    Theme(name="monochrome-light", primary="#303030", secondary="#505050", accent="#202020",
          foreground="#111111", background="#ffffff", surface="#f2f2f2", panel="#e2e2e2", dark=False),
    Theme(name="oled-black", primary="#b8c8d8", secondary="#8999aa", accent="#ffffff",
          foreground="#eeeeee", background="#000000", surface="#000000", panel="#101010", dark=True),
    Theme(name="nordic-frost", primary="#88c0d0", secondary="#81a1c1", accent="#8fbcbb",
          foreground="#eceff4", background="#2e3440", surface="#3b4252", panel="#434c5e", dark=True),
    Theme(name="daylight-paper", primary="#0369a1", secondary="#334155", accent="#0284c7",
          foreground="#0f172a", background="#f8fafc", surface="#ffffff", panel="#cbd5e1",
          success="#15803d", warning="#b45309", error="#b91c1c", dark=False),
    Theme(name="obsidian-contrast", primary="#38bdf8", secondary="#cbd5e1", accent="#fbbf24",
          foreground="#ffffff", background="#000000", surface="#0a0e14", panel="#334155",
          success="#4ade80", warning="#facc15", error="#f87171", dark=True),
]


class NetProbeHeader(Header):
    def __init__(self) -> None:
        super().__init__(show_clock=True)
        self._snapshot = snapshot_token() or "—"
        self._badge = Label(self._snapshot, id="snapshot-badge", markup=False)

    def compose(self) -> ComposeResult:
        *leading, clock = super().compose()
        yield from leading
        yield self._badge
        yield clock

    def on_resize(self, event: Resize) -> None:
        width = event.size.width
        self._badge.display = width >= 56
        self._badge.update(t("Snapshot {0}", self._snapshot) if width >= 72 else self._snapshot)


class NetProbeTUIApp(App):
    """Applicazione TUI moderna Textual per NetProbe di Hai Network."""

    TITLE = "NetProbe · Hai Network"
    SUB_TITLE = 'Advanced LAN & Internet Intelligence and Estimation Suite'
    CSS_PATH = "style.tcss"
    ENABLE_COMMAND_PALETTE = False

    BINDINGS = [
        Binding("q", "quit", 'Esci'),
        Binding("space", "start_full_scan", 'Completa'),
        Binding("s", "start_full_scan", 'Completa', show=False),
        Binding("r", "start_quick_scan", 'Rapida'),
        Binding("e", "export_report", 'Esporta'),
        Binding("m", "management", 'Gestione'),
        Binding("M", "management", 'Gestione', show=False),
        Binding("t", "toggle_theme", 'Tema'),
        Binding("T", "toggle_theme", 'Tema', show=False),
        Binding("left", "previous_tab", 'Scheda Prec.', show=False),
        Binding("h", "previous_tab", 'Scheda Prec.', show=False),
        Binding("right", "next_tab", 'Scheda Succ.', show=False),
        Binding("l", "next_tab", 'Scheda Succ.', show=False),
        Binding("up", "scroll_up", 'Scorri Su', show=False),
        Binding("k", "scroll_up", 'Scorri Su', show=False),
        Binding("down", "scroll_down", 'Scorri Giù', show=False),
        Binding("j", "scroll_down", 'Scorri Giù', show=False),
        Binding("1", "tab_1", 'Sintesi', show=False),
        Binding("2", "tab_2", "Wi-Fi", show=False),
        Binding("3", "tab_3", "Ethernet", show=False),
        Binding("4", "tab_4", "LAN", show=False),
        Binding("5", "tab_5", "WAN", show=False),
        Binding("6", "tab_6", 'Performance', show=False),
        Binding("7", "tab_7", 'Mezzo Fisico', show=False),
        Binding("8", "tab_8", "IXP", show=False),
        Binding("9", "tab_9", 'Dispositivi', show=False),
    ]

    def __init__(self, initial_data: Optional[Dict[str, Any]] = None, auto_scan: bool = False, storage=None):
        super().__init__()
        localize_bindings(self)
        self.sub_title = t(self.SUB_TITLE)
        self.storage = storage
        self.cache_error = None
        if self.storage is None:
            try:
                self.storage = StorageManager()
            except Exception as error:
                self.cache_error = str(error)
                logging.getLogger(__name__).debug("Telemetry cache unavailable: %s", error)
        self.initial_data = initial_data
        self.auto_scan = auto_scan
        self.is_scanning = False
        self.scan_data = initial_data
        self.scan_start_time: Optional[float] = None
        self.scan_deadline_s: float = FULL_SCAN_DEADLINE_S
        self._scan_timer = None
        self._scan_quick = False
        self._scan_status_message = ""
        self._scan_progress = 0
        self._scan_run_id = 0
        self._scan_cancel_event: Optional[threading.Event] = None
        self._scan_eta: Optional[ScanEtaEstimator] = None
        for custom_theme in CUSTOM_THEMES:
            self.register_theme(custom_theme)
        try:
            self.theme = self.storage.get_theme() if self.storage else THEMES[0]
        except Exception as error:
            logging.getLogger(__name__).debug("Telemetry theme unavailable: %s", error)
            self.theme = THEMES[0]

    def compose(self) -> ComposeResult:
        yield NetProbeHeader()
        with Container(id="hero-bar"):
            with Horizontal(id="action-buttons"):
                yield Button(f"▶ {t('Completa')}", id="btn-full", classes="scan-button")
                yield Button(f"⚡ {t('Rapida')}", id="btn-quick", classes="scan-button")
                yield Label("", id="interface-badge", markup=False)
            with Vertical(id="status-container"):
                with Horizontal(id="status-row"):
                    yield Label(t("Pronto. Seleziona un'azione per iniziare."), id="status-label", markup=False)
                    yield Label("", id="status-eta", markup=False)
                yield ProgressBar(id="progress-bar", total=100, show_eta=False)
        with TabbedContent(id="tabs"):
            with TabPane(f"1 {t('Sintesi')}", id="tab-dashboard"):
                yield DashboardView(id="view-dashboard")
            with TabPane("2 Wi-Fi", id="tab-wifi"):
                yield WifiView(id="view-wifi")
            with TabPane("3 Ethernet", id="tab-ethernet"):
                yield EthernetView(id="view-ethernet")
            with TabPane("4 LAN", id="tab-lan"):
                yield LanView(id="view-lan")
            with TabPane("5 WAN", id="tab-wan"):
                yield WanView(id="view-wan")
            with TabPane(f"6 {t('Perf.')}", id="tab-performance"):
                yield PerformanceView(id="view-performance")
            with TabPane(f"7 {t('Mezzo')}", id="tab-medium"):
                yield MediumView(id="view-medium")
            with TabPane("8 IXP", id="tab-ixp"):
                yield IxpView(id="view-ixp")
            with TabPane(f"9 {t('Dispositivi')}", id="tab-devices"):
                yield DevicesView(id="view-devices")
        yield Footer()

    def on_mount(self):
        if self.initial_data:
            self._apply_scan_data(self.initial_data)
            self.query_one("#status-label", Label).update(t('Dati diagnostici caricati con successo.'))
        elif self.auto_scan:
            self.action_start_full_scan()

    def watch_theme(self, theme_name: str) -> None:
        for theme in THEMES:
            self.set_class(theme == theme_name, f"theme-{theme}")
        self.refresh_css(animate=False)

    def action_management(self) -> None:
        if self.is_scanning:
            self.notify(t('Attendere il completamento della scansione.'))
        elif self.storage:
            self.push_screen(ManagementMenu(self.storage))
        else:
            self.notify(t('Cache non disponibile: ') + str(self.cache_error), severity="warning")

    def action_toggle_theme(self) -> None:
        current_index = THEMES.index(self.theme) if self.theme in THEMES else -1
        theme_id = THEMES[(current_index + 1) % len(THEMES)]
        if self.storage:
            try:
                self.storage.set_theme(theme_id)
            except (OSError, sqlite3.Error) as error:
                self.notify(t('[FAIL] Could not save theme: {0}', error), severity="warning")
                return
        self.theme = theme_id
        status = self.query("#status-label")
        if status and not self.is_scanning:
            status.first(Label).update(t('› Tema grafico attivo: {0}', theme_label(theme_id)))

    def action_previous_tab(self) -> None:
        tc = self.query_one(TabbedContent)
        active = tc.active
        if active in TAB_IDS:
            idx = TAB_IDS.index(active)
            new_idx = (idx - 1) % len(TAB_IDS)
            tc.active = TAB_IDS[new_idx]

    def action_next_tab(self) -> None:
        tc = self.query_one(TabbedContent)
        active = tc.active
        if active in TAB_IDS:
            idx = TAB_IDS.index(active)
            new_idx = (idx + 1) % len(TAB_IDS)
            tc.active = TAB_IDS[new_idx]

    def action_scroll_down(self) -> None:
        if isinstance(self.focused, DataTable):
            self.focused.action_cursor_down()
            return
        tc = self.query_one(TabbedContent)
        try:
            pane = tc.get_pane(tc.active)
            for scroll in pane.query(VerticalScroll):
                if scroll.max_scroll_y > 0:
                    scroll.scroll_down(animate=False)
                    return
            if pane.max_scroll_y > 0:
                pane.scroll_down(animate=False)
        except Exception:
            pass

    def action_scroll_up(self) -> None:
        if isinstance(self.focused, DataTable):
            self.focused.action_cursor_up()
            return
        tc = self.query_one(TabbedContent)
        try:
            pane = tc.get_pane(tc.active)
            for scroll in pane.query(VerticalScroll):
                if scroll.max_scroll_y > 0:
                    scroll.scroll_up(animate=False)
                    return
            if pane.max_scroll_y > 0:
                pane.scroll_up(animate=False)
        except Exception:
            pass

    def action_tab_1(self):
        self.query_one(TabbedContent).active = "tab-dashboard"

    def action_tab_2(self):
        self.query_one(TabbedContent).active = "tab-wifi"

    def action_tab_3(self):
        self.query_one(TabbedContent).active = "tab-ethernet"

    def action_tab_4(self):
        self.query_one(TabbedContent).active = "tab-lan"

    def action_tab_5(self):
        self.query_one(TabbedContent).active = "tab-wan"

    def action_tab_6(self):
        self.query_one(TabbedContent).active = "tab-performance"

    def action_tab_7(self):
        self.query_one(TabbedContent).active = "tab-medium"

    def action_tab_8(self):
        self.query_one(TabbedContent).active = "tab-ixp"

    def action_tab_9(self):
        self.query_one(TabbedContent).active = "tab-devices"

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id
        if btn_id == "btn-full":
            self.action_start_full_scan()
        elif btn_id == "btn-quick":
            self.action_start_quick_scan()

    def action_start_full_scan(self):
        if self.is_scanning:
            self.notify(t('Scansione già in corso...'), severity="warning")
            return
        self._begin_scan(quick=False)

    def action_start_quick_scan(self):
        if self.is_scanning:
            self.notify(t('Scansione già in corso...'), severity="warning")
            return
        self._begin_scan(quick=True)

    def _begin_scan(self, quick: bool) -> None:
        """Initialize UI-owned telemetry before dispatching the worker thread."""
        self._cancel_active_scan()
        self.scan_start_time = time.monotonic()
        self._scan_quick = quick
        self._scan_eta = ScanEtaEstimator(
            quick=quick,
            started_monotonic=self.scan_start_time,
            deadline_s=(None if quick else self.scan_deadline_s),
        )
        self._scan_status_message = t('Avvio scansione...')
        self._scan_progress = 0
        self._scan_run_id += 1
        run_id = self._scan_run_id
        cancel_event = threading.Event()
        self._scan_cancel_event = cancel_event
        self.run_scan_worker(
            quick=quick,
            run_id=run_id,
            cancel_event=cancel_event,
            started_monotonic=self.scan_start_time,
        )

    def _cancel_active_scan(self) -> None:
        """Signal any in-flight scan worker to stop and ignore late callbacks."""
        if self._scan_cancel_event is not None:
            self._scan_cancel_event.set()
            self._scan_cancel_event = None
        self._scan_run_id += 1
        self._stop_scan_timer()
        self._scan_eta = None
        self.is_scanning = False

    @staticmethod
    def _format_duration(seconds: float) -> str:
        total = max(0, int(seconds))
        return f"{total // 60:02d}:{total % 60:02d}"

    def _update_scan_timer(self) -> None:
        """Refresh elapsed time and dynamic ETA while the scan worker is active."""
        if not self.is_scanning or self.scan_start_time is None:
            self._stop_scan_timer()
            return
        now = time.monotonic()
        elapsed = max(0.0, now - self.scan_start_time)
        if self._scan_eta is None:
            self._scan_eta = ScanEtaEstimator(
                quick=self._scan_quick,
                started_monotonic=self.scan_start_time,
                deadline_s=(None if self._scan_quick else self.scan_deadline_s),
            )
        eta_seconds = self._scan_eta.display_seconds(now)
        phase = self._scan_status_message or t('Avvio scansione...')
        # A Rich group retains the text's overflow settings across Textual versions.
        self.query_one("#status-label", Label).update(
            Group(Text(t('[● SCANNING] Fase: {0} ({1}%)', phase, self._scan_progress), no_wrap=True, overflow="ellipsis"))
        )
        timing = self.query_one("#status-eta", Label)
        if eta_seconds is None:
            timing.update(
                t('Tempo: {0:<6} / ETA: {1}', self._format_duration(elapsed), t('Calcolo…'))
            )
        else:
            timing.update(
                t('Tempo: {0:<6} / ETA: ~{1}', self._format_duration(elapsed), self._format_duration(eta_seconds))
            )

    def _stop_scan_timer(self) -> None:
        if self._scan_timer is not None:
            self._scan_timer.stop()
            self._scan_timer = None

    def action_export_report(self):
        if not self.scan_data:
            self.notify(t('Nessun dato da esportare. Esegui prima una scansione.'), severity="warning")
            return
        ts = int(time.time())
        filename = f"netprobe_report_{ts}.json"
        try:
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(self.scan_data, f, ensure_ascii=False, indent=2)
            self.notify(t('Report esportato in {0}', filename), title=t('Esportazione Completata'), severity="information")
        except Exception as e:
            self.notify(t('Errore esportazione: {0}', e), severity="error")

    @work(thread=True)
    def run_scan_worker(
        self,
        quick: bool = False,
        run_id: Optional[int] = None,
        cancel_event: Optional[threading.Event] = None,
        started_monotonic: Optional[float] = None,
    ):
        if run_id is None:
            run_id = self._scan_run_id
        if cancel_event is None:
            cancel_event = threading.Event()
            self._scan_cancel_event = cancel_event
        if started_monotonic is None:
            started_monotonic = self.scan_start_time or time.monotonic()

        self.is_scanning = True
        self.call_from_thread(self._on_scan_start, quick, run_id)

        def progress_cb(phase: str, pct: int, live: Optional[Dict[str, Any]] = None):
            if cancel_event.is_set() or run_id != self._scan_run_id:
                return
            live_str = ""
            if live and "mbps" in live:
                live_str = f" - {live['mbps']:.1f} Mbps ({live.get('dir', 'DL')})"
            msg = f"{phase}{live_str}"
            self.call_from_thread(self._on_scan_progress, msg, pct, run_id)

        def stage_cb(event: str, stage_key: str, sub_pct: Optional[int] = None):
            if cancel_event.is_set() or run_id != self._scan_run_id:
                return
            self.call_from_thread(self._on_scan_stage, event, stage_key, sub_pct, run_id)

        try:
            full_report = run_full_scan(
                quick=quick,
                full_ixp=(not quick),
                deadline_s=(None if quick else self.scan_deadline_s),
                started_monotonic=started_monotonic,
                progress_cb=progress_cb,
                stage_cb=stage_cb,
                cancel_event=cancel_event,
                storage=self.storage,
                ingest=True,
            )
            if not cancel_event.is_set() and run_id == self._scan_run_id:
                self.call_from_thread(self._on_scan_success, full_report, run_id)
        except Exception as e:
            if not cancel_event.is_set() and run_id == self._scan_run_id:
                self.call_from_thread(self._on_scan_error, str(e), run_id)
        finally:
            if run_id == self._scan_run_id:
                self.is_scanning = False

    def _on_scan_start(self, quick: bool, run_id: Optional[int] = None):
        if run_id is not None and run_id != self._scan_run_id:
            return
        self.is_scanning = True
        self._scan_quick = quick
        if self.scan_start_time is None:
            self.scan_start_time = time.monotonic()
        self._scan_eta = ScanEtaEstimator(
            quick=quick,
            started_monotonic=self.scan_start_time,
            deadline_s=(None if quick else self.scan_deadline_s),
        )
        self.query_one("#btn-full", Button).disabled = True
        self.query_one("#btn-quick", Button).disabled = True
        self.query_one("#status-container").set_classes("scanning")
        scan_type = t('Rapida') if quick else t('Completa')
        self._scan_status_message = t('Avvio scansione di rete {0}...', scan_type)
        self._scan_progress = 5
        self.query_one("#progress-bar", ProgressBar).update(progress=5)
        self._stop_scan_timer()
        self.query_one("#status-eta", Label).display = True
        self._update_scan_timer()
        self._scan_timer = self.set_interval(0.2, self._update_scan_timer)

    def _on_scan_stage(
        self,
        event: str,
        stage_key: str,
        sub_pct: Optional[int] = None,
        run_id: Optional[int] = None,
    ):
        if run_id is not None and run_id != self._scan_run_id:
            return
        if self._scan_eta is not None:
            self._scan_eta.on_stage_event(event, stage_key, sub_pct=sub_pct, now=time.monotonic())
        self._update_scan_timer()

    def _on_scan_progress(self, msg: str, pct: int, run_id: Optional[int] = None):
        if run_id is not None and run_id != self._scan_run_id:
            return
        self._scan_status_message = msg
        self._scan_progress = pct
        if self._scan_eta is not None:
            self._scan_eta.on_progress(pct, now=time.monotonic())
        self.query_one("#progress-bar", ProgressBar).update(progress=pct)
        self._update_scan_timer()

    def _on_scan_success(self, report: Dict[str, Any], run_id: Optional[int] = None):
        if run_id is not None and run_id != self._scan_run_id:
            return
        if self._scan_eta is not None:
            now = time.monotonic()
            self._scan_eta.on_stage_event("done", "estimations", now=now)
            self._scan_eta.on_stage_event("start", "apply", now=now)
        self.scan_data = report
        self._apply_scan_data(report)
        elapsed = time.monotonic() - self.scan_start_time if self.scan_start_time is not None else 0
        self._stop_scan_timer()
        self._scan_eta = None
        self.is_scanning = False
        self.query_one("#btn-full", Button).disabled = False
        self.query_one("#btn-quick", Button).disabled = False
        self.query_one("#status-eta", Label).display = False
        self.query_one("#progress-bar", ProgressBar).update(progress=100)

        scan_status = report.get("scan_status") or {}
        if scan_status.get("partial"):
            missing = [stage_label(key) for key in (scan_status.get("incomplete_stages") or [])]
            missing_str = ", ".join(missing) if missing else t("alcune misure")
            self.query_one("#status-container").set_classes("scan-partial")
            if scan_status.get("timed_out"):
                deadline_val = int(round(scan_status.get("deadline_s") or self.scan_deadline_s))
                status_msg = t('[WARN] PARZIALE ({0}) — Limite {1}s; incompleti: {2}', self._format_duration(elapsed), deadline_val, missing_str)
                notify_msg = t('Scansione parziale: limite temporale raggiunto. Dati incompleti: {0}', missing_str)
            else:
                status_msg = t('[WARN] PARZIALE ({0}) — Errore in alcune fasi; incompleti: {1}', self._format_duration(elapsed), missing_str)
                notify_msg = t('Scansione parziale: errore in alcune fasi. Dati incompleti: {0}', missing_str)
            self.query_one("#status-label", Label).update(status_msg)
            self.notify(notify_msg, title=self.TITLE, severity="warning")
        else:
            self.query_one("#status-container").set_classes("scan-complete")
            self.query_one("#status-label", Label).update(
                t('[OK] COMPLETATO — Scansione completata in {0}', self._format_duration(elapsed))
            )
            self.notify(t('Scansione completata con successo!'), title=self.TITLE, severity="information")

    def _on_scan_error(self, err_msg: str, run_id: Optional[int] = None):
        if run_id is not None and run_id != self._scan_run_id:
            return
        self._stop_scan_timer()
        self._scan_eta = None
        self.is_scanning = False
        self.query_one("#btn-full", Button).disabled = False
        self.query_one("#btn-quick", Button).disabled = False
        self.query_one("#status-container").set_classes("scan-failed")
        self.query_one("#status-label", Label).update(t('[FAIL] Errore durante la scansione: {0}', err_msg))
        self.query_one("#status-eta", Label).display = False
        self.notify(t('Errore scansione: {0}', err_msg), title=self.TITLE, severity="error")

    def on_unmount(self) -> None:
        self._cancel_active_scan()

    def _apply_scan_data(self, report: Dict[str, Any]):
        lan = report.get("lan") or {}
        interface = lan.get("primary_interface") or {}
        name = interface.get("name") or lan.get("primary_interface_name")
        kind = lan.get("interface_type") or interface.get("type")
        badge_text = " · ".join(str(value) for value in (name, t(kind) if kind else None, interface.get("ipv4")) if value)
        badge = self.query_one("#interface-badge", Label)
        badge.update(Group(Text(badge_text, no_wrap=True, overflow="ellipsis", justify="right")))
        badge.display = bool(name)
        self.query_one("#view-dashboard", DashboardView).data = report
        self.query_one("#view-wifi", WifiView).data = report
        self.query_one("#view-ethernet", EthernetView).data = report
        self.query_one("#view-lan", LanView).data = report
        self.query_one("#view-wan", WanView).data = report
        self.query_one("#view-performance", PerformanceView).data = report
        self.query_one("#view-medium", MediumView).data = report
        self.query_one("#view-ixp", IxpView).data = report
        self.query_one("#view-devices", DevicesView).data = report


def start_tui(initial_data: Optional[Dict[str, Any]] = None, auto_scan: bool = False):
    """Funzione di avvio per la Textual TUI."""
    app = NetProbeTUIApp(initial_data=initial_data, auto_scan=auto_scan)
    app.run()
