"""
Modulo per misurazione prestazionale avanzata della connessione:
- Latenza Multi-Target (Gateway, Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9)
- Calcolo Jitter statistico conforme a RFC 3550 (IPDV) e Packet Loss %
- Speedtest a Streaming Parallelo Continuo a Tempo Controllato (Download & Upload)
- Campionamento Temporale Dinamico: Banda Sostenuta, Picco (90° percentile) e Stabilità
- Bufferbloat Bidirezionale (Loaded Ping in Download e Loaded Ping in Upload) con grading da A+ a F
"""

from core.i18n import t

import os
import time
import socket
import re
import math
import statistics
import threading
import concurrent.futures
import email.utils
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional, Tuple

# Shared immutable payload: no per-worker payload allocation or random generation.
_UPLOAD_CHUNK_SIZE = 8 * 1024 * 1024
_STATIC_UPLOAD_BUFFER = b"0" * _UPLOAD_CHUNK_SIZE

try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False

from core.platform_info import is_macos, is_linux, is_windows, run_cmd

def calculate_rfc3550_jitter(rtts: List[float]) -> Optional[float]:
    """Calcola il jitter inter-pacchetto medio (IPDV) conforme a RFC 3550."""
    if len(rtts) < 2:
        return None
    diffs = [abs(rtts[i+1] - rtts[i]) for i in range(len(rtts) - 1)]
    return round(sum(diffs) / len(diffs), 2)


def calculate_robust_stats(rtts: List[float]) -> Dict[str, Any]:
    """Calcola statistiche robuste: min, max, mediana, spread, IQR, MAD e spike fraction."""
    if not rtts:
        return {
            "min_ms": None,
            "avg_ms": None,
            "median_ms": None,
            "max_ms": None,
            "spread_ms": None,
            "iqr_ms": None,
            "mad_ms": None,
            "spike_fraction": 0.0
        }
    sorted_rtts = sorted(rtts)
    n_samples = len(sorted_rtts)
    med_val = round(statistics.median(rtts), 2)
    min_val = round(min(rtts), 2)
    max_val = round(max(rtts), 2)
    spread_val = round(max(0.0, med_val - min_val), 2)

    idx75 = min(n_samples - 1, max(0, math.ceil(n_samples * 0.75) - 1))
    idx25 = min(n_samples - 1, max(0, math.ceil(n_samples * 0.25) - 1))
    iqr_val = round(max(0.0, sorted_rtts[idx75] - sorted_rtts[idx25]), 2)

    devs = [abs(x - med_val) for x in rtts]
    mad_val = round(statistics.median(devs), 2) if devs else 0.0

    spike_threshold = med_val + max(50.0, 5.0 * mad_val)
    spike_count = sum(1 for x in rtts if x > spike_threshold)
    spike_frac = round(spike_count / n_samples, 3) if n_samples > 0 else 0.0

    return {
        "min_ms": min_val,
        "avg_ms": round(sum(rtts) / len(rtts), 2),
        "median_ms": med_val,
        "max_ms": max_val,
        "spread_ms": spread_val,
        "iqr_ms": iqr_val,
        "mad_ms": mad_val,
        "spike_fraction": spike_frac
    }


def compute_robust_idle_baseline(rtts: List[float]) -> Tuple[float, str]:
    """
    Calcola la baseline di latenza a riposo (idle) in modo robusto:
    mediana della metà inferiore dei campioni (o 10° percentile per campioni numerosi),
    immune a picchi isolati di scheduling o jitter.
    """
    if not rtts:
        return 15.0, "default_fallback"
    sorted_rtts = sorted(rtts)
    if len(sorted_rtts) >= 10:
        idx = max(0, int(len(sorted_rtts) * 0.10))
        val = sorted_rtts[idx]
        method = "p10_percentile"
    else:
        half = sorted_rtts[:max(1, (len(sorted_rtts) + 1) // 2)]
        val = statistics.median(half)
        method = "median_of_lowest_half"
    return round(val, 2), method


def compute_steady_state(samples: Optional[List[Any]], sustained: Optional[float] = None, peak: Optional[float] = None) -> Optional[float]:
    """
    Calcola il throughput di steady-state:
    Mediana delle medie calcolate su finestre da 1 secondo, dopo aver scartato il primo 25% del test (ramp-up).

    Nota tecnica:
    On VDSL2 17a synchronized at 42.79 Mbps the theoretical TCP goodput limit after PTM (64/65 encapsulation)
    and PPPoE/IPv4/TCP overhead is ~40.0 Mbps, so any steady-state value above 40 Mbps is an artifact.
    I singoli campioni a finestra breve (0.2 s) possono sovrastimare la velocità (es. 43-46 Mbps)
    a causa dello svuotamento rapido (burst) dei socket buffer del kernel macOS.
    """
    if samples and len(samples) >= 4:
        is_timeseries = isinstance(samples[0], (list, tuple)) and len(samples[0]) == 2
        idx = int(len(samples) * 0.25)
        post_ramp = samples[idx:]
        if post_ramp:
            if is_timeseries:
                t_min = float(post_ramp[0][0])
                window_means = []
                for s in post_ramp:
                    t_end = float(s[0])
                    t_start = t_end - 1.0
                    if t_start < t_min:
                        continue
                    w = [float(x[1]) for x in post_ramp if t_start <= float(x[0]) <= t_end]
                    if w:
                        window_means.append(statistics.mean(w))
                if window_means:
                    return round(float(statistics.median(window_means)), 2)
                return round(float(statistics.median([float(x[1]) for x in post_ramp])), 2)
            else:
                raw_vals = [float(x) for x in post_ramp]
                win_size = min(5, len(raw_vals))
                if win_size > 1 and len(raw_vals) >= win_size:
                    window_means = [statistics.mean(raw_vals[i:i + win_size]) for i in range(len(raw_vals) - win_size + 1)]
                    return round(float(statistics.median(window_means)), 2)
                return round(float(statistics.median(raw_vals)), 2)

    if peak is not None and sustained is not None:
        if peak > 1.25 * sustained:
            return round(min(peak, sustained * 1.20), 2)
        return round(float(peak), 2)
    if peak is not None:
        return round(float(peak), 2)
    if sustained is not None:
        return round(float(sustained), 2)
    return None


def recompute_bufferbloat(perf_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Ricalcola il bufferbloat allineando la baseline idle e i test sotto carico
    sullo stesso target anycast a latenza minima (es. Cloudflare o Google).
    Se i dati sotto carico non sono validi o non ottenuti, non copia mai idle_rtt.
    """
    bb = dict(perf_data.get("bufferbloat") or {})
    targets = perf_data.get("latency_targets") or {}
    external = [
        (name, data) for name, data in targets.items()
        if data.get("type") == "anycast" and data.get("reachable") and data.get("samples")
    ]
    if external:
        best_name, best_data = min(
            external,
            key=lambda x: x[1].get("min_ms") if x[1].get("min_ms") is not None else 999.0
        )
        idle_samples = list(best_data.get("samples") or [])
        idle_rtt, method = compute_robust_idle_baseline(idle_samples)

        dl_loaded = bb.get("download_loaded_ms")
        ul_loaded = bb.get("upload_loaded_ms")

        # Se entrambi sono assenti, bufferbloat non disponibile
        if dl_loaded is None and ul_loaded is None:
            bb.update({
                "idle_latency_ms": idle_rtt,
                "idle_baseline_method": method,
                "idle_target": best_name,
                "download_delta_ms": None,
                "upload_delta_ms": None,
                "max_delta_ms": None,
                "grade": None,
                "description": "Misura bufferbloat non disponibile (speed test non valido o fallito)"
            })
            return bb

        dl_delta = max(0.0, round(dl_loaded - idle_rtt, 2)) if dl_loaded is not None else None
        ul_delta = max(0.0, round(ul_loaded - idle_rtt, 2)) if ul_loaded is not None else None
        tester = PerformanceTester()
        if dl_delta is not None and ul_delta is not None:
            max_delta = max(dl_delta, ul_delta)
            grade, desc = tester._calculate_bufferbloat_grade(max_delta, dl_delta, ul_delta)
        elif dl_delta is not None:
            max_delta = dl_delta
            grade, desc = tester._calculate_bufferbloat_grade(max_delta, dl_delta, 0.0)
            desc = f"Misurato solo in download (UL non disponibile): {desc}"
        elif ul_delta is not None:
            max_delta = ul_delta
            grade, desc = tester._calculate_bufferbloat_grade(max_delta, 0.0, ul_delta)
            desc = f"Misurato solo in upload (DL non disponibile): {desc}"
        else:
            max_delta = None
            grade = None
            desc = "Misura bufferbloat non disponibile"
        bb.update({
            "idle_latency_ms": idle_rtt,
            "idle_baseline_method": method,
            "idle_target": best_name,
            "download_delta_ms": dl_delta,
            "upload_delta_ms": ul_delta,
            "max_delta_ms": max_delta,
            "grade": grade,
            "description": desc
        })
    return bb


_MIN_VALID_PAYLOAD_BYTES = 2 * 1024 * 1024


def _parse_retry_after(header_value: Optional[str]) -> Optional[float]:
    """Parse an RFC 9110 Retry-After header (delay-seconds or HTTP-date) to seconds."""
    if header_value is None:
        return None
    raw = str(header_value).strip()
    if not raw:
        return None
    try:
        delay = float(raw)
        if math.isfinite(delay) and delay >= 0.0:
            return round(delay, 3)
        return None
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delay = (dt - datetime.now(timezone.utc)).total_seconds()
        return round(max(0.0, delay), 3)
    except (TypeError, ValueError, OverflowError):
        return None


def _measurement_status(valid: bool, rate_limited: bool = False) -> str:
    """Classify a direction measurement as 'ok', 'partial', or 'invalid'."""
    if not valid:
        return "invalid"
    if rate_limited:
        return "partial"
    return "ok"


def _valid_download(result: Dict[str, Any]) -> bool:
    return bool(result.get("valid", True)
                and result.get("total_bytes", 0) >= _MIN_VALID_PAYLOAD_BYTES
                and (result.get("sustained_mbps") or 0) > 0)


def recompute_speed_agreement_and_limit(speed_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Ricalcola endpoints_agreement e probable_limit confrontando lo steady-state
    tra i server di download utilizzati.
    Per test a server singolo, imposta probable_limit = 'indeterminato'.
    """
    sp = dict(speed_data or {})
    download_servers = sp.get("download_servers", sp.get("servers_used")) or []
    server_details = sp.get("server_details") or {}
    dl_samples = sp.get("download_samples") or []
    dl_sust = sp.get("download_mbps")
    dl_peak = sp.get("download_peak_mbps")
    tool_ceiling = sp.get("tool_ceiling_mbps")
    headline_server = sp.get("headline_download_server")

    sp["endpoints_agreement"] = None
    sp["probable_limit"] = "indeterminato"
    if sp.get("valid") is False or dl_sust is None:
        sp["steady_state_download_mbps"] = None
        return sp

    primary = (server_details.get(download_servers[0]) or {}) if download_servers else {}
    dl_samples_server = sp.get("download_samples_server")
    primary_samples = primary.get("samples")
    if primary_samples is None and dl_samples_server in (None, download_servers[0] if download_servers else None):
        primary_samples = dl_samples
    primary_steady = compute_steady_state(
        primary_samples,
        primary.get("download_sustained_mbps", dl_sust),
        primary.get("download_peak_mbps", dl_peak),
    )
    sp["steady_state_download_mbps"] = primary_steady
    if len(download_servers) != 2 or download_servers[0] == download_servers[1]:
        return sp

    secondary = server_details.get(download_servers[1]) or {}
    if (primary.get("valid") is False or secondary.get("valid") is False
            or not (primary or dl_samples)):
        return sp
    secondary_steady = compute_steady_state(
        secondary.get("samples"),
        secondary.get("download_sustained_mbps"),
        secondary.get("download_peak_mbps"),
    )
    if headline_server == download_servers[1] and secondary_steady and secondary_steady > 0:
        sp["steady_state_download_mbps"] = secondary_steady
    if not (primary_steady and primary_steady > 0 and secondary_steady and secondary_steady > 0):
        return sp
    agree = abs(primary_steady - secondary_steady) / max(primary_steady, secondary_steady) <= 0.10
    sp["endpoints_agreement"] = agree
    if tool_ceiling and dl_sust > 0.5 * tool_ceiling:
        sp["probable_limit"] = "strumento"
    else:
        sp["probable_limit"] = "linea" if agree else "server"

    return sp


def compute_traffic_accounting(
    iface_bytes: int,
    payload_bytes: int,
    duration_s: float,
    ambient_rate_bps: float = 0.0,
    packet_count: Optional[int] = None
) -> Dict[str, Any]:
    """
    Traffic accounting conforme al modello di misura:
    - protocol overhead ~7% payload o pacchetti * 66B
    - ambient baseline (~3s idle)
    - other_traffic = max(0, iface_bytes - payload - overhead - ambient * dur)
    - noisy only if excess > max(10% payload, 2 Mbps equivalent)
    """
    overhead_bytes = int(payload_bytes * 0.10 + 100_000)
    ambient_bytes = int((ambient_rate_bps / 8.0) * duration_s) if duration_s > 0 else 0
    other_traffic = max(0, int(iface_bytes - payload_bytes - overhead_bytes - ambient_bytes))
    threshold = int(max(0.15 * payload_bytes, 5_000_000))
    is_noisy = bool(other_traffic > threshold)

    return {
        "interface_bytes": iface_bytes,
        "payload_bytes": payload_bytes,
        "estimated_overhead_bytes": overhead_bytes,
        "ambient_rate_bps": round(float(ambient_rate_bps), 1),
        "other_traffic_bytes": other_traffic,
        "threshold_bytes": threshold,
        "is_noisy": is_noisy
    }


class PerformanceTester:
    @staticmethod
    def compute_robust_idle_baseline(rtts: List[float]) -> Tuple[float, str]:
        return compute_robust_idle_baseline(rtts)

    def __init__(self):
        self.targets = [
            {"name": "Gateway Locale", "host": None, "type": "lan"},
            {"name": "Cloudflare DNS", "host": "1.1.1.1", "type": "anycast"},
            {"name": "Google DNS", "host": "8.8.8.8", "type": "anycast"},
            {"name": "Quad9 Secure", "host": "9.9.9.9", "type": "anycast"}
        ]
        self.speed_host = os.environ.get("NETPROBE_SPEED_HOST", self.SPEED_HOST)
        self.speed_port = int(os.environ.get("NETPROBE_SPEED_PORT", "443"))
        self.speed_scheme = os.environ.get("NETPROBE_SPEED_SCHEME", "https")
        if "NETPROBE_SPEED_DURATION" in os.environ:
            self.stream_duration = float(os.environ["NETPROBE_SPEED_DURATION"])
        if "NETPROBE_WARMUP_DURATION" in os.environ:
            self.warmup_duration = float(os.environ["NETPROBE_WARMUP_DURATION"])

    def test_all(self, gateway_ip: Optional[str] = None, run_speed_test: bool = True, progress_cb=None) -> Dict[str, Any]:
        """Esegue tutti i test di latenza, jitter, bufferbloat e velocità avanzata."""
        p_ambient_0 = None
        t_amb_0 = None
        if _HAS_PSUTIL:
            try:
                p_ambient_0 = psutil.net_io_counters()
                t_amb_0 = time.time()
            except Exception:
                pass

        if progress_cb:
            progress_cb(t('Misurazione latenza, jitter e packet loss...'), 10)

        # 1. Multi-Target Ping & Jitter
        latency_results = self.measure_all_targets(gateway_ip)

        # Seleziona il target anycast esterno con la latenza minima più bassa (min RTT)
        external_targets = [
            (name, data) for name, data in latency_results.items()
            if data.get("type") == "anycast" and data.get("reachable") and data.get("samples")
        ]
        if external_targets:
            best_target_name, best_target_data = min(
                external_targets,
                key=lambda x: x[1].get("min_ms") if x[1].get("min_ms") is not None else 999.0
            )
        else:
            best_target_name = "Cloudflare DNS"
            best_target_data = latency_results.get("Cloudflare DNS") or {}

        idle_samples = list(best_target_data.get("samples") or [])
        spike_frac = best_target_data.get("spike_fraction", 0.0)
        baseline_unstable = False

        # Se la fase idle ha spike_fraction > 5%, ripeti una volta in tempo limitato
        if spike_frac > 0.05 and best_target_data.get("host"):
            rep_data = self.ping_host(best_target_data["host"], count=5)
            if rep_data.get("samples"):
                if rep_data.get("spike_fraction", 0.0) <= spike_frac:
                    idle_samples = rep_data["samples"]
                    spike_frac = rep_data.get("spike_fraction", 0.0)
                if spike_frac > 0.05:
                    baseline_unstable = True
        elif spike_frac > 0.05:
            baseline_unstable = True

        primary_rtt, idle_baseline_method = compute_robust_idle_baseline(idle_samples)
        if primary_rtt is None:
            primary_rtt = best_target_data["median_ms"] if best_target_data.get("median_ms") is not None else 15.0

        # Calcolo ambient baseline over idle window (~3s)
        ambient_rate_bps = 0.0
        if _HAS_PSUTIL and p_ambient_0 and t_amb_0:
            try:
                p_ambient_1 = psutil.net_io_counters()
                dt_amb = max(0.1, time.time() - t_amb_0)
                b_amb = (p_ambient_1.bytes_recv - p_ambient_0.bytes_recv) + (p_ambient_1.bytes_sent - p_ambient_0.bytes_sent)
                ambient_rate_bps = round((b_amb * 8.0) / dt_amb, 1)
            except Exception:
                pass

        # 2. Throughput / Speed Test Avanzato & Bufferbloat Bidirezionale
        speed_result = {
            "download_mbps": None,
            "download_peak_mbps": None,
            "download_stability_pct": None,
            "bytes_downloaded": 0,
            "download_duration_s": 0.0,
            "upload_mbps": None,
            "upload_peak_mbps": None,
            "upload_stability_pct": None,
            "bytes_uploaded": 0,
            "upload_duration_s": 0.0,
            "bytes_transferred": 0,
            "test_duration_s": 0.0,
            "download_samples": [],
            "upload_samples": [],
            "tool_ceiling_mbps": None,
            "ceiling_warning": False,
            "servers_used": [],
            "download_servers": [],
            "server_details": {},
            "endpoints_agreement": None,
            "headline_rule": None,
            "probable_limit": "indeterminato",
            "traffic_accounting": None,
            "other_process_bytes": None,
            "other_process_pct": None
        }

        bufferbloat_result = {
            "idle_latency_ms": round(primary_rtt, 2) if primary_rtt is not None else None,
            "idle_baseline_method": idle_baseline_method,
            "baseline_unstable": baseline_unstable,
            "idle_target": best_target_name,
            "download_loaded_ms": None,
            "download_delta_ms": None,
            "upload_loaded_ms": None,
            "upload_delta_ms": None,
            "max_delta_ms": None,
            "grade": None,
            "description": "Scansione rapida eseguita (test di carico non eseguito)"
        }

        if run_speed_test:
            # 1. Autocalibrazione limite interprete (loopback server locale)
            if progress_cb:
                progress_cb(t('Autocalibrazione throughput interprete locale...'), 25)
            tool_ceiling = self.measure_tool_ceiling()

            # 2. Rilevamento contatori interfaccia psutil pre-test
            p_counters_before = None
            if _HAS_PSUTIL:
                try:
                    p_counters_before = psutil.net_io_counters()
                except Exception:
                    pass

            custom_host = getattr(self, "speed_host", self.SPEED_HOST)
            custom_port = getattr(self, "speed_port", 443)
            custom_scheme = getattr(self, "speed_scheme", "https")
            is_custom = bool(
                os.environ.get("NETPROBE_SPEED_HOST")
                or (custom_host != self.SPEED_HOST)
                or (custom_port != 443)
                or (custom_scheme != "https")
            )

            primary_ep = None
            secondary_ep = None
            if not is_custom:
                if progress_cb:
                    progress_cb(t('Verifica pre-flight latenza e selezione endpoint...'), 32)
                primary_ep, secondary_ep = self.select_best_endpoints(timeout_s=0.4)

            main_server = primary_ep["host"] if primary_ep else custom_host
            endpoint_name = (primary_ep or {}).get("name", main_server)
            if progress_cb:
                progress_cb(t('Esecuzione test Download streaming ({0})...', endpoint_name), 35)

            # Test Download con pinger sul target allineato
            loaded_target_host = best_target_data.get("host") or "1.1.1.1"
            stream_dur = getattr(self, "stream_duration", 8.0)
            dl_res, dl_loaded_rtt = self.measure_download_stream(
                duration=stream_dur,
                workers=4,
                idle_rtt=primary_rtt,
                ping_host=loaded_target_host,
                endpoint=primary_ep,
                live_cb=(lambda t, m: progress_cb('Download', 35 + int(t / stream_dur * 30), live={'dir': 'down', 'mbps': m}) if progress_cb else None)
            )

            # Verifica secondo endpoint indipendente ad alta capacità per verifica incrociata
            dl_valid = _valid_download(dl_res)
            dl_rate_limited = bool(dl_res.get("rate_limited"))
            dl_status = dl_res.get("status") or _measurement_status(dl_valid, dl_rate_limited)
            prior_errors = []
            prior_rl_details = {}
            attempted_dl_bytes = 0
            attempted_dl_duration = 0.0
            if (
                not dl_valid
                and dl_rate_limited
                and not is_custom
                and secondary_ep
                and secondary_ep.get("host")
                and secondary_ep["host"] != main_server
            ):
                from core.scan_runner import get_active_scan_context
                scan_ctx = get_active_scan_context()
                remaining_s = scan_ctx.remaining_collection_s() if scan_ctx is not None else None
                if scan_ctx is None or (not scan_ctx.should_stop() and (remaining_s is None or remaining_s >= (2.0 * stream_dur + 2.0))):
                    prior_errors = list(dl_res.get("errors") or [])
                    attempted_dl_bytes = int(dl_res.get("total_bytes") or 0)
                    attempted_dl_duration = float(dl_res.get("duration_s") or 0.0)
                    prior_detail = {
                        "download_sustained_mbps": dl_res.get("sustained_mbps"),
                        "download_peak_mbps": dl_res.get("peak_mbps"),
                        "valid": False,
                        "status": dl_status,
                        "rate_limited": True,
                        "rate_limit_count": int(dl_res.get("rate_limit_count") or 0),
                        "bytes": attempted_dl_bytes,
                        "duration_s": attempted_dl_duration,
                    }
                    if dl_res.get("retry_after_s") is not None:
                        prior_detail["retry_after_s"] = dl_res.get("retry_after_s")
                    prior_rl_details[main_server] = prior_detail

                    alt_ep = secondary_ep
                    alt_host = alt_ep["host"]
                    alt_name = alt_ep.get("name", alt_host)
                    if progress_cb:
                        progress_cb(t('Esecuzione test Download streaming ({0})...', alt_name), 45)
                    dl_res, dl_loaded_rtt = self.measure_download_stream(
                        duration=stream_dur,
                        workers=4,
                        idle_rtt=primary_rtt,
                        ping_host=loaded_target_host,
                        endpoint=alt_ep,
                        live_cb=(lambda t, m: progress_cb('Download', 45 + int(t / stream_dur * 20), live={'dir': 'down', 'mbps': m}) if progress_cb else None)
                    )
                    main_server = alt_host
                    primary_ep = alt_ep
                    secondary_ep = None
                    dl_valid = _valid_download(dl_res)
                    dl_rate_limited = bool(dl_res.get("rate_limited"))
                    dl_status = dl_res.get("status") or _measurement_status(dl_valid, dl_rate_limited)

            sec_data = None
            if dl_valid and secondary_ep and secondary_ep["host"] != main_server:
                sec_data = self._measure_secondary_endpoint(endpoint=secondary_ep)
            download_servers = [main_server] + list(prior_rl_details.keys())
            primary_detail = {
                "download_sustained_mbps": dl_res.get("sustained_mbps"),
                "download_peak_mbps": dl_res.get("peak_mbps"),
                "valid": dl_valid,
            }
            if "total_bytes" in dl_res:
                primary_detail["bytes"] = dl_res.get("total_bytes")
            if "duration_s" in dl_res:
                primary_detail["duration_s"] = dl_res.get("duration_s")
            if dl_rate_limited:
                primary_detail["status"] = dl_status
                primary_detail["rate_limited"] = True
                primary_detail["rate_limit_count"] = int(dl_res.get("rate_limit_count") or 0)
                if dl_res.get("retry_after_s") is not None:
                    primary_detail["retry_after_s"] = dl_res.get("retry_after_s")
            server_details = {main_server: primary_detail, **prior_rl_details}
            headline_rule = "Massimo tra server validati"
            headline_dl = dl_res.get("sustained_mbps") if dl_valid else None
            headline_server = main_server
            secondary_bytes = (sec_data or {}).get("total_bytes", 0)
            secondary_duration = (sec_data or {}).get("duration_s", 0.0)
            secondary_errors = []
            sec_host = (sec_data or {}).get("server")
            if sec_host and sec_host != main_server:
                download_servers.append(sec_host)
                sec_detail = {
                    "download_sustained_mbps": sec_data.get("sustained_mbps"),
                    "download_peak_mbps": sec_data.get("peak_mbps"),
                    "samples": sec_data.get("samples"),
                    "valid": _valid_download(sec_data),
                    "bytes": secondary_bytes,
                    "duration_s": secondary_duration,
                }
                if sec_data.get("status") is not None:
                    sec_detail["status"] = sec_data.get("status")
                if sec_data.get("rate_limited"):
                    sec_detail["rate_limited"] = True
                    sec_detail["rate_limit_count"] = int(sec_data.get("rate_limit_count") or 0)
                    if sec_data.get("retry_after_s") is not None:
                        sec_detail["retry_after_s"] = sec_data.get("retry_after_s")
                    sec_err = {
                        "direction": "down",
                        "server": sec_host,
                        "status": 429,
                        "reason": "Too Many Requests",
                        "error": sec_data.get("error") or "HTTP 429 Too Many Requests",
                    }
                    if sec_data.get("retry_after_s") is not None:
                        sec_err["retry_after_s"] = sec_data.get("retry_after_s")
                    secondary_errors.append(sec_err)
                elif sec_data.get("error"):
                    sec_detail["error"] = sec_data.get("error")
                server_details[sec_host] = sec_detail
                if sec_detail["valid"] and (headline_dl is None or sec_data["sustained_mbps"] > headline_dl):
                    headline_dl = sec_data["sustained_mbps"]
                    headline_server = sec_host

            if progress_cb:
                progress_cb(t('Esecuzione test Upload streaming continuo...'), 70)

            # Test Upload (Cloudflare) con pinger sul target allineato
            ul_res, ul_loaded_rtt = self.measure_upload_stream(
                duration=stream_dur,
                download_mbps=headline_dl,
                idle_rtt=primary_rtt,
                ping_host=loaded_target_host,
                live_cb=(lambda t, m: progress_cb('Upload', 70 + int(t / stream_dur * 25), live={'dir': 'up', 'mbps': m}) if progress_cb else None)
            )
            upload_server = ul_res.get("server", custom_host)

            # Contatori psutil post-test per stima accounting traffico
            other_bytes = None
            other_pct = None
            traffic_acc = None
            total_tool_bytes = dl_res["total_bytes"] + attempted_dl_bytes + ul_res["total_bytes"] + secondary_bytes
            download_duration = round(dl_res["duration_s"] + attempted_dl_duration + secondary_duration, 2)
            total_dur = round(download_duration + ul_res["duration_s"], 2)
            if _HAS_PSUTIL and p_counters_before:
                try:
                    p_counters_after = psutil.net_io_counters()
                    iface_total = (p_counters_after.bytes_recv - p_counters_before.bytes_recv) + (p_counters_after.bytes_sent - p_counters_before.bytes_sent)
                    pkts_total = (p_counters_after.packets_recv - p_counters_before.packets_recv) + (p_counters_after.packets_sent - p_counters_before.packets_sent)
                    traffic_acc = compute_traffic_accounting(
                        iface_bytes=iface_total,
                        payload_bytes=total_tool_bytes,
                        duration_s=total_dur,
                        ambient_rate_bps=ambient_rate_bps,
                        packet_count=pkts_total
                    )
                    other_bytes = traffic_acc["other_traffic_bytes"]
                    other_pct = round((other_bytes / iface_total * 100.0), 1) if iface_total > 0 else 0.0
                except Exception:
                    pass

            # Validazione soglia minima payload (2 MB = 2 * 1024 * 1024 bytes per direzione)
            dl_bytes = dl_res["total_bytes"] if dl_res else 0
            ul_bytes = ul_res["total_bytes"] if ul_res else 0
            ul_valid = bool(ul_res and ul_res.get("valid", True) and ul_bytes >= _MIN_VALID_PAYLOAD_BYTES and (ul_res.get("sustained_mbps") or 0) > 0)
            ul_rate_limited = bool(ul_res and ul_res.get("rate_limited"))
            ul_status = (ul_res.get("status") if ul_res else None) or _measurement_status(ul_valid, ul_rate_limited)
            speed_valid = dl_valid and ul_valid
            speed_status = _measurement_status(speed_valid, dl_rate_limited or ul_rate_limited or bool(prior_rl_details))

            dl_reason = None
            if not dl_valid:
                if dl_rate_limited:
                    dl_reason = f"Download limitato dal server (HTTP 429, {int(dl_res.get('rate_limit_count') or 0)} risposte)"
                elif dl_bytes < _MIN_VALID_PAYLOAD_BYTES:
                    dl_mb = dl_bytes / (1024 * 1024)
                    dl_reason = f"Download insufficiente (< 2 MB trasferiti: {dl_mb:.1f} MB)"
                else:
                    dl_reason = "Download non valido (campioni o endpoint non validi)"
                headline_dl = None
                dl_loaded_rtt = None

            ul_reason = None
            if not ul_valid:
                ul_mb = ul_bytes / (1024 * 1024)
                if ul_rate_limited:
                    ul_reason = f"Upload limitato dal server (HTTP 429, {int(ul_res.get('rate_limit_count') or 0)} risposte)"
                elif ul_bytes < _MIN_VALID_PAYLOAD_BYTES:
                    ul_reason = f"Upload insufficiente (< 2 MB trasferiti: {ul_mb:.1f} MB)"
                else:
                    ul_reason = "Upload non valido (campioni o endpoint non validi)"
                ul_loaded_rtt = None

            invalid_reasons = []
            if dl_reason:
                invalid_reasons.append(dl_reason)
            if ul_reason:
                invalid_reasons.append(ul_reason)

            recorded_errors = prior_errors + (dl_res.get("errors") or []) + secondary_errors + (ul_res.get("errors") or [])

            if not speed_valid:
                traffic_acc = None
                other_bytes = None
                other_pct = None

            ceiling_warn = bool(headline_dl and tool_ceiling and (headline_dl > (0.5 * tool_ceiling)))

            dl_payload = {
                "server": main_server,
                "valid": dl_valid,
                "status": dl_status,
                "invalid_reason": dl_reason,
                "mbps": dl_res["sustained_mbps"] if dl_valid else None,
                "peak_mbps": dl_res["peak_mbps"] if dl_valid else None,
                "stability_pct": dl_res["stability_pct"] if dl_valid else None,
                "bytes": dl_bytes,
                "duration_s": dl_res["duration_s"] if dl_res else 0.0,
                "samples": dl_res["samples"] if dl_valid else []
            }
            if dl_rate_limited:
                dl_payload.update({
                    "rate_limited": True,
                    "rate_limit_count": int(dl_res.get("rate_limit_count") or 0),
                    "retry_after_s": dl_res.get("retry_after_s"),
                })

            ul_payload = {
                "server": upload_server,
                "valid": ul_valid,
                "status": ul_status,
                "invalid_reason": ul_reason,
                "mbps": ul_res["sustained_mbps"] if ul_valid else None,
                "peak_mbps": ul_res["peak_mbps"] if ul_valid else None,
                "stability_pct": ul_res["stability_pct"] if ul_valid else None,
                "bytes": ul_bytes,
                "duration_s": ul_res["duration_s"] if ul_res else 0.0,
                "samples": ul_res["samples"] if ul_valid else []
            }
            if ul_rate_limited:
                ul_payload.update({
                    "rate_limited": True,
                    "rate_limit_count": int(ul_res.get("rate_limit_count") or 0),
                    "retry_after_s": ul_res.get("retry_after_s"),
                })

            # Assembla risultati velocità
            speed_result.update({
                "valid": speed_valid,
                "status": speed_status,
                "invalid_reason": "; ".join(invalid_reasons) if not speed_valid else None,
                "errors": recorded_errors,

                "download": dl_payload,
                "upload": ul_payload,

                "download_mbps": headline_dl if dl_valid else None,
                "download_peak_mbps": server_details[headline_server]["download_peak_mbps"] if dl_valid else None,
                "download_stability_pct": dl_res["stability_pct"] if dl_valid and headline_server == main_server else None,
                "bytes_downloaded": dl_bytes + attempted_dl_bytes + secondary_bytes,
                "download_duration_s": download_duration,
                "download_samples": (
                    (sec_data.get("samples") or [])
                    if (dl_valid and headline_server != main_server and sec_data is not None)
                    else (dl_res["samples"] if dl_valid else [])
                ),
                "download_samples_server": headline_server if dl_valid else None,

                "upload_mbps": ul_res["sustained_mbps"] if ul_valid else None,
                "upload_peak_mbps": ul_res["peak_mbps"] if ul_valid else None,
                "upload_stability_pct": ul_res["stability_pct"] if ul_valid else None,
                "bytes_uploaded": ul_bytes,
                "upload_duration_s": ul_res["duration_s"] if ul_res else 0.0,
                "upload_samples": ul_res["samples"] if ul_valid else [],

                "bytes_transferred": total_tool_bytes,
                "test_duration_s": total_dur,

                "tool_ceiling_mbps": tool_ceiling,
                "ceiling_warning": ceiling_warn if speed_valid else False,
                "servers_used": list(dict.fromkeys(download_servers + [upload_server])),
                "download_servers": download_servers,
                "server_details": server_details,
                "headline_rule": headline_rule if dl_valid else None,
                "headline_download_server": headline_server if dl_valid else None,
                "traffic_accounting": traffic_acc,
                "other_process_bytes": other_bytes,
                "other_process_pct": other_pct
            })
            speed_result = recompute_speed_agreement_and_limit(speed_result)

            # Calcola Bufferbloat (bidirezionale o per direzione se disponibile)
            dl_delta = max(0.0, round(dl_loaded_rtt - primary_rtt, 2)) if (dl_valid and dl_loaded_rtt is not None and primary_rtt is not None) else None
            ul_delta = max(0.0, round(ul_loaded_rtt - primary_rtt, 2)) if (ul_valid and ul_loaded_rtt is not None and primary_rtt is not None) else None

            if dl_delta is not None and ul_delta is not None:
                max_delta = max(dl_delta, ul_delta)
                grade, desc = self._calculate_bufferbloat_grade(max_delta, dl_delta, ul_delta)
            elif dl_delta is not None:
                max_delta = dl_delta
                grade, desc = self._calculate_bufferbloat_grade(max_delta, dl_delta, 0.0)
                desc = f"Misurato solo in download (UL non disponibile): {desc}"
            elif ul_delta is not None:
                max_delta = ul_delta
                grade, desc = self._calculate_bufferbloat_grade(max_delta, 0.0, ul_delta)
                desc = f"Misurato solo in upload (DL non disponibile): {desc}"
            else:
                max_delta = None
                grade = None
                desc = "Misura bufferbloat non disponibile (speed test non valido o fallito)"

            bufferbloat_result = {
                "idle_latency_ms": round(primary_rtt, 2) if primary_rtt is not None else None,
                "idle_baseline_method": idle_baseline_method,
                "baseline_unstable": baseline_unstable,
                "idle_target": best_target_name,
                "download_loaded_ms": round(dl_loaded_rtt, 2) if dl_delta is not None else None,
                "download_delta_ms": dl_delta,
                "upload_loaded_ms": round(ul_loaded_rtt, 2) if ul_delta is not None else None,
                "upload_delta_ms": ul_delta,
                "max_delta_ms": max_delta,
                "grade": grade,
                "description": desc
            }

        if progress_cb:
            progress_cb(t('Analisi prestazionale completata.'), 100)

        return {
            "latency_targets": latency_results,
            "primary_latency": latency_results.get(best_target_name) or latency_results.get("Cloudflare DNS", {}),
            "gateway_latency": latency_results.get("Gateway Locale", {}),
            "bufferbloat": bufferbloat_result,
            "speed": speed_result
        }

    def measure_all_targets(self, gateway_ip: Optional[str] = None) -> Dict[str, Any]:
        """Misura latenza, jitter RFC 3550 e packet loss su molteplici target."""
        results = {}
        active_targets = [t.copy() for t in self.targets]
        lan_target = next((t for t in active_targets if t.get("type") == "lan"), None)
        if gateway_ip:
            if lan_target:
                lan_target["host"] = gateway_ip
        else:
            if lan_target:
                active_targets.remove(lan_target)

        if os.environ.get("NETPROBE_SPEED_HOST"):
            return {
                "Local Gateway": {
                    "name": "Local Gateway",
                    "host": "127.0.0.1",
                    "type": "lan",
                    "reachable": True,
                    "min_ms": 1.0,
                    "avg_ms": 1.0,
                    "median_ms": 1.0,
                    "max_ms": 1.0,
                    "jitter_ms": 0.1,
                    "spread_ms": 0.0,
                    "packet_loss_pct": 0.0,
                    "samples": [1.0]
                },
                "Cloudflare DNS": {
                    "name": "Cloudflare DNS",
                    "host": "127.0.0.1",
                    "type": "anycast",
                    "reachable": True,
                    "min_ms": 1.5,
                    "avg_ms": 1.5,
                    "median_ms": 1.5,
                    "max_ms": 1.5,
                    "jitter_ms": 0.1,
                    "spread_ms": 0.0,
                    "packet_loss_pct": 0.0,
                    "samples": [1.5]
                }
            }

        def measure_target(target):
            name = target["name"]
            host = target["host"]
            metrics = self.ping_host(host, count=6)
            return name, {
                "name": name,
                "host": host,
                "type": target["type"],
                **metrics
            }

        if is_windows() and active_targets:
            from core.scan_runner import ScanThreadPoolExecutor
            with ScanThreadPoolExecutor(max_workers=len(active_targets)) as pool:
                results.update(pool.map(measure_target, active_targets))
        else:
            results.update(map(measure_target, active_targets))

        return results

    def ping_host(self, host: str, count: int = 6) -> Dict[str, Any]:
        """
        Esegue ping ICMP o fallback TCP handshake RTT verso l'host specificato.
        Calcola: Min, Avg, Median, Max, DevStd, Jitter RFC 3550 e Packet Loss %.
        """
        rtts = []
        loss_pct = 0.0

        if is_macos():
            code, out, _ = run_cmd(["ping", "-c", str(count), "-i", "0.2", "-W", "1000", host], timeout=5.0)
            if code == 0 or "packets transmitted" in out:
                rtts, loss_pct = self._parse_bsd_ping(out)
        elif is_linux():
            code, out, _ = run_cmd(["ping", "-c", str(count), "-i", "0.2", "-W", "1", host], timeout=5.0)
            if code == 0 or "packets transmitted" in out:
                rtts, loss_pct = self._parse_bsd_ping(out)
        elif is_windows():
            from core.windows_ping import echo_burst
            outputs, sent = echo_burst(host, count, 3.0, run_cmd)
            rtts = [rtt for out in outputs for rtt in self._parse_windows_ping(out)[0]]
            loss_pct = 100.0 * (sent - len(rtts)) / sent if sent else 100.0

        if not rtts:
            rtts, loss_pct = self._tcp_ping(host, count=count)

        if not rtts:
            return {
                "reachable": False,
                "min_ms": None,
                "avg_ms": None,
                "median_ms": None,
                "max_ms": None,
                "jitter_ms": None,
                "spread_ms": None,
                "iqr_ms": None,
                "mad_ms": None,
                "spike_fraction": 0.0,
                "packet_loss_pct": 100.0,
                "samples_count": 0
            }

        stats = calculate_robust_stats(rtts)

        jitter = calculate_rfc3550_jitter(rtts) or 0.0

        return {
            "reachable": True,
            "min_ms": stats["min_ms"],
            "avg_ms": stats["avg_ms"],
            "median_ms": stats["median_ms"],
            "max_ms": stats["max_ms"],
            "jitter_ms": jitter,
            "spread_ms": stats["spread_ms"],
            "iqr_ms": stats["iqr_ms"],
            "mad_ms": stats["mad_ms"],
            "spike_fraction": stats["spike_fraction"],
            "packet_loss_pct": round(loss_pct, 1),
            "samples_count": len(rtts),
            "samples": rtts
        }

    # ------------------------------------------------------------------
    # Motore di misura throughput (download/upload)
    # ------------------------------------------------------------------
    SPEED_HOST = "speed.cloudflare.com"

    CANDIDATE_DOWNLOAD_ENDPOINTS = [
        {
            "name": "Cloudflare Anycast",
            "url": "https://speed.cloudflare.com/__down?bytes=5000000",
            "probe_url": "https://speed.cloudflare.com/__down?bytes=131072",
            "host": "speed.cloudflare.com",
            "port": 443,
            "path": "/__down?bytes=5000000",
            "scheme": "https",
            "is_dynamic": True
        },
        {
            "name": "Hetzner NBG1 (10G/100G DE)",
            "url": "https://nbg1-speed.hetzner.com/100MB.bin",
            "probe_url": "https://nbg1-speed.hetzner.com/100MB.bin",
            "host": "nbg1-speed.hetzner.com",
            "port": 443,
            "path": "/100MB.bin",
            "scheme": "https",
            "is_dynamic": False
        },
        {
            "name": "Hetzner FSN1 (10G/100G DE)",
            "url": "https://fsn1-speed.hetzner.com/100MB.bin",
            "probe_url": "https://fsn1-speed.hetzner.com/100MB.bin",
            "host": "fsn1-speed.hetzner.com",
            "port": 443,
            "path": "/100MB.bin",
            "scheme": "https",
            "is_dynamic": False
        },
        {
            "name": "DataPacket FRA (Tier-1)",
            "url": "https://fra.download.datapacket.com/100mb.bin",
            "probe_url": "https://fra.download.datapacket.com/100mb.bin",
            "host": "fra.download.datapacket.com",
            "port": 443,
            "path": "/100mb.bin",
            "scheme": "https",
            "is_dynamic": False
        },
        {
            "name": "Tele2 / GARR Mirror",
            "url": "http://speedtest.tele2.net/100MB.zip",
            "probe_url": "http://speedtest.tele2.net/100MB.zip",
            "host": "speedtest.tele2.net",
            "port": 80,
            "path": "/100MB.zip",
            "scheme": "http",
            "is_dynamic": False
        }
    ]

    def select_best_endpoints(self, timeout_s: float = 0.4) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """
        Pre-Flight Latency & Readiness Check (<= 400 ms totali, parallelo):
        Invia richieste Range minime (128 KB) o HEAD ai server candidati in parallelo.
        Scarta endpoint con 429/5xx o timeout > 500 ms.
        Seleziona l'endpoint primario con RTT minore / massima prontezza.
        """
        if os.environ.get("NETPROBE_SPEED_HOST"):
            return {
                "name": "Custom Host",
                "host": self.speed_host,
                "port": self.speed_port,
                "path": "/__down?bytes=5000000",
                "scheme": self.speed_scheme,
                "url": f"{self.speed_scheme}://{self.speed_host}:{self.speed_port}/__down?bytes=5000000",
                "is_dynamic": True
            }, None

        import concurrent.futures
        results = []

        def probe_ep(ep):
            t0 = time.perf_counter()
            try:
                headers = {
                    "User-Agent": "NetProbe/3.0",
                    "Range": "bytes=0-131071"
                }
                req = urllib.request.Request(ep.get("probe_url") or ep["url"], headers=headers)
                with urllib.request.urlopen(req, timeout=0.5) as resp:
                    status = resp.status
                    if status in (200, 206):
                        _ = resp.read(131072)
                        dt_ms = (time.perf_counter() - t0) * 1000.0
                        if dt_ms <= 500.0:
                            return (ep, dt_ms)
            except Exception:
                pass
            return None

        from core.scan_runner import ScanThreadPoolExecutor
        with ScanThreadPoolExecutor(max_workers=len(self.CANDIDATE_DOWNLOAD_ENDPOINTS)) as pool:
            futures = [pool.submit(probe_ep, ep) for ep in self.CANDIDATE_DOWNLOAD_ENDPOINTS]
            done, _ = concurrent.futures.wait(futures, timeout=max(0.40, timeout_s))
            for f in done:
                res = f.result()
                if res:
                    results.append(res)

        if not results:
            primary = dict(self.CANDIDATE_DOWNLOAD_ENDPOINTS[0])
            secondary = dict(self.CANDIDATE_DOWNLOAD_ENDPOINTS[1])
            return primary, secondary

        # Ordina per RTT crescente (più veloce per primo)
        results.sort(key=lambda x: x[1])
        primary = dict(results[0][0])
        primary["rtt_ms"] = round(results[0][1], 2)
        secondary = None
        if len(results) > 1:
            secondary = dict(results[1][0])
            secondary["rtt_ms"] = round(results[1][1], 2)
        return primary, secondary

    def _summarize_stream(self, series, warmup: float, end_t: float,
                          min_steady_s: float = 4.0) -> Dict[str, Any]:
        """
        series: [(t_s, cumulative_bytes)] campionati a intervalli regolari.
        Throughput sostenuto = byte trasferiti dopo il warm-up / tempo trascorso dopo il warm-up
        (gli intervalli a 0 Mbps NON vengono scartati: sono parte della realtà della linea).
        Picco = 90° percentile delle velocità su finestre mobili di 1 s.
        """
        if len(series) < 2:
            return {"sustained_mbps": 0.0, "peak_mbps": 0.0, "stability_pct": 0.0, "samples": []}

        def bytes_at(t):
            prev = series[0]
            for p in series:
                if p[0] >= t:
                    if p[0] == prev[0]:
                        return p[1]
                    f = (t - prev[0]) / (p[0] - prev[0])
                    return prev[1] + f * (p[1] - prev[1])
                prev = p
            return series[-1][1]

        total_t = series[-1][0]
        warm = warmup if total_t - warmup >= min_steady_s else 0.0
        span = total_t - warm
        sustained = ((series[-1][1] - bytes_at(warm)) * 8.0) / (span * 1e6) if span > 0 else 0.0

        # Finestre mobili da 1 s (passo 0.25 s) dopo il warm-up
        windows = []
        t = warm + 1.0
        while t <= total_t + 1e-9:
            windows.append(((bytes_at(t) - bytes_at(t - 1.0)) * 8.0) / 1e6)
            t += 0.25
        if not windows:
            windows = [sustained]
        ordered = sorted(windows)
        peak = ordered[min(int(len(ordered) * 0.9), len(ordered) - 1)]
        stability = 100.0
        if len(windows) > 1 and sustained > 0:
            stability = max(0.0, min(100.0, 100.0 - (statistics.pstdev(windows) / sustained) * 100.0))

        # Serie per il grafico: velocità per intervallo (zeri inclusi)
        samples = []
        for (t0, b0), (t1, b1) in zip(series, series[1:]):
            if t1 > t0:
                samples.append((round(t1, 2), round(((b1 - b0) * 8.0) / ((t1 - t0) * 1e6), 2)))

        return {
            "sustained_mbps": round(sustained, 2),
            "peak_mbps": round(max(peak, sustained), 2),
            "stability_pct": round(stability, 1),
            "samples": samples,
        }

    def _run_stream(self, direction: str, duration: float, workers: int, warmup: float,
                    idle_rtt: float, ping_host: str = "1.1.1.1", live_cb=None,
                    endpoint: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], float]:
        if direction == "up":
            return self.measure_upload_stream(duration, workers, idle_rtt, ping_host, live_cb)
        import http.client
        import ssl

        stop_event = threading.Event()
        lock = threading.Lock()
        counter = [0]
        stream_errors = []
        backoff_until = [0.0]
        rate_limit_count = [0]
        max_retry_after: List[Optional[float]] = [None]
        rate_limit_stopped = [False]
        error_count = [0]
        ssl_ctx = ssl.create_default_context()
        CH = 128 * 1024
        endpoint = endpoint or {}
        host = endpoint.get("host", self.speed_host)
        port = endpoint.get("port", self.speed_port)
        scheme = endpoint.get("scheme", self.speed_scheme)
        t0_ref = [0.0]

        def connect():
            if scheme == "http":
                conn = http.client.HTTPConnection(host, port, timeout=5)
            else:
                conn = http.client.HTTPSConnection(host, port, timeout=5, context=ssl_ctx)
            conn.connect()
            return conn

        def record_dl_error(entry):
            with lock:
                error_count[0] += 1
                if len(stream_errors) < 20:
                    stream_errors.append(entry)

        def download_worker():
            buf = bytearray(CH)
            req_size = 5_000_000
            path_tmpl = endpoint.get("path", getattr(self, "speed_path", "/__down?bytes=5000000"))
            is_dynamic = endpoint.get("is_dynamic", getattr(self, "speed_is_dynamic", True))
            conn = None
            while not stop_event.is_set():
                with lock:
                    if rate_limit_stopped[0]:
                        break
                    wait_s = backoff_until[0] - time.perf_counter()
                if wait_s > 0:
                    stop_event.wait(min(wait_s, 0.25))
                    continue
                if conn is None:
                    try:
                        conn = connect()
                    except Exception as e:
                        record_dl_error({"direction": "down", "server": host, "error": f"{type(e).__name__}: {e}"})
                        stop_event.wait(0.1)
                        continue
                try:
                    req_path = f"/__down?bytes={req_size}" if is_dynamic else path_tmpl
                    headers = {
                        "User-Agent": "NetProbe/3.0",
                        "Connection": "keep-alive"
                    }
                    conn.request("GET", req_path, headers=headers)
                    resp = conn.getresponse()
                    if resp.status not in (200, 206):
                        retry_after_s = None
                        if resp.status == 429:
                            retry_after_s = _parse_retry_after(resp.getheader("Retry-After"))
                        err_entry = {
                            "direction": "down",
                            "server": host,
                            "status": resp.status,
                            "reason": resp.reason,
                            "error": f"HTTP {resp.status} {resp.reason}"
                        }
                        if retry_after_s is not None:
                            err_entry["retry_after_s"] = retry_after_s
                        record_dl_error(err_entry)
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
                        if resp.status == 429:
                            now_p = time.perf_counter()
                            with lock:
                                rate_limit_count[0] += 1
                                if retry_after_s is not None:
                                    prev = max_retry_after[0]
                                    max_retry_after[0] = retry_after_s if prev is None else max(prev, retry_after_s)
                                remaining = max(0.0, duration - (now_p - t0_ref[0])) if t0_ref[0] > 0 else duration
                                # Honor server Retry-After; avoid repeated requests to a rate-limiting endpoint.
                                if (retry_after_s is not None and retry_after_s >= remaining) or rate_limit_count[0] >= 2:
                                    rate_limit_stopped[0] = True
                                    stop_event.set()
                                    break
                                delay = retry_after_s if retry_after_s is not None else 1.0
                                if delay >= remaining:
                                    rate_limit_stopped[0] = True
                                    stop_event.set()
                                    break
                                backoff_until[0] = max(backoff_until[0], now_p + delay)
                            if is_dynamic and req_size > 1_000_000:
                                req_size = 1_000_000
                            stop_event.wait(min(delay, 0.25))
                            continue
                        if resp.status == 403 and is_dynamic and req_size > 1_000_000:
                            req_size = 1_000_000
                        stop_event.wait(0.3)
                        continue

                    while not stop_event.is_set():
                        n = resp.readinto(buf)
                        if not n:
                            break
                        with lock:
                            counter[0] += n

                    # Verifica se il server ha chiuso o richiede chiusura
                    conn_hdr = resp.getheader("Connection", "").lower()
                    if conn_hdr == "close":
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None

                except Exception as e:
                    record_dl_error({"direction": "down", "server": host, "error": f"{type(e).__name__}: {e}"})
                    if conn:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
                    stop_event.wait(0.1)

            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

        loaded_rtts: List[float] = []

        def loaded_pinger():
            time.sleep(warmup)
            while not stop_event.is_set():
                m = self.ping_host(ping_host, count=2)
                if m.get("median_ms") is not None:
                    loaded_rtts.append(m["median_ms"])
                time.sleep(0.2)

        from core.scan_runner import get_active_scan_context, spawn_daemon_thread
        scan_ctx = get_active_scan_context()
        target = download_worker
        t0 = time.perf_counter()
        t0_ref[0] = t0
        threads = [spawn_daemon_thread(target, ctx=scan_ctx) for _ in range(workers)]
        for th in threads:
            th.start()
        spawn_daemon_thread(loaded_pinger, ctx=scan_ctx).start()

        series = [(0.0, 0)]
        worker_limit = 8 if idle_rtt is not None and idle_rtt > 15.0 else 6
        while True:
            stop_event.wait(0.2)
            now = time.perf_counter() - t0
            with lock:
                cur = counter[0]
                is_rl_stopped = rate_limit_stopped[0]
                rl_seen = rate_limit_count[0] > 0
            last_t, last_b = series[-1]
            rate = ((cur - last_b) * 8.0) / ((now - last_t) * 1e6) if now > last_t else 0.0
            series.append((now, cur))
            if live_cb:
                live_cb(round(now, 1), round(rate, 1))

            # Detect a fast link from an interval without averaging in TCP startup,
            # but never scale up workers against a rate-limiting endpoint.
            if not rl_seen and not is_rl_stopped and rate > 100.0 and 0.4 <= now < duration - 1.0:
                for _ in range(worker_limit - len(threads)):
                    extra_th = spawn_daemon_thread(target, ctx=scan_ctx)
                    threads.append(extra_th)
                    extra_th.start()

            if is_rl_stopped or stop_event.is_set() or now >= duration or (scan_ctx is not None and scan_ctx.should_stop()):
                stop_event.set()
                break

        stop_event.set()

        stats = self._summarize_stream(series, warmup, series[-1][0])
        loaded = round(statistics.median(loaded_rtts), 2) if loaded_rtts else None
        rl_flag = rate_limit_count[0] > 0
        stats.update({
            "total_bytes": series[-1][1],
            "duration_s": round(series[-1][0], 2),
            "errors": list(stream_errors),
            "error_count": error_count[0],
            "rate_limited": rl_flag,
            "rate_limit_count": rate_limit_count[0],
            "retry_after_s": max_retry_after[0],
            "server": host,
        })
        stats["valid"] = _valid_download(stats)
        stats["status"] = _measurement_status(stats["valid"], rl_flag)
        return stats, loaded

    def measure_download_stream(self, duration: float = 8.0, workers: int = 4, idle_rtt: float = 15.0, ping_host: str = "1.1.1.1", live_cb=None, endpoint=None):
        """Download a tempo controllato, connessioni persistenti, warm-up 1.5 s scartato."""
        warm = getattr(self, "warmup_duration", 1.5)
        return self._run_stream("down", duration, workers, warm, idle_rtt, ping_host=ping_host, live_cb=live_cb, endpoint=endpoint)

    @staticmethod
    def _upload_workers(download_mbps=None, link_speed_mbps=None):
        return PerformanceTester._upload_profile(download_mbps)[0]

    @staticmethod
    def _upload_profile(download_mbps=None):
        # LAN adapter speed does not describe the capacity of the upstream WAN.
        if download_mbps and download_mbps >= 150.0:
            return 3, 64 * 1024, 25 * 1024 * 1024
        if download_mbps and download_mbps >= 60.0:
            return 3, 64 * 1024, 10 * 1024 * 1024
        return 2, 32 * 1024, 2 * 1024 * 1024

    def measure_upload_stream(self, duration: float = 8.0, workers=None,
                              idle_rtt: float = 15.0, ping_host: str = "1.1.1.1",
                              live_cb=None, download_mbps=None, link_speed_mbps=None):
        """Timed payload writes with persistent per-worker HTTP connections.

        Counts socket-accepted bytes (not remote acknowledgements). Setup precedes
        the first payload timestamp; later reconnect/response stalls remain in
        the samples. Response timeouts preserve completed payload writes; explicit
        HTTP rejections still invalidate that worker's measurement.
        """
        import http.client
        import ssl

        duration = max(0.1, float(duration))
        _, chunk_size, post_body_size = self._upload_profile(download_mbps)
        write_buffer = memoryview(_STATIC_UPLOAD_BUFFER)
        worker_count = max(1, min(6, int(workers))) if workers is not None else self._upload_workers(
            download_mbps, link_speed_mbps)
        warm = max(1.0, min(1.5, getattr(self, "warmup_duration", 1.5)))
        ssl_ctx = ssl.create_default_context()
        stop = threading.Event()
        started = threading.Event()
        lock = threading.Lock()
        state = {"start": None, "bytes": 0, "accepted": 0, "error_count": 0,
                 "rate_limit_count": 0, "retry_after_s": None, "rate_limited": False}
        errors, active, loaded_rtts = [], set(), []
        response_timeouts = []
        write_timeout = None
        healthy_workers = set()

        def record_error(error, status=None, reason=None, retry_after_s=None):
            with lock:
                state["error_count"] += 1
                if len(errors) < 20:
                    entry = {"direction": "up", "server": self.speed_host, "error": str(error)}
                    if status is not None:
                        entry["status"] = status
                    if reason is not None:
                        entry["reason"] = reason
                    if retry_after_s is not None:
                        entry["retry_after_s"] = retry_after_s
                    errors.append(entry)

        def worker():
            nonlocal write_timeout
            conn = None
            body_limit = body_len = post_body_size
            try:
                while not stop.is_set():
                    awaiting_response = False
                    try:
                        if conn is None:
                            cls = http.client.HTTPConnection if self.speed_scheme == "http" else http.client.HTTPSConnection
                            kwargs = {} if self.speed_scheme == "http" else {"context": ssl_ctx}
                            conn = cls(self.speed_host, self.speed_port, timeout=2.0, **kwargs)
                            conn.connect()
                            with lock:
                                active.add(conn)
                            if stop.is_set():
                                break
                            try:
                                conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * chunk_size)
                            except OSError:
                                pass
                        conn.sock.settimeout(3.5)
                        conn.putrequest("POST", "/__up")
                        conn.putheader("Content-Type", "application/octet-stream")
                        conn.putheader("Content-Length", str(body_len))
                        conn.putheader("Connection", "keep-alive")
                        conn.putheader("User-Agent", "NetProbe/3.1")
                        conn.endheaders()
                        sent = 0
                        while sent < body_len:
                            with lock:
                                if stop.is_set():
                                    break
                                before = time.perf_counter()
                                if state["start"] is None:
                                    state["start"] = before
                                    started.set()
                                origin = state["start"]
                            if before - origin >= duration:
                                break
                            # Wrap within the shared payload for POSTs larger than the buffer.
                            offset = sent % len(write_buffer)
                            block = write_buffer[offset:offset + min(chunk_size, body_len - sent)]
                            try:
                                n = conn.sock.send(block)
                            except (socket.timeout, TimeoutError) as exc:
                                # Keep the offset for a retry, including on SSL sockets.
                                with lock:
                                    if write_timeout is None and not stop.is_set():
                                        write_timeout = {"direction": "up", "error": f"{type(exc).__name__}: {exc}"}
                                continue
                            if n <= 0:
                                raise ConnectionError("Upload socket closed")
                            sent += n
                            with lock:
                                state["bytes"] += n
                        if sent != body_len or stop.is_set():
                            if sent:
                                with lock:
                                    healthy_workers.add(threading.get_ident())
                            break  # Incomplete final request must never be reused.
                        with lock:
                            healthy_workers.add(threading.get_ident())
                        awaiting_response = True
                        with lock:
                            remaining = duration - (time.perf_counter() - state["start"])
                        conn.sock.settimeout(max(0.001, min(1.5, remaining)))
                        resp = conn.getresponse()
                        status = resp.status
                        # Only missing responses are tolerated, never known rejections.
                        awaiting_response = 200 <= status < 300
                        # Drain responses in bounded buffers before reusing HTTP/1.1.
                        while not stop.is_set() and resp.read(65536):
                            pass
                        if 200 <= status < 300:
                            with lock:
                                state["accepted"] += 1
                                healthy_workers.add(threading.get_ident())
                            body_len = body_limit
                        else:
                            retry_after_s = _parse_retry_after(resp.getheader("Retry-After")) if status == 429 else None
                            with lock:
                                healthy_workers.discard(threading.get_ident())
                                if status == 429:
                                    state["rate_limited"] = True
                                    state["rate_limit_count"] += 1
                                    if retry_after_s is not None:
                                        prev = state["retry_after_s"]
                                        state["retry_after_s"] = retry_after_s if prev is None else max(prev, retry_after_s)
                            record_error("HTTP {} {}".format(status, resp.reason),
                                         status=status, reason=resp.reason, retry_after_s=retry_after_s)
                            if status == 429:
                                stop.set()
                                break
                            if status == 413 and body_len > 256 * 1024:
                                body_limit = body_len = max(256 * 1024, body_len // 2)
                            else:
                                break
                        if resp.will_close or status == 413:
                            with lock:
                                active.discard(conn)
                            conn.close()
                            conn = None
                    except Exception as exc:
                        if not stop.is_set():
                            if isinstance(exc, (socket.timeout, TimeoutError)) and awaiting_response:
                                with lock:
                                    healthy_workers.add(threading.get_ident())
                                    response_timeouts.append({"direction": "up", "error": f"{type(exc).__name__}: {exc}"})
                            else:
                                with lock:
                                    healthy_workers.discard(threading.get_ident())
                                record_error("{}: {}".format(type(exc).__name__, exc))
                        if conn is not None:
                            with lock:
                                active.discard(conn)
                            conn.close()
                            conn = None
                        stop.wait(0.1)
            finally:
                if conn is not None:
                    with lock:
                        active.discard(conn)
                    conn.close()

        def pinger():
            if stop.wait(warm):
                return
            while not stop.is_set():
                result = self.ping_host(ping_host, count=2)
                if result.get("median_ms") is not None:
                    loaded_rtts.append(result["median_ms"])
                stop.wait(0.2)

        from core.scan_runner import ScanThreadPoolExecutor, get_active_scan_context, spawn_daemon_thread
        scan_ctx = get_active_scan_context()
        pool = ScanThreadPoolExecutor(max_workers=6, ctx=scan_ctx)
        futures = [pool.submit(worker) for _ in range(worker_count)]
        series = [(0.0, 0)]
        try:
            # Bound readiness independently from the eight-second transfer window.
            setup_deadline = time.perf_counter() + 5.0
            while not started.wait(0.05):
                if time.perf_counter() >= setup_deadline or all(f.done() for f in futures) or (scan_ctx is not None and scan_ctx.should_stop()):
                    break
            if started.is_set() and not (scan_ctx is not None and scan_ctx.should_stop()):
                spawn_daemon_thread(pinger, ctx=scan_ctx).start()
                last_t, last_b = 0.0, 0
                while True:
                    with lock:
                        origin = state["start"]
                    stop.wait(min(0.1, max(0.0, duration - (time.perf_counter() - origin))))
                    with lock:
                        now, cur = time.perf_counter() - origin, state["bytes"]
                    series.append((now, cur))
                    rate = (cur - last_b) * 8 / ((now - last_t) * 1e6) if now > last_t else 0
                    if live_cb:
                        live_cb(round(now, 1), round(rate, 1))
                    last_t, last_b = now, cur
                    if now >= duration or all(f.done() for f in futures) or (scan_ctx is not None and scan_ctx.should_stop()):
                        break
        finally:
            with lock:
                stop.set()
                ended_at = time.perf_counter()
                connections = list(active)
            for conn in connections:
                try:
                    conn.sock.shutdown(socket.SHUT_RDWR)
                except (OSError, AttributeError):
                    pass
            if scan_ctx is not None and scan_ctx.should_stop():
                pool.shutdown(wait=False, cancel_futures=True)
            else:
                pool.shutdown(wait=True)

        # Account for successful writes that returned during the shutdown race.
        if state["bytes"] != series[-1][1]:
            if len(series) == 1:
                series.append((ended_at - state["start"], state["bytes"]))
            else:
                series[-1] = (series[-1][0], state["bytes"])
        stats = self._summarize_upload(series, warm)
        valid = bool(healthy_workers) and series[-1][1] >= 2 * 1024 * 1024 and len(stats["samples"]) >= 3
        if not valid:
            stats.update(sustained_mbps=0.0, peak_mbps=0.0)
            if write_timeout is not None:
                errors.append(write_timeout)
            errors.extend(response_timeouts)
        rl_flag = bool(state["rate_limited"])
        stats.update(total_bytes=series[-1][1], duration_s=round(series[-1][0], 2), server=self.speed_host,
                     errors=errors, error_count=state["error_count"], valid=valid,
                     status=_measurement_status(valid, rl_flag),
                     rate_limited=rl_flag, rate_limit_count=state["rate_limit_count"],
                     retry_after_s=state["retry_after_s"],
                     invalid_reason=None if valid else "Upload payload or endpoint validation insufficient",
                     workers=worker_count, chunk_size=chunk_size, post_body_size=post_body_size,
                     completed_requests=state["accepted"])
        loaded = round(statistics.median(loaded_rtts), 2) if loaded_rtts else None
        return stats, loaded

    def _summarize_upload(self, series, warm):
        stats = self._summarize_stream(series, warm, series[-1][0], min_steady_s=1.0)
        # Preserve stalls in the graph and stability calculation. The upload
        # headline is the mean of the top 80% of post-warmup intervals.
        stable = [(b1 - b0) * 8 / ((t1 - t0) * 1e6)
                  for (t0, b0), (t1, b1) in zip(series, series[1:])
                  if t0 >= warm and t1 > t0]
        if any(stable):
            ordered = sorted(stable)
            stats["sustained_mbps"] = round(statistics.mean(ordered[int(len(ordered) * 0.2):]), 2)
            stats["peak_mbps"] = max(stats["peak_mbps"], stats["sustained_mbps"])
        elif stats["sustained_mbps"] == 0 and series[-1][1] > 0:
            # A long terminal stall can leave all measured writes in the warm-up.
            stats = self._summarize_stream(series, 0.0, series[-1][0])
        return stats

    def measure_tool_ceiling(self, duration: float = 0.25) -> float:
        """
        Misura il throughput limite dell'interprete e del client di test (tool ceiling)
        eseguendo un trasferimento contro un server HTTP locale su loopback (127.0.0.1).
        """
        import http.server

        class NullHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", "100000000")
                self.end_headers()
                chunk = b"0" * 65536
                try:
                    for _ in range(500):
                        self.wfile.write(chunk)
                except Exception:
                    pass
            def log_message(self, *args):
                pass

        try:
            server = http.server.HTTPServer(("127.0.0.1", 0), NullHandler)
            port = server.server_port
            th = threading.Thread(target=server.serve_forever, daemon=True)
            th.start()

            total_bytes = 0
            t0 = time.perf_counter()
            with urllib.request.urlopen(f"http://127.0.0.1:{port}", timeout=1.0) as resp:
                while time.perf_counter() - t0 < duration:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
            dt = time.perf_counter() - t0
            server.shutdown()
            server.server_close()
            if dt > 0 and total_bytes > 0:
                mbps = (total_bytes * 8.0) / (dt * 1e6)
                return round(mbps, 1)
        except Exception:
            pass
        return 5000.0

    def _measure_secondary_endpoint(self, endpoint: Optional[Dict[str, Any]] = None, timeout: float = 2.5) -> Optional[Dict[str, Any]]:
        """Esegue un campione di download su un endpoint secondario indipendente ad alta capacità per verifica incrociata."""
        if os.environ.get("NETPROBE_SPEED_HOST") or getattr(self, "speed_host", None) in ("127.0.0.1", "localhost") or getattr(self, "speed_port", 443) != 443:
            return None
        url = (endpoint.get("url") if endpoint else None) or "https://nbg1-speed.hetzner.com/100MB.bin"
        server_host = (endpoint.get("host") if endpoint else None) or "nbg1-speed.hetzner.com"
        try:
            t0 = time.perf_counter()
            req = urllib.request.Request(url, headers={"User-Agent": "NetProbe/3.0", "Range": "bytes=0-104857599"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                total = 0
                samples = []
                last_t = t0
                last_bytes = 0
                buf_size = 131072
                while time.perf_counter() - t0 < 1.0:
                    chunk = resp.read(buf_size)
                    if not chunk:
                        break
                    total += len(chunk)
                    now = time.perf_counter()
                    dt_slice = now - last_t
                    if dt_slice >= 0.15:
                        s_mbps = ((total - last_bytes) * 8.0) / (dt_slice * 1e6)
                        samples.append(s_mbps)
                        last_t = now
                        last_bytes = total
                dt = time.perf_counter() - t0
                if dt > 0 and total > 0:
                    sustained = round((total * 8.0) / (dt * 1e6), 2)
                    if samples:
                        # Scarta il primo 25% di campioni (ramp-up) e calcola il 90° percentile
                        idx = int(len(samples) * 0.25)
                        tail = samples[idx:] if idx < len(samples) else samples
                        st = sorted(tail)
                        p90_idx = min(int(len(st) * 0.90), len(st) - 1)
                        peak = max(sustained, round(float(st[p90_idx]), 2))
                    else:
                        peak = sustained
                    return {
                        "sustained_mbps": sustained, "peak_mbps": peak, "samples": samples,
                        "server": server_host, "total_bytes": total, "duration_s": round(dt, 2),
                    }
        except urllib.error.HTTPError as exc:
            retry_after_s = _parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            code = exc.code
            reason = exc.reason
            exc.close()
            if code == 429:
                return {
                    "sustained_mbps": 0.0, "peak_mbps": 0.0, "samples": [],
                    "server": server_host, "total_bytes": 0, "duration_s": 0.0,
                    "valid": False, "status": "invalid", "rate_limited": True,
                    "rate_limit_count": 1,
                    "retry_after_s": retry_after_s,
                    "error": f"HTTP {code} {reason}",
                }
        except Exception:
            pass
        return None

    def _calculate_bufferbloat_grade(self, max_delta: float, dl_delta: float, ul_delta: float) -> Tuple[str, str]:
        """Assegna un grading da A+ a F in base al massimo incremento di latenza sotto carico."""
        if max_delta <= 5.0:
            grade = "A+"
            desc = f"Eccezionale: Nessun bufferbloat significativo (DL: +{dl_delta}ms, UL: +{ul_delta}ms)."
        elif max_delta <= 15.0:
            grade = "A"
            desc = f"Ottimo: Minimo ritardo aggiunto sotto traffico intenso (DL: +{dl_delta}ms, UL: +{ul_delta}ms)."
        elif max_delta <= 35.0:
            grade = "B"
            desc = f"Buono: Lieve accumulo di coda nel modem/router (DL: +{dl_delta}ms, UL: +{ul_delta}ms)."
        elif max_delta <= 75.0:
            grade = "C"
            desc = f"Moderato: Coda evidente; possibili micro-scatti durante gaming o streaming intensi (DL: +{dl_delta}ms, UL: +{ul_delta}ms)."
        elif max_delta <= 150.0:
            grade = "D"
            desc = f"Alto: Forte accumulo di coda; latenza triplicata sotto traffico (DL: +{dl_delta}ms, UL: +{ul_delta}ms)."
        else:
            grade = "F"
            desc = f"Grave: Bufferbloat critico; la latenza collassa durante trasferimenti (DL: +{dl_delta}ms, UL: +{ul_delta}ms)."

        return grade, desc

    def _parse_bsd_ping(self, output: str) -> Tuple[List[float], float]:
        rtts = []
        loss = 0.0
        for m in re.finditer(r"time=([0-9\.]+)\s*ms", output):
            try:
                rtts.append(float(m.group(1)))
            except ValueError:
                pass

        m_loss = re.search(r"([0-9\.]+)%\s*packet loss", output)
        if m_loss:
            try:
                loss = float(m_loss.group(1))
            except ValueError:
                pass

        return rtts, loss

    def _parse_windows_ping(self, output: str) -> Tuple[List[float], float]:
        rtts = []
        loss = 0.0
        for m in re.finditer(r"(?:time|durata|tempo)\s*[=<]\s*([0-9\.]+)\s*ms", output, re.IGNORECASE):
            try:
                rtts.append(float(m.group(1)))
            except ValueError:
                pass

        m_loss = re.search(r"\((\d+)%\s*(?:loss|persi)\)", output, re.IGNORECASE)
        if m_loss:
            try:
                loss = float(m_loss.group(1))
            except ValueError:
                pass

        return rtts, loss

    def _tcp_ping(self, host: str, port: int = 443, count: int = 5) -> Tuple[List[float], float]:
        rtts = []
        failures = 0
        for _ in range(count):
            t0 = time.perf_counter()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            try:
                s.connect((host, port))
                dt = (time.perf_counter() - t0) * 1000.0
                rtts.append(dt)
            except Exception:
                failures += 1
            finally:
                s.close()
            time.sleep(0.1)

        total = len(rtts) + failures
        loss = (failures / total * 100.0) if total > 0 else 100.0
        return rtts, loss
