"""Relate measured performance to the access links observed in the same scan."""

import math
import re


WIFI_CLASSIFICATION_NOTE = (
    "Un segnale Wi-Fi debole può far stimare in modo errato il mezzo fisico dell'ultimo miglio."
)


def _number(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return value
    return None


def _latency(source):
    if source.get("reachable") is False or source.get("is_responsive") is False:
        return {}
    metrics = {key: value for key in ("median_ms", "jitter_ms", "p95_ms", "iqr_ms", "samples_count")
               if (value := _number(source.get(key))) is not None and value >= 0}
    samples = sorted(value for sample in (source.get("samples") or [])
                     if (value := _number(sample)) is not None and value >= 0)
    # With fewer than 20 observations the nearest-rank p95 is just the maximum.
    if "p95_ms" not in metrics and len(samples) >= 20:
        metrics["p95_ms"] = round(samples[math.ceil(len(samples) * 0.95) - 1], 2)
    if any(key != "samples_count" for key in metrics):
        return metrics
    return {}


def analyze_access_performance(lan, wan, perf, physical_medium):
    iface = lan.get("primary_interface") or {}
    iface_type = (lan.get("interface_type") or iface.get("type") or "").casefold()
    wifi = lan.get("wifi") or {}
    ethernet = lan.get("ethernet") or {}
    radio = (lan.get("cellular") or wan.get("cellular") or {})
    direct_modem = radio.get("source") == "modemmanager"
    medium = (physical_medium.get("predicted_medium") or "").casefold()

    gateway = _latency(perf.get("gateway_latency") or {})
    end_to_end = _latency(perf.get("primary_latency") or {})
    provider = _latency(physical_medium.get("bng_hop") or {})
    latency = {key: value for key, value in (
        ("gateway", gateway), ("provider", provider), ("end_to_end", end_to_end)) if value}

    gateway_jitter = gateway.get("jitter_ms")
    wan_jitter = end_to_end.get("jitter_ms")
    provider_jitter = provider.get("jitter_ms")
    local_variability = gateway_jitter is not None and gateway_jitter >= 5
    upstream_variability = (gateway_jitter is not None and provider_jitter is not None
                            and provider_jitter - gateway_jitter >= 5)

    speed = perf.get("speed") or {}
    throughput = {}
    for direction in ("download", "upload"):
        details = speed.get(direction) or {}
        if details.get("valid", speed.get("valid")) is False:
            continue
        for suffix in ("mbps", "peak_mbps"):
            key = f"{direction}_{suffix}"
            value = _number(speed.get(key, details.get(suffix)))
            if value is not None and value >= 0:
                throughput[key] = value

    links, notes = {}, []
    wifi_noise_evidence = False
    if iface_type in ("wi-fi", "wifi", "wireless") or (
        not iface_type and wifi.get("connected")
    ):
        keys = ("wifi_generation", "channel", "rssi_dbm", "noise_dbm", "snr_db",
                "tx_rate_mbps", "channel_utilization_pct")
        link = links["wifi"] = {key: wifi[key] for key in keys if wifi.get(key) is not None}
        snr = _number(link.get("snr_db"))
        rssi, noise = _number(link.get("rssi_dbm")), _number(link.get("noise_dbm"))
        if snr is None and rssi is not None and noise is not None:
            snr = rssi - noise
        busy = _number(link.get("channel_utilization_pct"))
        if busy is not None and 80 <= busy <= 100:
            notes.append("L'alta occupazione del canale Wi-Fi è compatibile con contesa, ritardi e banda utile più variabile.")
        wifi_noise_evidence = snr is not None and snr < 20
        if wifi_noise_evidence:
            notes.append("Il basso rapporto segnale/rumore Wi-Fi è compatibile con ritrasmissioni e banda utile ridotta.")
            if local_variability:
                notes.append(f"Il jitter misurato verso il gateway ({gateway_jitter:g} ms) è coerente con l'instabilità del collegamento Wi-Fi.")
        tx_rate = _number(link.get("tx_rate_mbps"))
        upload = throughput.get("upload_mbps")
        if tx_rate and tx_rate > 0 and upload is not None:
            notes.append(f"L'upload misurato equivale al {100 * upload / tx_rate:.1f}% della velocità radio TX riportata. "
                         "La velocità radio è lorda e può variare durante il test.")
    elif not direct_modem and (iface_type == "ethernet" or (not iface_type and ethernet.get("active"))):
        link = links["ethernet"] = {key: ethernet[key] for key in (
            "speed_mbps", "duplex", "media_description") if ethernet.get(key) is not None}
        rate = _number(link.get("speed_mbps"))
        if rate and rate > 0:
            utilization = {
                direction: round(100 * throughput[f"{direction}_mbps"] / rate, 1)
                for direction in ("download", "upload") if f"{direction}_mbps" in throughput
            }
            if utilization:
                shares = ", ".join(f"{key} {pct:g}%" for key, pct in utilization.items())
                notes.append(f"Banda misurata rispetto alla velocità Ethernet negoziata: {shares}. "
                             "Il confronto usa la velocità lorda del collegamento locale.")
                if max(utilization.values()) > 100:
                    notes.append("La banda misurata supera la velocità Ethernet riportata. "
                                 "Il collegamento potrebbe essere cambiato tra le due misure.")
        if re.fullmatch(r"half(?:[ -]duplex)?", str(link.get("duplex") or ""), flags=re.I):
            notes.append("Il collegamento Ethernet half-duplex condivide la capacità tra le due direzioni.")

    if (iface_type in ("cellular", "wwan", "mobile broadband") or radio
            or "mobile cellular" in medium):
        keys = ("rsrp_dbm", "rsrq_db", "sinr_db", "snr_db")
        link = links["cellular"] = {key: value for key in keys
                                   if (value := _number(radio.get(key))) is not None}
        rsrp = link.get("rsrp_dbm")
        if rsrp is not None and rsrp < -100:
            notes.append("L'RSRP basso indica segnale cellulare debole, una condizione compatibile con banda ridotta e latenza variabile.")
            if upstream_variability:
                notes.append(f"Il jitter sale da {gateway_jitter:g} ms verso il gateway a {provider_jitter:g} ms al primo salto operatore, "
                             "un andamento compatibile con variabilità sulla tratta cellulare.")
        elif rsrp is not None:
            notes.append("L'RSRP misura la potenza ricevuta. Carico della cella e qualità radio incidono anche sulla banda e sulla latenza.")
        elif not link:
            notes.append("Misure radio cellulari non disponibili per questo test.")
        if link and radio.get("technology"):
            link["technology"] = radio["technology"]

    if local_variability and not wifi_noise_evidence:
        notes.append("Il jitter è già visibile verso il gateway locale. Il collegamento locale può contribuire alla variabilità end-to-end.")
    elif (not local_variability and gateway_jitter is not None and wan_jitter is not None
          and wan_jitter - gateway_jitter >= 5):
        notes.append("Il jitter è maggiore verso Internet che verso il gateway locale. La misura include anche la rete a monte.")
    for scope, label in (("gateway", "verso il gateway locale"),
                         ("provider", "al primo salto operatore"),
                         ("end_to_end", "verso Internet")):
        metrics = latency.get(scope, {})
        p50, p95 = metrics.get("median_ms"), metrics.get("p95_ms")
        if p50 is not None and p95 is not None and p95 - p50 >= 10:
            notes.append(f"Il p95 {label} supera la mediana di {p95 - p50:.1f} ms. I picchi sono più alti della latenza tipica.")

    if not links or not any(links.values()):
        notes.append("Dati di collegamento insufficienti per interpretare le prestazioni misurate.")
    elif not latency and not throughput:
        notes.append("Prestazioni non disponibili per il confronto con il collegamento.")
    else:
        notes.append("Le associazioni descrivono questo test. Per individuare la causa servono misure ripetute al variare delle condizioni.")

    result = {"links": links, "latency": latency, "throughput": throughput, "interpretation": notes}
    result["summary"] = _summary(result)
    return result


def _summary(result):
    lines = []
    link_labels = {
        "wifi_generation": ("Generazione", ""), "channel": ("Canale", ""),
        "rssi_dbm": ("RSSI", " dBm"), "noise_dbm": ("Rumore", " dBm"), "snr_db": ("SNR", " dB"),
        "tx_rate_mbps": ("Velocità TX", " Mbps"), "channel_utilization_pct": ("Occupazione", "%"),
        "speed_mbps": ("Velocità negoziata", " Mbps"), "duplex": ("Duplex", ""), "media_description": ("Mezzo", ""),
        "technology": ("Tecnologia", ""), "rsrp_dbm": ("RSRP", " dBm"), "rsrq_db": ("RSRQ", " dB"), "sinr_db": ("SINR", " dB"),
    }
    for kind, label in (("wifi", "Wi-Fi"), ("ethernet", "Ethernet"), ("cellular", "Cellulare")):
        values = result["links"].get(kind)
        if values:
            detail = ", ".join(f"{name} {values[key]}{unit}" for key, (name, unit) in link_labels.items()
                               if key in values)
            lines.append(f"{label} · {detail}")
    for scope, label in (("gateway", "Gateway locale"), ("provider", "Primo salto operatore"),
                         ("end_to_end", "Internet")):
        if metrics := result["latency"].get(scope):
            detail = ", ".join(f"{name} {metrics[key]:g} ms" for key, name in (
                ("median_ms", "p50"), ("p95_ms", "p95"), ("jitter_ms", "jitter"), ("iqr_ms", "IQR"))
                if key in metrics)
            lines.append(f"{label} · {detail}")
    speed = result["throughput"]
    for direction, label in (("download", "Download"), ("upload", "Upload")):
        sustained, peak = speed.get(f"{direction}_mbps"), speed.get(f"{direction}_peak_mbps")
        detail = ", ".join(f"{name} {value:g} Mbps" for name, value in
                           (("banda", sustained), ("picco", peak)) if value is not None)
        if detail:
            lines.append(f"{label} · {detail}")
    return lines + result["interpretation"]
