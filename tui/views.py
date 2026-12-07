"""
Viste e formattatori per la TUI di NetProbe, la suite di Hai Network.
Genera le righe testuali formattate con attributi per ogni scheda:
1. Panoramica & LAN (Hardware, Wi-Fi/Eth, DHCP/DNS, WAN, NAT, Dispositivi LAN)
2. Mezzo Fisico (Stime, Modello Bayesiano, Hop BNG, Access Profile, BDP, MOS, Idoneità)
3. IXP & Routing Ottico (Peering, Facility, Detour Fibra, Traceroute con ASN & PTR)
4. Performance & Bufferbloat (Matrice Latenza, Bufferbloat DL/UL, Speedtest, psutil)
5. Dati Grezzi JSON (Dump strutturato)
"""

from core.i18n import t as tr

import json
from typing import Dict, Any, List, Tuple, Optional
from core.access_performance import WIFI_CLASSIFICATION_NOTE
from core.report_text import access_line, report_text
from core.peering_presence import (
    PRESENCE_REGIONS, PRESENCE_TITLES, access_asn, exchange_row, facility_row,
    format_presence_rows, network_identity, presence_display, presence_notes,
    presence_sections, related_display, row_sources,
)
from core.system_info import format_system_header


def get_tab_names() -> List[str]:
    """Restituisce i nomi delle schede della TUI (ottimizzati per larghezza 80 colonne)."""
    return [
        tr('1. Panoramica'),
        tr('2. Mezzo Fisico'),
        "3. IXP & Routing",
        "4. Performance",
        tr('5. Dati JSON')
    ]


def _format_section_header(title: str, icon: str = "›") -> List[Tuple[str, str]]:
    """Restituisce l'intestazione formattata di una sezione."""
    return [
        (f" {icon}  {title.upper()}", "bold_yellow"),
        (" " + "─" * 76, "dim")
    ]


def _format_kv(key: str, value: Any, unit: str = "", highlight: bool = False, indent: int = 2) -> Tuple[str, str]:
    """Formatta una coppia chiave-valore allineata con stile."""
    space = " " * indent
    val_str = str(value) if value is not None else tr('N/D')
    if val_str == "N/A":
        val_str = tr('N/D')
    if unit:
        val_str += f" {unit}"
    style = "bold_green" if highlight else "normal"
    return (f"{space}• {key:<34} : {val_str}", style)


def _format_sub_kv(key: str, value: Any, unit: str = "", highlight: bool = False, indent: int = 4) -> Tuple[str, str]:
    """Formatta una sotto-proprietà indentata con stile."""
    space = " " * indent
    val_str = str(value) if value is not None else tr('N/D')
    if val_str == "N/A":
        val_str = tr('N/D')
    if unit:
        val_str += f" {unit}"
    style = "bold_green" if highlight else "normal"
    return (f"{space}└─ {key:<32} : {val_str}", style)


# ==============================================================================
# SCHEDA 1: PANORAMICA, HARDWARE, LAN & WAN
# ==============================================================================

def format_overview(data: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Restituisce le righe formattate per la scheda Panoramica & LAN."""
    lines: List[Tuple[str, str]] = []
    if not data:
        lines.append((tr("Nessun dato disponibile. Premi 'r' per avviare una scansione."), "dim"))
        return lines

    lan = data.get("lan", {})
    wan = data.get("wan", {})
    ixp = data.get("ixp", {})
    perf = data.get("performance", {})
    est = data.get("estimations", {})

    p_iface = lan.get("primary_interface") or {}
    p_name = p_iface.get("name") or lan.get("primary_interface_name") or tr('N/D')
    gw = lan.get("gateway") or {}
    phys = est.get("physical_medium") or {}
    bb = perf.get("bufferbloat") or {}
    speed = perf.get("speed") or {}
    lat_targets = perf.get("latency_targets") or perf.get("latency") or {}

    lines.extend(_format_section_header(tr('Sistema & Interfaccia Attiva')))
    lines.append((format_system_header(data.get('system') or {}, lan), "normal"))
    lines.append(("", "normal"))

    # --- TOPOLOGIA DI RETE ---
    lines.append(("═" * 78, "cyan"))
    lines.append((tr(' TOPOLOGIA DI RETE (Host Locale ──> Gateway ──> BNG ──> IXP/Dorsale ──> Internet)'), "bold_cyan"))
    lines.append(("═" * 78, "cyan"))

    host_str = f"Host: {p_iface.get('ipv4') or tr('N/D')} [{report_text(p_iface.get('type')) or 'LAN'}]"
    gw_str = f"Gateway: {gw.get('ipv4') or tr('N/D')} ({report_text(gw.get('vendor')) or 'Router'})"

    hop2 = ixp.get("hop2_bng") or {}
    bng_str = f"BNG: {hop2.get('ip') or tr('N/D')}"
    if hop2.get("min_ms") is not None:
        bng_str += f" ({hop2.get('min_ms'):.1f}ms)"

    hub_str = f"Hub: {ixp.get('ixp_name') or 'Direct PNI'}"
    if ixp.get("anycast_colo"):
        hub_str += f" [{ixp.get('anycast_colo')}]"

    topo_line = f" [{host_str}] ───> [{gw_str}] ───> [{bng_str}] ───> [{hub_str}]"
    lines.append((topo_line, "bold_white"))
    lines.append(("", "normal"))

    # --- BOX RIASSUNTIVO 2x2 ---
    lines.append(("┌" + "─" * 36 + "┬" + "─" * 39 + "┐", "dim"))

    # Riga 1: Mezzo Fisico & Bufferbloat
    med_name = report_text(phys.get("verdict_label") or phys.get("predicted_medium")) or tr('In analisi...')
    conf_str = f"{phys.get('confidence_pct', 0):.1f}%" if phys.get("confidence_pct") is not None else tr('N/D')
    bb_grade = bb.get("grade") or tr('N/D')
    bb_dl = f"+{bb.get('download_delta_ms', 0):.1f}ms" if bb.get("download_delta_ms") is not None else tr('N/D')
    bb_ul = f"+{bb.get('upload_delta_ms', 0):.1f}ms" if bb.get("upload_delta_ms") is not None else tr('N/D')

    col1 = tr(' MEZZO FISICO: {0}', med_name[:20])
    col2 = tr(' BUFFERBLOAT: Grado {0} (DL {1}, UL {2})', bb_grade, bb_dl, bb_ul)
    lines.append((f"│{col1:<36}│{col2:<39}│", "normal"))

    sub1 = tr('   Confidenza modello: {0}', conf_str)
    idle_ms = f"{bb.get('idle_latency_ms', 0):.1f}ms" if bb.get('idle_latency_ms') is not None else tr('N/D')
    sub2 = tr('   Latenza a riposo: {0}', idle_ms)
    lines.append((f"│{sub1:<36}│{sub2:<39}│", "dim"))

    lines.append(("├" + "─" * 36 + "┼" + "─" * 39 + "┤", "dim"))

    # Riga 2: Velocità & Latenza Media
    dl_mbps = f"{speed.get('download_mbps', 0):.1f} Mbps" if speed.get('download_mbps') else tr('N/D')
    ul_mbps = f"{speed.get('upload_mbps', 0):.1f} Mbps" if speed.get('upload_mbps') else tr('N/D')
    col1 = tr(' BANDA: DL {0} / UL {1}', dl_mbps, ul_mbps)

    # Latenza Cloudflare o primo target valido
    cf_lat = lat_targets.get("Cloudflare DNS") or (next(iter(lat_targets.values())) if lat_targets else {})
    rtt_val = f"{cf_lat.get('median_ms', 0):.1f} ms" if cf_lat.get('median_ms') is not None else tr('N/D')
    jit_val = f"{cf_lat.get('jitter_ms', 0):.2f} ms" if cf_lat.get('jitter_ms') is not None else tr('N/D')
    col2 = tr(' LATENZA: {0} (Jitter {1})', rtt_val, jit_val)
    lines.append((f"│{col1:<36}│{col2:<39}│", "normal"))

    dl_stab = f"Stab: {speed.get('download', {}).get('stability_pct', 0):.1f}%" if speed.get('download') else ""
    loss_val = tr('{0:.1f}% loss', cf_lat.get('packet_loss_pct', 0)) if cf_lat.get('packet_loss_pct') is not None else "0% loss"
    sub1 = f"   {dl_stab}"
    sub2 = tr('   Affidabilità: {0}', loss_val)
    lines.append((f"│{sub1:<36}│{sub2:<39}│", "dim"))

    lines.append(("└" + "─" * 36 + "┴" + "─" * 39 + "┘", "dim"))
    lines.append(("", "normal"))

    # --- 1. SCHEDA DI RETE & CONFIGURAZIONE LAN ---
    lines.extend(_format_section_header(tr('1. Scheda di Rete & Configurazione LAN'), "›"))
    lines.append(_format_kv(tr('Interfaccia Attiva'), f"{p_name} ({lan.get('interface_type') or report_text(p_iface.get('type')) or tr('N/D')})", highlight=True))
    lines.append(_format_kv(tr('Indirizzo Fisico (MAC)'), p_iface.get("mac")))
    lines.append(_format_kv(tr('Produttore Hardware (OUI)'), report_text(p_iface.get("vendor"))))
    lines.append(_format_kv(tr('Indirizzo IPv4 Locale'), p_iface.get("ipv4"), highlight=True))
    lines.append(_format_kv(tr('Maschera di Sottorete'), p_iface.get("netmask")))
    lines.append(_format_kv(tr('Indirizzo Broadcast'), p_iface.get("broadcast")))
    lines.append(_format_kv(tr('MTU Interfaccia'), p_iface.get("mtu"), "bytes"))

    # Indirizzi IPv6
    ipv6_list = p_iface.get("ipv6_list", [])
    if ipv6_list:
        for ip6 in ipv6_list:
            lines.append(_format_kv(f"IPv6 ({ip6.get('type', tr('Globale'))})", f"{ip6.get('address')}/{ip6.get('prefix')}"))
    else:
        lines.append(_format_kv(tr('Indirizzi IPv6'), tr('Nessun indirizzo IPv6 configurato')))

    # Wi-Fi vs Ethernet
    wifi = lan.get("wifi", {})
    ethernet = lan.get("ethernet", {})
    ifname = p_iface.get("name", "")
    iface_type = lan.get("interface_type") or p_iface.get("interface_type") or report_text(p_iface.get("type")) or ""
    is_wifi_link = (iface_type == "Wi-Fi")
    is_eth_link = (iface_type == "Ethernet") or (not is_wifi_link and bool(ethernet.get("active") or ethernet.get("speed_mbps") is not None or ethernet.get("cable_connected")))

    if is_wifi_link:
        lines.append(("", "normal"))
        lines.append((tr('  Parametri Radio Wi-Fi Wireless ({0}):', ifname), "bold_magenta"))
        ssid_str = tr('Nascosto dal sistema (serve il permesso Posizione)') if wifi.get("ssid_hidden_by_os") else (wifi.get("ssid") or tr('Connesso'))
        lines.append(_format_sub_kv(tr('SSID Rete'), ssid_str, highlight=True))
        if wifi.get("bssid"):
            lines.append(_format_sub_kv(tr('BSSID (Access Point MAC)'), f"{wifi.get('bssid')} ({wifi.get('bssid_vendor') or tr('N/D')})"))
        if wifi.get("wifi_generation") or wifi.get("phy_mode"):
            lines.append(_format_sub_kv(tr('Standard / Generazione'), f"{wifi.get('wifi_generation') or ''} [{wifi.get('phy_mode') or ''}]"))
        if wifi.get("channel") or wifi.get("frequency_ghz"):
            lines.append(_format_sub_kv(tr('Banda & Canale'), tr('{0} (Canale {1})', wifi.get('frequency_ghz') or '', wifi.get('channel') or '')))
        if wifi.get("rssi_dbm") is not None:
            lines.append(_format_sub_kv(tr('Potenza Segnale (RSSI)'), wifi.get("rssi_dbm"), "dBm"))
        if wifi.get("noise_dbm") is not None:
            lines.append(_format_sub_kv(tr('Rumore di Fondo (Noise)'), wifi.get("noise_dbm"), "dBm"))
        if wifi.get("snr_db") is not None:
            lines.append(_format_sub_kv(tr('Rapporto Segnale/Rumore (SNR)'), wifi.get("snr_db"), "dB"))
        if wifi.get("signal_quality_pct") is not None:
            lines.append(_format_sub_kv(tr('Qualità Segnale'), f"{wifi.get('signal_quality_pct')}%"))
        if wifi.get("tx_rate_mbps") is not None:
            lines.append(_format_sub_kv(tr('Link Speed (Tx Rate)'), wifi.get("tx_rate_mbps"), "Mbps", highlight=True))
        if wifi.get("mcs_index") is not None:
            lines.append(_format_sub_kv(tr('MCS Index (Modulazione)'), wifi.get("mcs_index")))
        if wifi.get("security"):
            lines.append(_format_sub_kv(tr('Sicurezza & Crittografia'), wifi.get("security")))
    elif is_eth_link:
        lines.append(("", "normal"))
        lines.append((tr('  Parametri Connessione Cablata Ethernet ({0}):', ifname), "bold_cyan"))
        lines.append(_format_sub_kv(tr('Velocità di Link Negoziata'), ethernet.get("speed_mbps") or tr('Non rilevata'), "Mbps", highlight=True))
        lines.append(_format_sub_kv(tr('Modalità Duplex'), ethernet.get("duplex") or "--"))
        lines.append(_format_sub_kv(tr('Descrizione Media'), ethernet.get("media_description") or "--"))
        lines.append(_format_sub_kv(tr('Stato Cavo'), tr('Attivo / Connesso') if ethernet.get("cable_connected") else tr('Non rilevato')))

        sw = ethernet.get("switch_info") or {}
        if sw:
            lines.append((tr('    Apparato Switch Collegato:'), "bold_white"))
            if sw.get("detected"):
                if sw.get("switch_name"):
                    lines.append(_format_sub_kv(tr('Nome Switch'), sw.get("switch_name"), highlight=True, indent=6))
                if sw.get("switch_model"):
                    lines.append(_format_sub_kv(tr('Modello Apparato'), sw.get("switch_model"), indent=6))
                if sw.get("port_id"):
                    lines.append(_format_sub_kv(tr('Porta Switch (Link)'), sw.get("port_id"), highlight=True, indent=6))
                if sw.get("vlan"):
                    lines.append(_format_sub_kv(tr('VLAN Porta'), sw.get("vlan"), indent=6))
                if sw.get("management_ip"):
                    lines.append(_format_sub_kv(tr('IP Gestione Switch'), sw.get("management_ip"), indent=6))
                if sw.get("protocol"):
                    lines.append(_format_sub_kv(tr('Protocollo di Rilevamento'), sw.get("protocol"), indent=6))
            else:
                lines.append(_format_sub_kv(tr('Tipologia Switch'), sw.get("switch_type", tr('Switch L2 Unmanaged')), indent=6))
                if sw.get("description"):
                    lines.append((f"      ↳ {report_text(sw.get('description'))}", "dim"))

    lines.append(("", "normal"))

    # --- 2. GATEWAY, DHCP & RISOLUZIONE DNS ---
    lines.extend(_format_section_header(tr('2. Gateway, DHCP & Risoluzione DNS'), "›"))
    lines.append(_format_kv(tr('Default Gateway (Router)'), gw.get("ipv4"), highlight=True))
    lines.append(_format_kv(tr('MAC Address Router'), gw.get("mac")))
    lines.append(_format_kv(tr('Produttore Router (OUI)'), report_text(gw.get("vendor"))))

    dhcp = lan.get("dhcp", {})
    if dhcp.get("server_ip"):
        lines.append(_format_kv(tr('Server DHCP'), dhcp.get("server_ip")))
        lines.append(_format_kv(tr('Durata Concessione (Lease)'), report_text(dhcp.get("lease_time_human"))))
        if dhcp.get("bootfile"):
            lines.append(_format_kv("Bootfile / PXE", dhcp.get("bootfile")))

    dns = lan.get("dns", {})
    resolvers = dns.get("resolvers", [])
    lines.append(_format_kv(tr('Server DNS di Sistema'), ", ".join(resolvers) if resolvers else tr('Nessuno')))

    dns_bm = lan.get("dns_benchmark", {})
    if dns_bm.get("system_resolver_latency_ms") is not None:
        lines.append(_format_kv(tr('Tempo Risoluzione DNS Locale'), f"{dns_bm.get('system_resolver_latency_ms')} ms"))

    resolvers_dnssec = dns_bm.get("resolvers_dnssec") or []
    if resolvers_dnssec:
        res_parts = [f"{r['ip']}: {r.get('status', tr('inconclusivo'))}" for r in resolvers_dnssec]
        lines.append(_format_kv(tr('Convalida Crittografica DNSSEC'), " | ".join(res_parts)))
    else:
        dnssec_badge = tr('VALIDANTE') if dns_bm.get("dnssec_validation_active") else tr('NON VALIDANTE')
        lines.append(_format_kv(tr('Convalida Crittografica DNSSEC'), dnssec_badge))

    lines.append(("", "normal"))

    # --- 3. CONNESSIONE INTERNET & GEOINTELLIGENCE WAN ---
    lines.extend(_format_section_header(tr('3. Connessione Internet & Geointelligence WAN'), "›"))
    lines.append(_format_kv(tr('Indirizzo IPv4 Pubblico'), wan.get("public_ipv4"), highlight=True))

    ipv6_pub = wan.get("public_ipv6")
    ipv6_status = f"{ipv6_pub} (Dual-Stack OK)" if ipv6_pub else tr('Non Rilevato (IPv4-Only)')
    lines.append(_format_kv(tr('Indirizzo IPv6 Pubblico'), ipv6_status))
    lines.append(_format_kv(tr('Reverse DNS (PTR Hostname)'), wan.get("reverse_dns")))
    lines.append(_format_kv(tr('Provider Internet (ISP)'), wan.get("isp"), highlight=True))

    asn = wan.get("asn")
    org = wan.get("org")
    asn_str = f"{asn or tr('N/D')} ({org or tr('N/D')})" if (asn or org) else tr('N/D')
    lines.append(_format_kv(tr('Autonomous System (ASN)'), asn_str))

    city = wan.get("city")
    region = wan.get("region")
    country = wan.get("country")
    if city or region or country:
        geo_parts = [p for p in (city, region) if p]
        loc_str = ", ".join(geo_parts)
        if country:
            loc_str = f"{loc_str} - {country}" if loc_str else country
    else:
        loc_str = tr('N/D')
    lines.append(_format_kv(tr('Posizione Geografica'), loc_str))

    coords = wan.get("coordinates", {})
    if coords.get("latitude") and coords.get("longitude"):
        lines.append(_format_kv(tr('Coordinate Lat / Lon'), f"{coords.get('latitude')}, {coords.get('longitude')}"))
    lines.append(_format_kv(tr('Fuso Orario Rete'), wan.get("timezone")))

    privacy = wan.get("privacy_and_routing", {})
    priv_type = privacy.get("type") or tr('N/D')
    lines.append(_format_kv(tr('Stato Privacy / VPN / Proxy'), priv_type))

    path_mtu = ixp.get("path_mtu")
    lines.append(_format_kv(tr('Path MTU Misurato (DF)'), tr('N/D') if path_mtu is None else f"{path_mtu} bytes"))

    lines.append(("", "normal"))

    # --- 4. ANALISI NAT & SICUREZZA ROUTER ---
    lines.extend(_format_section_header(tr('4. Analisi NAT & Sicurezza Router (STUN RFC 5389)'), "›"))
    nat = wan.get("nat", {})
    lines.append(_format_kv(tr('Tipologia NAT Mappata'), report_text(nat.get("nat_type")), highlight=True))
    lines.append(_format_kv(tr('Comportamento Mappatura'), report_text(nat.get("mapping_behavior"))))
    lines.append(_format_kv(tr('Porta Esterna STUN Mappata'), nat.get("mapped_external_port")))

    pred_med = str(phys.get("predicted_medium", "")).lower()
    conf_val = phys.get("confidence_pct")
    conf_num = float(conf_val) if conf_val is not None else 100.0
    is_ambig = phys.get("ambiguous", False)
    is_mobile_pred = "mobile" in pred_med or "cellular" in pred_med
    is_mobile_confident = is_mobile_pred and conf_num >= 60.0 and not is_ambig
    wan_ip_ok = bool(wan.get("public_ipv4"))

    if nat.get("cgnat_detected"):
        cgnat_badge = tr('RILEVATO (RFC 6598)')
    elif is_mobile_confident:
        cgnat_badge = tr('non rilevabile (su rete mobile il CGNAT è probabile)')
    elif not wan_ip_ok:
        cgnat_badge = tr('non rilevabile (IP pubblico assente)')
    else:
        cgnat_badge = tr('non rilevabile (nessun indizio di CGNAT: IP pubblico fuori da 100.64.0.0/10)')
    lines.append(_format_kv("Carrier-Grade NAT (CGNAT)", cgnat_badge))

    services = wan.get("router_services", {})
    upnp_text = services.get("upnp_status_text") or (tr('ATTIVO') if services.get("upnp_igd_available") else tr('Nessuna risposta (UPnP non rilevato)'))
    lines.append(_format_kv(tr('UPnP IGD Router'), upnp_text))

    pmp_text = services.get("nat_pmp_status_text") or (tr('ATTIVO') if services.get("nat_pmp_available") else tr('Nessuna risposta (NAT-PMP non rilevato)'))
    lines.append(_format_kv(tr('NAT-PMP Router'), pmp_text))

    lines.append(("", "normal"))

    # --- 5. DISPOSITIVI RILEVATI NELLA LAN ---
    perm_warn = report_text(lan.get("permissions_warning"))
    if perm_warn:
        lines.append((f"  [WARN]  {perm_warn}", "yellow"))
        lines.append(("", "normal"))

    this_dev = lan.get("this_device")
    if this_dev:
        lines.append((tr('  Questo Dispositivo (Host Locale):'), "bold_white"))
        h_name = f" ({this_dev['hostname']})" if this_dev.get("hostname") else ""
        dev_line = f"    • {this_dev.get('ip', tr('N/D')):<15}  {this_dev.get('mac', tr('N/D')):<17}  {report_text(this_dev.get('vendor', tr('N/D')))}{h_name}  [{this_dev.get('type', 'LAN')}]"
        lines.append((dev_line, "bold_green"))
        lines.append(("", "normal"))

    devices = lan.get("lan_devices") or lan.get("arp_table", [])
    if devices:
        lines.append((tr('  Dispositivi Rilevati nella LAN ({0} host):', len(devices)), "bold_white"))
        dev_header = f"    {tr('IP Address'):<16} {tr('MAC Address'):<18} {tr('Produttore OUI / Hostname'):<30} {'Metodo'}"
        lines.append((dev_header, "bold_cyan"))
        lines.append(("    " + "─" * (len(dev_header) - 4), "dim"))

        for d in devices:
            ip_val = d.get("ip") or tr('N/D')
            mac_val = report_text(d.get("mac")) or tr('N/D')
            h_name = f" ({d['hostname']})" if (d.get("hostname") and d["hostname"] != "N/D") else ""
            vendor_val = (d.get("vendor") or tr('N/D')) + h_name
            if len(vendor_val) > 28:
                vendor_val = vendor_val[:25] + "..."
            how = d.get("how_found") or "ARP"
            v6_flag = " [+IPv6]" if d.get("ipv6_addresses") else ""
            d_row = f"    {ip_val:<16} {mac_val:<18} {vendor_val:<30} {how}{v6_flag}"
            lines.append((d_row, "normal"))

    return lines


# ==============================================================================
# SCHEDA 2: MEZZO FISICO & MODELLI MATEMATICI
# ==============================================================================

def format_physical_medium(data: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Restituisce le righe formattate per la scheda Mezzo Fisico & Diagnosi."""
    lines: List[Tuple[str, str]] = []
    if not data:
        lines.append((tr('Nessun dato disponibile.'), "dim"))
        return lines

    est = data.get("estimations", {})
    phys = est.get("physical_medium", {})
    ixp = data.get("ixp", {})

    lines.append(("═" * 78, "cyan"))
    lines.append((tr(" CLASSIFICAZIONE FISICA DELL'ULTIMO MIGLIO (Modello Bayesiano & Diagnosi)"), "bold_cyan"))
    lines.append(("═" * 78, "cyan"))

    display_med = report_text(phys.get("verdict_label") or phys.get("predicted_medium")) or tr('N/D')
    conf = phys.get("confidence_pct", 0.0)
    lines.append((tr(' Mezzo Fisico Ultimo Miglio : {0}', display_med), "bold_green"))
    lines.append((tr(' Indice di Confidenza Modello: {0:.1f}%', conf), "bold_white"))
    lines.append((f" {tr(WIFI_CLASSIFICATION_NOTE)}", "dim"))
    access_summary = [access_line(line) for line in (est.get("access_performance") or {}).get("summary") or []]
    if access_summary:
        lines.append((tr(' Condizioni di accesso e prestazioni'), "bold_yellow"))
        lines.extend((f"  {line}", "normal") for line in access_summary)
    lines.append(("", "normal"))

    # Valutazione sintetica & Rationale
    expl = phys.get("explanation", "")
    if expl:
        lines.append((tr(' Valutazione Sintetica:'), "bold_yellow"))
        lines.append((f"  {expl}", "normal"))
        lines.append(("", "normal"))

    rationale = phys.get("rationale", [])
    if rationale:
        lines.append((tr(' Motivazioni Analitiche del Modello:'), "bold_yellow"))
        for r in rationale:
            lines.append((f"  ↳ {r}", "dim"))
        lines.append(("", "normal"))

    # Veto deterministici
    vetoes = phys.get("vetoes_triggered", [])
    if vetoes:
        lines.append((tr(' Veto Deterministici Attivati:'), "bold_red"))
        for v in vetoes:
            lines.append((f"  [FAIL] {v}", "red"))
        lines.append(("", "normal"))

    # Alternative
    alt = phys.get("alternatives", [])
    if alt:
        lines.append((tr(' Ipotesi Alternative Valutate:'), "bold_yellow"))
        for a in alt:
            share = a.get("confidence_share_pct") or a.get("probability_pct", 0)
            lines.append((f"  • {report_text(a.get('medium'))}: {a.get('score', 0):.1f} pt ({share:.1f}%)", "normal"))
        lines.append(("", "normal"))

    unassigned = phys.get("unassigned_pct")
    if unassigned is not None:
        lines.append((tr(' Quota Non Attribuita        : {0}%', unassigned), "dim"))
        lines.append(("", "normal"))

    mq = phys.get("measurement_quality") or est.get("measurement_quality") or {}
    if mq.get("noisy"):
        lines.append((tr('  [WARN]  Misura disturbata: possibile traffico concorrente sulla linea. Ripetere a linea libera.'), "yellow"))
        lines.append(("", "normal"))

    # Evidenze con pesi applicati
    evidences = phys.get("evidence", [])
    if evidences:
        lines.append((tr(' Evidenze e Pesi di Punteggio Applicati:'), "bold_yellow"))
        for idx, ev in enumerate(evidences, 1):
            desc = ev.get("reason") or ev.get("description") or ev.get("rule") or tr('Evidenza {0}', idx)
            lines.append((f"  {idx}. {desc}", "bold_white"))
            weights = ev.get("contributions") or ev.get("weights") or {}
            for med, w in weights.items():
                w_sign = f"+{w}" if w > 0 else str(w)
                lines.append((f"     └─ {med}: {w_sign} pt", "dim"))
        lines.append(("", "normal"))

    # Parametri di Accesso Hop 2 (BNG Provider)
    hop2 = ixp.get("hop2_bng") or phys.get("bng_hop") or {}
    lines.append((tr(' PARAMETRI DI ACCESSO HOP 2 (BNG Provider):'), "bold_yellow"))
    if hop2.get("ip"):
        cgnat_tag = " [CGNAT RFC 6598]" if hop2.get("cgnat_hop") else ""
        lines.append((tr(' • Indirizzo Gateway Operatore (BNG) : {0}{1}', hop2.get('ip'), cgnat_tag), "normal"))
        lines.append((tr(' • Latenza Minima di Tratta (Min RTT): {0:.2f} ms', hop2.get('min_ms', 0)), "normal"))
        lines.append((tr(' • Latenza Mediana                    : {0:.2f} ms', hop2.get('median_ms', 0)), "normal"))
        lines.append((tr(' • Jitter Interarrivo RFC 3550 / IPDV : {0:.2f} ms', hop2.get('jitter_ms', 0)), "normal"))
        if hop2.get("iqr_ms") is not None:
            lines.append((tr(' • Dispersione Interquartile (IQR)    : {0:.2f} ms', hop2.get('iqr_ms', 0)), "normal"))
        if hop2.get("tail_variance_ms") is not None:
            lines.append((tr(' • Coda p95 (Tail Variance)          : +{0:.2f} ms', hop2.get('tail_variance_ms', 0)), "normal"))
    else:
        lines.append((tr(' • Hop 2 non responsivo o non isolabile (filtro ICMP del provider).'), "dim"))

    path_mtu = ixp.get("path_mtu")
    if path_mtu:
        mtu_desc = tr('Incapsulamento PPPoE (-8B standard FTTC/VDSL2)') if path_mtu == 1492 else tr('MTU rilevato: {0}', path_mtu)
        lines.append((tr(" • Path MTU (Don't Fragment)         : {0} byte ({1})", path_mtu, mtu_desc), "normal"))

    lines.append(("", "normal"))

    # Profilo Latenza Salto per Salto (Access Profile)
    acc_prof = ixp.get("access_profile") or {}
    prof_hops = acc_prof.get("hops") or []
    if prof_hops:
        lines.append((tr(' PROFILO LATENZA SALTO PER SALTO (Access Profile):'), "bold_yellow"))
        prof_header = f" {'Hop':<4} {tr('Indirizzo IP'):<18} {'Min RTT':<11} {tr('Mediana'):<11} {'Delta Floor':<14} {'Ruolo / Note'}"
        lines.append((prof_header, "bold_cyan"))
        lines.append(("─" * len(prof_header), "dim"))

        for ph in prof_hops[:12]:
            h_num = str(ph.get("hop", "?"))
            h_ip = ph.get("ip") or "*"
            if h_ip == "*" or ph.get("min_ms") is None:
                h_ip = "*"
                h_min = tr('N/D')
                h_med = tr('N/D')
                h_inc = tr('N/D')
                h_role = report_text(ph.get("role")) or report_text(ph.get("role_note"))
                if not h_role or h_role in (tr('Nessuna risposta'), "*", "-"):
                    h_role = tr('Timeout ICMP')
            else:
                h_min = f"{ph['min_ms']:.2f} ms"
                h_med = f"{ph['median_ms']:.2f} ms"
                floor_inc = ph.get("floor_increment_ms")
                if floor_inc is None or floor_inc <= 0:
                    h_inc = "~0.00 ms"
                else:
                    h_inc = f"+{floor_inc:.2f} ms"
                h_role = report_text(ph.get("role_note")) or report_text(ph.get("role")) or ""

            lines.append((f" {h_num:<4} {h_ip:<18} {h_min:<11} {h_med:<11} {h_inc:<14} {h_role}", "normal"))

        lines.append(("", "normal"))

    # BDP & Buffer TCP
    bdp = est.get("bandwidth_delay_product", {})
    lines.append((tr(' BANDWIDTH-DELAY PRODUCT (BDP) & BUFFER TCP:'), "bold_yellow"))
    if bdp.get("bdp_bytes") is None:
        bdp_desc = bdp.get("description") or tr('misura non valida')
        lines.append((tr(' • Bandwidth-Delay Product (BDP)     : N/D ({0})', bdp_desc), "normal"))
        lines.append((tr(' • Finestra TCP Consigliata (Socket) : N/D'), "normal"))
    else:
        lines.append((f" • Bandwidth-Delay Product (BDP)     : {bdp.get('bdp_kb')} KB ({bdp.get('bdp_bytes')} bytes)", "normal"))
        lines.append((tr(' • Finestra TCP Consigliata (Socket) : {0} KB', bdp.get('recommended_tcp_window_kb')), "normal"))

    lines.append(("", "normal"))

    # MOS ITU-T G.107 & R-Factor
    mos = est.get("voice_quality_mos") or est.get("mos_score") or {}
    lines.append((tr(' QUALITÀ VOCALE ITU-T G.107 & FATTORE R:'), "bold_yellow"))
    mos_val = mos.get("mos_score") or mos.get("score")
    if mos_val is None:
        lines.append((tr(' • Score Vocale ITU-T G.107 (MOS)    : N/D ({0})', report_text(mos.get('quality_rating')) or tr('Dati insufficienti')), "normal"))
        lines.append((" • Fattore di Trasmissione (R-Factor): N/D", "normal"))
    else:
        q_rating = report_text(mos.get("quality_rating")) or tr('Buono')
        lines.append((tr(' • Score Vocale ITU-T G.107 (MOS)    : {0:.2f} / 4.5 ({1})', mos_val, q_rating), "bold_green"))
        r_fact = mos.get("r_factor", tr('N/D'))
        lines.append((tr(' • Fattore di Trasmissione (R-Factor): {0} / 100', r_fact), "normal"))

    lines.append(("", "normal"))

    # Valutazione Idoneità Applicativa Real-Time
    apps = est.get("application_suitability") or est.get("suitability") or {}
    if apps:
        lines.append((tr(' VALUTAZIONE IDONEITÀ APPLICATIVA REAL-TIME:'), "bold_yellow"))
        app_list = [
            ("competitive_gaming", "gaming", tr('Gaming Competitivo / Esport')),
            ("video_streaming", "streaming_4k", tr('Streaming Video 4K HDR & 8K')),
            ("video_conferencing", "voip", tr('Smart Working & Zoom/Teams')),
            ("cloud_gaming", "cloud_gaming", "Cloud Gaming (GeForce NOW/Parsec)")
        ]
        for key1, key2, name in app_list:
            info = apps.get(key1) or apps.get(key2) or {}
            status = info.get("status") or info.get("verdict") or tr('N/D')
            score = info.get("score")
            score_str = f"{score}/100" if score is not None else tr('N/D')
            desc = info.get("desc") or info.get("reason") or ""
            lines.append((f" • {name:<34}: [{status:<10}] ({score_str}) - {desc}", "normal"))

    return lines


# ==============================================================================
# SCHEDA 3: IXP & ROUTING OTTICO
# ==============================================================================

def format_routing_ixp(data: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Restituisce le righe formattate per la scheda IXP & Routing Ottico."""
    lines: List[Tuple[str, str]] = []
    if not data:
        lines.append((tr('Nessun dato disponibile.'), "dim"))
        return lines

    ixp = data.get("ixp", {})
    est = data.get("estimations", {})
    opt = est.get("optical_routing", {})

    lines.append(("═" * 78, "cyan"))
    lines.append((tr(' INTELLIGENCE PEERING IXP & INSTRADAMENTO OTTICO'), "bold_cyan"))
    lines.append(("═" * 78, "cyan"))

    ixp_name = opt.get("nearest_ixp_name") or ixp.get("ixp_name") or "Direct PNI / IP Transit"
    is_unidentified = "non identificato" in str(ixp_name).lower() or ixp_name in ("N/D", "N/A")

    lines.append((tr(' Internet eXchange / Hub Peering : {0}', report_text(ixp_name)), "bold_green"))
    if not is_unidentified and opt.get("ixp_facility"):
        lines.append((tr(' Struttura / Campus IXP          : {0}', opt.get('ixp_facility')), "normal"))

    peering_type = opt.get("peering_type") or ixp.get("classification_tier") or "Tier 2 Direct PNI"
    lines.append((tr(' Tipologia Interconnessione      : {0}', report_text(peering_type)), "bold_white"))

    if not is_unidentified and ixp.get("detection_method"):
        conf_str = tr(' (Confidenza: {0})', report_text(ixp.get('confidence'))) if report_text(ixp.get("confidence")) else ""
        lines.append((tr(' Metodo di Identificazione       : {0}{1}', report_text(ixp.get('detection_method')), conf_str), "normal"))

    if ixp.get("anycast_colo"):
        target_city = f" ({opt.get('ixp_city', '')})" if opt.get("ixp_city") else ""
        lines.append((tr(' PoP Anycast Rilevato (Cloudflare): {0}{1}', ixp.get('anycast_colo'), target_city), "bold_white"))

    if not is_unidentified and ixp.get("matched_hop_ip"):
        hop_str = f"{ixp.get('matched_hop_ip')}"
        if ixp.get("matched_subnet"):
            hop_str += f" (Subnet: {ixp.get('matched_subnet')})"
        lines.append((tr(' Interfaccia Peering / Egress    : {0}', hop_str), "normal"))

    if opt.get("calculation_basis"):
        lines.append((tr(' Base di Calcolo Efficienza      : {0}', report_text(opt.get('calculation_basis'))), "dim"))

    lines.extend(format_presence_rows(data.get("wan") or {}, ixp))
    lines.append(("", "normal"))

    # Note di analisi topologica
    notes = ixp.get("analysis_notes", [])
    if notes:
        lines.append((tr(' Note e Deduzioni Topologiche:'), "bold_yellow"))
        for n in notes:
            lines.append((f"  • {report_text(n)}", "dim"))
        lines.append(("", "normal"))

    # Efficienza Routing Ottico
    if opt:
        lines.append((tr(' EFFICIENZA INSTRADAMENTO OTTICO (FIBRA DIELETTRICA 204.000 km/s):'), "bold_yellow"))
        dist_km = opt.get("straight_line_distance_km") or opt.get("user_to_hub_km")
        target_city = tr(' verso {0}', opt.get('ixp_city') or opt.get('hub_city')) if (opt.get('ixp_city') or opt.get('hub_city')) else ""
        lines.append((tr(' • Distanza Geodetica Ortodromica: ~{0:.1f} km{1}', dist_km, target_city) if dist_km else tr(' • Distanza Geodetica Ortodromica: N/D'), "normal"))

        fiber_km = opt.get("estimated_fiber_path_km")
        if fiber_km is not None:
            lines.append((tr(' • Tratta Fibra Ottica Stimata   : ~{0:.1f} km (con detour infrastrutturale)', fiber_km), "normal"))

        min_opt_rtt = opt.get("theoretical_optical_min_rtt_ms") or opt.get("dielectric_min_ms")
        meas_rtt = opt.get("measured_rtt_ms") or opt.get("transport_delta_ms")
        meas_str = tr(' (RTT Misurato: {0:.2f} ms)', meas_rtt) if meas_rtt is not None else ""
        lines.append((tr(' • Latenza Luce in Fibra (Minimo): {0:.2f} ms{1}', min_opt_rtt, meas_str) if min_opt_rtt is not None else tr(' • Latenza Luce in Fibra: N/D'), "normal"))

        if opt.get("routing_efficiency_pct") is not None:
            lines.append((tr(' • Indice di Efficienza Routing  : {0}% ({1})', opt.get('routing_efficiency_pct'), report_text(opt.get('detour_rating')) or tr('Ottimo')), "bold_white"))
        elif opt.get("routing_efficiency_ratio") is not None:
            lines.append((tr(' • Rapporto di Efficienza Routing: {0:.2f}x ({1})', opt.get('routing_efficiency_ratio'), opt.get('rating') or tr('Ottimo')), "bold_white"))
        else:
            reason = report_text(opt.get("not_applicable_reason")) or tr('dati insufficienti')
            lines.append((tr(' • Indice di Efficienza Routing  : N/D ({0})', reason), "dim"))

        if opt.get("switching_and_queuing_delay_ms") is not None:
            lines.append((tr(' • Ritardo Accodamento & Switch  : {0:.2f} ms', opt.get('switching_and_queuing_delay_ms')), "normal"))

        lines.append(("", "normal"))

    # Mappa Infrastrutturale del Traffico (Backhaul & Metro Flow)
    topo_flow = ixp.get("topological_flow") or {}
    if topo_flow:
        lines.append((tr(' MAPPA INFRASTRUTTURALE DEL TRAFFICO (BACKHAUL & METRO FLOW):'), "bold_yellow"))
        breadcrumb = topo_flow.get("breadcrumb") or tr('[Client Locale] ──> [Accesso BRAS/DSLAM] ──> [Core Regionale] ──> [Carrier Transit Tier-1] ──> [Hub / Datacenter Campus] ──> [Edge Anycast]')
        lines.append((f" {breadcrumb}", "bold_cyan"))
        for stg in topo_flow.get("stages", []):
            lines.append((f"  • {stg.get('label'):<30}: {stg.get('node')}", "normal"))
        lines.append(("", "normal"))

    # Facility & Datacenter Campus Identificato
    fac = ixp.get("datacenter_facility") or opt.get("datacenter_facility")
    if fac:
        lines.append((tr(' FACILITY & DATACENTER CAMPUS IDENTIFICATO:'), "bold_yellow"))
        lines.append((tr(' • Nome Struttura / Facility   : {0}', fac.get('facility_name')), "bold_white"))
        lines.append((tr(' • Campus Tecnologico          : {0}', fac.get('campus')), "normal"))
        lines.append((tr(' • Indirizzo Fisico            : {0}', fac.get('address')), "normal"))
        lines.append((tr(' • Operatore / Gestore         : {0}', fac.get('operator')), "normal"))
        lines.append((tr(' • Area Metropolitana (Metro)  : {0} [{1}]', fac.get('city'), fac.get('metro_code')), "normal"))
        asns_str = ", ".join(f"AS{a}" for a in fac.get("host_asns", [])[:6])
        lines.append((tr(' • ASN Principali Ospitati     : {0}', asns_str), "dim"))
        lines.append((tr(' • Interconnessione            : {0}', fac.get('interconnect_type')), "normal"))
        lines.append(("", "normal"))

    # Analisi Divergenza Multi-Target
    mt_analysis = ixp.get("multi_target_analysis") or {}
    targets_data = mt_analysis.get("targets") or {}
    if targets_data:
        lines.append((tr(' ANALISI DIVERGENZA MULTI-TARGET (EXIT POPS & CARRIERS):'), "bold_yellow"))
        if mt_analysis.get("divergence_description"):
            lines.append((f" • {mt_analysis.get('divergence_description')}", "dim"))
        t_header = f" {tr('Target'):<24} {tr('IP Address'):<16} {'RTT Min':<10} {'Exit PoP':<10} {'Carrier Handoff / ASN':<28}"
        lines.append((t_header, "bold_cyan"))
        lines.append(("─" * len(t_header), "dim"))
        for t_k, t_val in targets_data.items():
            t_lbl = t_val.get("label") or t_k.replace("_", " ").title()
            t_ip = str(t_val.get("target_ip") or "-")
            t_rtt = f"{t_val.get('min_rtt_ms'):.1f} ms" if t_val.get("min_rtt_ms") is not None else "*"
            t_pop = str(t_val.get("exit_pop") or "-")
            t_car = str(t_val.get("handoff_carrier") or "-")
            lines.append((f" {t_lbl:<24} {t_ip:<16} {t_rtt:<10} {t_pop:<10} {t_car:<28}", "normal"))
        lines.append(("", "normal"))

    # Tabella Hop Traceroute
    hops = ixp.get("traceroute_hops", [])
    if hops:
        lines.append((tr(' TABELLA SALTO PER SALTO (Traceroute Multi-Probe & ASN Cymru):'), "bold_yellow"))
        header = f" {'Hop':<4} {tr('IP Address'):<16} {'Min (ms)':<9} {'Med (ms)':<9} {'ASN':<8} {'Organizzazione / PTR':<30}"
        lines.append((header, "bold_cyan"))
        lines.append(("─" * len(header), "dim"))

        for h in hops:
            num = str(h.get("hop", "?"))
            ip = h.get("ip") or "*"
            min_ms = f"{h.get('min_ms'):.1f}" if h.get("min_ms") is not None else "*"
            med_ms = f"{h.get('median_ms'):.1f}" if h.get("median_ms") is not None else "*"
            asn = str(h.get("asn") or "-")
            org = h.get("as_name") or h.get("hostname") or "-"
            if len(org) > 28:
                org = org[:25] + "..."
            row = f" {num:<4} {ip:<16} {min_ms:<9} {med_ms:<9} {asn:<8} {org:<30}"
            lines.append((row, "normal"))

    return lines


# ==============================================================================
# SCHEDA 4: PERFORMANCE, LATENZA MULTI-TARGET & BUFFERBLOAT
# ==============================================================================

def format_performance(data: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Restituisce le righe formattate per la scheda Performance & Bufferbloat."""
    lines: List[Tuple[str, str]] = []
    if not data:
        lines.append((tr('Nessun dato disponibile.'), "dim"))
        return lines

    perf = data.get("performance", {})
    bb = perf.get("bufferbloat", {})
    speed = perf.get("speed", {})
    targets = perf.get("latency_targets") or perf.get("latency", {})

    lines.append(("═" * 78, "cyan"))
    lines.append((tr(' PERFORMANCE, LATENZA MULTI-TARGET, BUFFERBLOAT & VELOCITÀ'), "bold_cyan"))
    lines.append(("═" * 78, "cyan"))

    # Tabella Latenza Multi-Target
    if targets:
        lines.append((tr(' MATRICE DI LATENZA TARGET (ICMP & RFC 3550 Jitter):'), "bold_yellow"))
        header = f" {tr('Target'):<22} {'Min (ms)':<10} {tr('Mediana'):<10} {'Max (ms)':<10} {'Jitter RFC3550':<16} {tr('Loss'):<8}"
        lines.append((header, "bold_cyan"))
        lines.append(("─" * len(header), "dim"))

        for name, t in targets.items():
            if t.get("reachable", True) and t.get("median_ms") is not None:
                min_s = f"{t.get('min_ms', 0):.2f}"
                med_s = f"{t.get('median_ms', 0):.2f}"
                max_s = f"{t.get('max_ms', 0):.2f}"
                jit_s = f"{t.get('jitter_ms', 0):.2f}"
                loss_s = f"{t.get('packet_loss_pct', 0)}%"
                row = f" {report_text(name):<22} {min_s:<10} {med_s:<10} {max_s:<10} {jit_s:<16} {loss_s:<8}"
                lines.append((row, "normal"))
            else:
                lines.append((tr(' {0:<22} Non raggiungibile / Filtrato ICMP', report_text(name)), "dim"))

        lines.append(("", "normal"))

    # Diagnosi Bufferbloat Bidirezionale
    lines.append((tr(' DIAGNOSI BUFFERBLOAT SOTTO CARICO (BIDIREZIONALE):'), "bold_yellow"))
    grade_val = bb.get("grade")
    max_delta = bb.get("max_delta_ms")
    delta_str = f" (Max Delta: +{max_delta} ms)" if max_delta is not None else ""
    lines.append((tr(' • Valutazione Bufferbloat : Grado {0}{1}', grade_val or tr('N/D'), delta_str), "bold_green"))

    idle_target = f" (Target: {bb.get('idle_target')})" if bb.get("idle_target") else ""
    idle_ms = f"{bb.get('idle_latency_ms', 0):.2f} ms" if bb.get('idle_latency_ms') is not None else tr('N/D')
    lines.append((tr(' • Latenza a Riposo (Idle) : {0}{1}', idle_ms, idle_target), "normal"))

    dl_loaded = bb.get("download_loaded_ms")
    dl_delta = bb.get("download_delta_ms")
    dl_str = f"{dl_loaded:.2f} ms (+{dl_delta:.2f} ms)" if (dl_loaded is not None and dl_delta is not None) else tr('N/D')
    lines.append((tr(' • Sotto Carico Download   : {0}', dl_str), "normal"))

    ul_loaded = bb.get("upload_loaded_ms")
    ul_delta = bb.get("upload_delta_ms")
    ul_str = f"{ul_loaded:.2f} ms (+{ul_delta:.2f} ms)" if (ul_loaded is not None and ul_delta is not None) else tr('N/D')
    lines.append((tr(' • Sotto Carico Upload     : {0}', ul_str), "normal"))

    if bb.get("description"):
        lines.append((tr(' • Diagnosi Coda Router    : {0}', report_text(bb.get('description'))), "dim"))

    lines.append(("", "normal"))

    # Velocità e Throughput Streaming Continuo
    lines.append((tr(' RISULTATI TEST DI VELOCITÀ (Streaming Continuo HTTP/HTTPS):'), "bold_yellow"))
    dl_mbps = speed.get("download_mbps")
    dl_dict = speed.get("download") or {}
    dl_valid = dl_dict.get("valid", dl_mbps is not None)
    if dl_valid and dl_mbps is not None:
        dl_peak = speed.get("download_peak_mbps") or dl_dict.get("peak_mbps") or dl_mbps
        dl_stab = speed.get("download_stability_pct") or dl_dict.get("stability_pct")
        stab_str = tr(' [Stabilità: {0:.1f}%]', dl_stab) if dl_stab is not None else ""
        lines.append((tr(' • Download (Regime)       : {0:.1f} Mbps (Picco: {1:.1f} Mbps{2})', dl_mbps, dl_peak, stab_str), "bold_white"))
    else:
        dl_reason = report_text(dl_dict.get("invalid_reason") or speed.get("invalid_reason")) or tr('misura non valida o fallita')
        lines.append((tr(' • Download (Regime)       : N/D ({0})', dl_reason), "dim"))

    ul_mbps = speed.get("upload_mbps")
    ul_dict = speed.get("upload") or {}
    ul_valid = ul_dict.get("valid", ul_mbps is not None)
    if ul_valid and ul_mbps is not None:
        ul_peak = speed.get("upload_peak_mbps") or ul_dict.get("peak_mbps") or ul_mbps
        ul_stab = speed.get("upload_stability_pct") or ul_dict.get("stability_pct")
        ul_stab_str = tr(' [Stabilità: {0:.1f}%]', ul_stab) if ul_stab is not None else ""
        lines.append((tr(' • Upload (Regime)         : {0:.1f} Mbps (Picco: {1:.1f} Mbps{2})', ul_mbps, ul_peak, ul_stab_str), "bold_white"))
    else:
        ul_reason = report_text(ul_dict.get("invalid_reason") or speed.get("invalid_reason")) or tr('misura non valida o fallita')
        lines.append((tr(' • Upload (Regime)         : N/D ({0})', ul_reason), "dim"))

    tot_mb = speed.get("bytes_transferred", 0) / (1024 * 1024)
    dl_bytes = speed.get("bytes_downloaded", 0) / (1024 * 1024)
    ul_bytes = speed.get("bytes_uploaded", 0) / (1024 * 1024)
    dur = speed.get("test_duration_s") or speed.get("total_duration_s", 0)
    if tot_mb > 0 or dur > 0:
        lines.append((tr(' • Traffico e Durata       : {0:.1f} MB trasferiti (DL: {1:.1f} MB, UL: {2:.1f} MB) in {3:.1f}s', tot_mb, dl_bytes, ul_bytes, dur), "dim"))

    # Errori speedtest se presenti
    speed_errors = speed.get("errors") or []
    if (not dl_valid or not ul_valid) and speed_errors:
        err_summaries = []
        for err in speed_errors[:3]:
            phase = err.get("phase", "stream")
            status = err.get("status")
            msg = err.get("error") or err.get("reason") or "errore"
            err_summaries.append(f"{phase} HTTP {status} ({msg})" if status else f"{phase}: {msg}")
        lines.append((tr(' • Errori Speedtest        : {0}', '; '.join(err_summaries)), "red"))

    # Calibrazione e psutil
    if speed.get("tool_ceiling_mbps") is not None:
        ceil_mbps = speed["tool_ceiling_mbps"]
        ceil_warn = tr(' [WARN] (>50% ceiling interprete)') if speed.get("ceiling_warning") else ""
        lines.append((tr(' • Limite Loopback Tool    : {0} Mbps{1}', ceil_mbps, ceil_warn), "dim"))

    if speed.get("servers_used"):
        agree_str = tr(' (concordanti)') if speed.get("endpoints_agreement") is True else (tr(' (discordanti)') if speed.get("endpoints_agreement") is False else "")
        lines.append((tr(' • Server Speedtest Usati  : {0}{1}', ', '.join(speed['servers_used']), agree_str), "dim"))

    if speed.get("other_process_bytes") is not None:
        other_kb = speed["other_process_bytes"] / 1024
        other_pct = speed.get("other_process_pct", 0.0)
        lines.append((tr(' • Traffico Altri Processi : {0:.1f} KB stimati ({1}% del traffico su interfaccia)', other_kb, other_pct), "dim"))

    return lines


# ==============================================================================
# SCHEDA 5: DATI GREZZI JSON
# ==============================================================================

def format_raw_json(data: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Restituisce il dump JSON formattato per l'ispezione riga per riga."""
    lines: List[Tuple[str, str]] = []
    if not data:
        lines.append((tr('Nessun dato disponibile.'), "dim"))
        return lines

    text = json.dumps(data, ensure_ascii=False, indent=2)
    for l in text.splitlines():
        lines.append((l, "dim" if l.strip().startswith('"') else "normal"))

    return lines


# ==============================================================================
# MODERN TEXTUAL RESPONSIVE VIEWS & REACTIVE WIDGETS
# ==============================================================================

from rich.style import Style
from rich.text import Text
from textual.app import ComposeResult
from textual.widget import Widget
from textual.widgets import Label, Static, DataTable
from textual.containers import Vertical, Horizontal, Container, VerticalScroll
from textual.reactive import reactive


def _make_kv(key: str, val: Any = "-", unit: str = "", val_id: Optional[str] = None, val_class: str = "kv-val") -> Horizontal:
    """Crea una riga orizzontale chiave-valore per le card Textual."""
    v_str = str(val) if val is not None else "-"
    if unit and v_str != "-":
        v_str = f"{v_str} {unit}"
    lbl_val = Label(v_str, id=val_id, classes=val_class) if val_id else Label(v_str, classes=val_class)
    return Horizontal(
        Label(f"• {key}:", classes="kv-key"),
        lbl_val,
        classes="kv-row"
    )


class DashboardView(VerticalScroll):
    """Scheda 1: Panoramica e metriche sintetiche chiave."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(id="dash-empty", classes="card"):
            yield Label(tr('›  NetProbe · Hai Network · PRONTO'), id="empty-state-title")
            yield Label(tr("Nessuna scansione presente. Premi [› Avvia Scansione Completa] (o tasto Spazio) per avviare l'analisi."), id="empty-state-subtitle")

        with Container(id="dash-content"):
            with Container(id="dash-system", classes="card"):
                yield Label(tr('›  SISTEMA & INTERFACCIA ATTIVA'), classes="card-title")
                yield Label("-", id="dash-sys-label", markup=False)

            with Horizontal(classes="hero-metric-row"):
                with Container(classes="hero-card signal-success"):
                    yield Label(tr('› MEZZO FISICO (Stima)'), classes="card-title-emerald")
                    yield Label("-", id="dash-medium-title", classes="hero-value")
                    yield Label("-", id="dash-medium-conf")
                    yield Label("-", id="dash-medium-bng", classes="hero-subtitle")

                with Container(classes="hero-card"):
                    yield Label(tr('› BANDA PASSANTE'), classes="card-title")
                    yield Label("-", id="dash-speed-title", classes="hero-value-cyan")
                    yield Label("-", id="dash-speed-ul")
                    yield Label("-", id="dash-speed-server", classes="hero-subtitle")

                with Container(classes="hero-card signal-warning"):
                    yield Label(tr('› LATENZA & BUFFERBLOAT'), classes="card-title-amber")
                    yield Label("-", id="dash-bb-title", classes="hero-value")
                    yield Label("-", id="dash-bb-grade", classes="grade-badge")
                    yield Label("-", id="dash-bb-deltas", classes="hero-subtitle")

            with Horizontal(classes="hero-metric-row"):
                with Container(classes="hero-card"):
                    yield Label(tr('› INSTRADAMENTO & PEERING'), classes="card-title")
                    yield Label("-", id="dash-ixp-title", classes="hero-value")
                    yield Label("-", id="dash-ixp-eff")
                    yield Label("-", id="dash-ixp-route", classes="hero-subtitle")

                with Container(classes="hero-card signal-success"):
                    yield Label(tr('› QUALITÀ VOCALE & APPLICAZIONI'), classes="card-title-emerald")
                    yield Label("-", id="dash-voice-title", classes="hero-value")
                    yield Label("-", id="dash-app-gaming")
                    yield Label("-", id="dash-app-streaming", classes="hero-subtitle")

    def on_mount(self):
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        c_empty = self.query_one("#dash-empty", Container)
        c_content = self.query_one("#dash-content", Container)
        if not data:
            c_empty.display = True
            c_content.display = False
            return

        c_empty.display = False
        c_content.display = True

        sys_s = data.get("system") or {}
        lan = data.get("lan") or {}
        self.query_one("#dash-sys-label", Label).update(format_system_header(sys_s, lan))

        est = data.get("estimations") or {}
        phys = est.get("physical_medium") or {}
        med_name = report_text(phys.get("predicted_medium", tr('Indeterminato')))
        conf = phys.get("confidence_pct", 0.0)
        self.query_one("#dash-medium-title", Label).update(med_name)
        self.query_one("#dash-medium-conf", Label).update(tr('Confidenza: {0:.1f}% (Non attribuito: {1:.1f}%)', conf, phys.get('unattributed_pct', 0.0)))
        bng = phys.get("bng_hop") or {}
        if bng.get("ip"):
            self.query_one("#dash-medium-bng", Label).update(f"BNG: {bng.get('ip')} (Min RTT: {bng.get('min_ms')} ms)")
        else:
            self.query_one("#dash-medium-bng", Label).update(tr('Nessun hop BNG rilevato'))

        perf = data.get("performance") or {}
        speed = perf.get("speed") or {}
        dl_m = speed.get("download_mbps")
        ul_m = speed.get("upload_mbps")
        if dl_m is not None:
            self.query_one("#dash-speed-title", Label).update(tr('DL: {0:.1f} Mbps (Picco: {1:.1f} Mbps)', dl_m, speed.get('download_peak_mbps', dl_m)))
            self.query_one("#dash-speed-ul", Label).update(tr('UL: {0:.1f} Mbps (Picco: {1:.1f} Mbps)', ul_m, speed.get('upload_peak_mbps', ul_m)) if ul_m is not None else "UL: N/D")
            self.query_one("#dash-speed-server", Label).update(f"Server: {', '.join(speed.get('servers_used') or ['Cloudflare Anycast'])}")
        else:
            self.query_one("#dash-speed-title", Label).update(tr('Test Velocità: N/D (Scansione Rapida)'))
            self.query_one("#dash-speed-ul", Label).update(tr('Banda sostenuta non misurata'))
            self.query_one("#dash-speed-server", Label).update(tr('Avvia scansione completa per il test di velocità'))

        prim_lat = perf.get("primary_latency") or {}
        rtt_val = prim_lat.get("min_ms")
        jit_val = prim_lat.get("jitter_ms")
        self.query_one("#dash-bb-title", Label).update(f"Min RTT: {rtt_val if rtt_val is not None else tr('N/D')} ms | Jitter: {jit_val if jit_val is not None else tr('N/D')} ms")
        bb = perf.get("bufferbloat") or {}
        grade = bb.get("grade") or tr('N/D')
        self.query_one("#dash-bb-grade", Label).update(tr('Bufferbloat: Grado [b]{0}[/b]', grade))
        self.query_one("#dash-bb-deltas", Label).update(f"DL delta: +{bb.get('download_delta_ms') or 0.0:.1f} ms | UL delta: +{bb.get('upload_delta_ms') or 0.0:.1f} ms")

        ixp = data.get("ixp") or {}
        opt = est.get("optical_routing") or {}
        self.query_one("#dash-ixp-title", Label).update(ixp.get("detected_ixp") or tr('IXP non identificato'))
        eff = opt.get("routing_efficiency_pct")
        fiber_km = opt.get("estimated_fiber_path_km")
        self.query_one("#dash-ixp-eff", Label).update(tr('Efficienza: {0:.1f}% | Tratta Fibra: ~{1} km', eff, fiber_km or tr('N/D')) if eff is not None else tr('Efficienza ottica: Non applicabile'))
        self.query_one("#dash-ixp-route", Label).update(tr('Distanza Geodetica: ~{0} km | {1}', opt.get('straight_line_distance_km') or tr('N/D'), report_text(opt.get('detour_rating', tr('N/D')))))

        voice = est.get("voice_quality_mos") or {}
        self.query_one("#dash-voice-title", Label).update(tr('Voice MOS: {0} / 4.5 ({1})', voice.get('mos_score', tr('N/D')), report_text(voice.get('quality_rating', tr('N/D')))))
        app_s = est.get("application_suitability") or {}
        game_st = (app_s.get("competitive_gaming") or {}).get("status", tr('N/D'))
        stream_st = (app_s.get("video_streaming") or {}).get("status", tr('N/D'))
        self.query_one("#dash-app-gaming", Label).update(f"Gaming: {report_text(game_st)} | 4K Streaming: {report_text(stream_st)}")
        conf_st = (app_s.get("video_conferencing") or {}).get("status", tr('N/D'))
        cloud_st = (app_s.get("cloud_gaming") or {}).get("status", tr('N/D'))
        self.query_one("#dash-app-streaming", Label).update(tr('Video Call: {0} | Cloud Gaming: {1}', report_text(conf_st), report_text(cloud_st)))


class WifiView(VerticalScroll):
    """Scheda 2: Parametri Radio Wi-Fi Wireless, segnale RF, frequenza e sicurezza."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(classes="card"):
            yield Label(tr('›  PARAMETRI RADIO WI-FI WIRELESS'), classes="card-title")
            yield _make_kv(tr('Stato Connessione Wi-Fi'), val_id="wifi-status", val_class="kv-val-green")
            yield _make_kv(tr('Interfaccia Wireless'), val_id="wifi-iface")
            yield _make_kv(tr('Nome Rete (SSID)'), val_id="wifi-ssid", val_class="kv-val-cyan")
            yield _make_kv(tr('BSSID (MAC Access Point)'), val_id="wifi-bssid")
            yield _make_kv(tr('Standard / Generazione Wi-Fi'), val_id="wifi-gen")
            yield _make_kv(tr('Link Speed (Tx Rate)'), val_id="wifi-tx-rate", val_class="kv-val-green")
            yield _make_kv(tr('Indice Modulazione (MCS Index)'), val_id="wifi-mcs")
            yield _make_kv(tr('Banda & Frequenza'), val_id="wifi-freq")
            yield _make_kv(tr('Canale & Ampiezza Spettro'), val_id="wifi-channel")

        with Container(classes="card"):
            yield Label(tr('›  QUALITÀ SEGNALE RF, RUMORE & SICUREZZA'), classes="card-title")
            yield _make_kv(tr('Potenza Segnale (RSSI)'), val_id="wifi-rssi", val_class="kv-val-green")
            yield _make_kv(tr('Rumore di Fondo (Noise Floor)'), val_id="wifi-noise")
            yield _make_kv(tr('Rapporto Segnale/Rumore (SNR)'), val_id="wifi-snr", val_class="kv-val-cyan")
            yield _make_kv(tr('Qualità Percentuale Segnale'), val_id="wifi-quality")
            yield _make_kv(tr('Protocollo di Sicurezza'), val_id="wifi-security")

    def on_mount(self):
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        if not data:
            return
        lan = data.get("lan") or {}
        wifi = lan.get("wifi") or {}

        supported = wifi.get("supported", False)
        connected = wifi.get("connected", False)

        if not supported:
            self.query_one("#wifi-status", Label).update(tr('Hardware Wi-Fi non presente o non supportato'))
            self.query_one("#wifi-iface", Label).update("-")
            self.query_one("#wifi-ssid", Label).update("-")
            self.query_one("#wifi-bssid", Label).update("-")
            self.query_one("#wifi-gen", Label).update("-")
            self.query_one("#wifi-tx-rate", Label).update("-")
            self.query_one("#wifi-mcs", Label).update("-")
            self.query_one("#wifi-freq", Label).update("-")
            self.query_one("#wifi-channel", Label).update("-")
            self.query_one("#wifi-rssi", Label).update("-")
            self.query_one("#wifi-noise", Label).update("-")
            self.query_one("#wifi-snr", Label).update("-")
            self.query_one("#wifi-quality", Label).update("-")
            self.query_one("#wifi-security", Label).update("-")
            return

        iface = wifi.get("interface") or "en0"
        self.query_one("#wifi-iface", Label).update(str(iface))

        if not connected:
            self.query_one("#wifi-status", Label).update(tr('Interfaccia presente ({0}) ma non connessa', iface))
            self.query_one("#wifi-ssid", Label).update(tr('Nessuna rete associata'))
            self.query_one("#wifi-bssid", Label).update("-")
            self.query_one("#wifi-gen", Label).update("-")
            self.query_one("#wifi-tx-rate", Label).update("-")
            self.query_one("#wifi-mcs", Label).update("-")
            self.query_one("#wifi-freq", Label).update("-")
            self.query_one("#wifi-channel", Label).update("-")
            self.query_one("#wifi-rssi", Label).update("-")
            self.query_one("#wifi-noise", Label).update("-")
            self.query_one("#wifi-snr", Label).update("-")
            self.query_one("#wifi-quality", Label).update("-")
            self.query_one("#wifi-security", Label).update("-")
            return

        self.query_one("#wifi-status", Label).update(tr('Attivo e Connesso'))

        if wifi.get("ssid_hidden_by_os"):
            self.query_one("#wifi-ssid", Label).update(tr('Nascosto dal sistema operativo (serve permesso Posizione)'))
        else:
            self.query_one("#wifi-ssid", Label).update(str(wifi.get("ssid") or tr('Connesso')))

        bssid_mac = wifi.get("bssid") or "-"
        bssid_vendor = wifi.get("bssid_vendor") or tr('N/D')
        self.query_one("#wifi-bssid", Label).update(f"{bssid_mac} ({bssid_vendor})")

        gen = wifi.get("wifi_generation") or ""
        phy = wifi.get("phy_mode") or ""
        gen_str = f"{gen} [{phy}]" if (gen and phy) else (gen or phy or "-")
        self.query_one("#wifi-gen", Label).update(gen_str)

        tx_rate = wifi.get("tx_rate_mbps")
        self.query_one("#wifi-tx-rate", Label).update(f"{tx_rate:.1f} Mbps" if isinstance(tx_rate, (int, float)) else "-")

        mcs = wifi.get("mcs_index")
        self.query_one("#wifi-mcs", Label).update(str(mcs) if mcs is not None else "-")

        self.query_one("#wifi-freq", Label).update(str(wifi.get("frequency_ghz") or "-"))
        self.query_one("#wifi-channel", Label).update(str(wifi.get("channel") or "-"))

        rssi = wifi.get("rssi_dbm")
        self.query_one("#wifi-rssi", Label).update(f"{rssi} dBm" if rssi is not None else "-")

        noise = wifi.get("noise_dbm")
        self.query_one("#wifi-noise", Label).update(f"{noise} dBm" if noise is not None else "-")

        snr = wifi.get("snr_db")
        self.query_one("#wifi-snr", Label).update(f"{snr} dB" if snr is not None else "-")

        qual = wifi.get("signal_quality_pct")
        self.query_one("#wifi-quality", Label).update(f"{qual}%" if qual is not None else "-")

        self.query_one("#wifi-security", Label).update(str(wifi.get("security") or "-"))


class EthernetView(VerticalScroll):
    """Scheda 3: Connessione Cablata Ethernet e Scoperta Switch Layer 2."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(classes="card"):
            yield Label(tr('›  COLLEGAMENTO CABLATO ETHERNET (PHY LAYER)'), classes="card-title")
            yield _make_kv(tr('Stato Collegamento Ethernet'), val_id="eth-status", val_class="kv-val-green")
            yield _make_kv(tr('Interfaccia Cablata'), val_id="eth-iface")
            yield _make_kv(tr('Velocità di Link Negoziata'), val_id="eth-speed", val_class="kv-val-green")
            yield _make_kv(tr('Modalità Duplex'), val_id="eth-duplex")
            yield _make_kv(tr('Media & Standard Negoziazione'), val_id="eth-media")
            yield _make_kv(tr('Portante / Segnale Carrier'), val_id="eth-carrier")
            yield _make_kv(tr('Cavo di Rete Connesso'), val_id="eth-cable")
            yield _make_kv(tr('MTU Interfaccia Cablata'), val_id="eth-mtu")

        with Container(classes="card"):
            yield Label(tr('›  SCOPERTA SWITCH LAYER 2 (LLDP / CDP / SNMP)'), classes="card-title")
            yield _make_kv(tr('Tipologia Switch / Infrastruttura'), val_id="eth-sw-type", val_class="kv-val-cyan")
            yield _make_kv(tr('Nome Switch / Hostname'), val_id="eth-sw-name")
            yield _make_kv(tr('Modello Hardware Switch'), val_id="eth-sw-model")
            yield _make_kv(tr('Porta Switch Connessa'), val_id="eth-sw-port")
            yield _make_kv(tr('VLAN ID Assegnata'), val_id="eth-sw-vlan")
            yield _make_kv(tr('Protocollo Discovery'), val_id="eth-sw-proto")
            yield _make_kv(tr('Indirizzo IP di Gestione'), val_id="eth-sw-mgmt")
            yield Label(tr('Descrizione / Diagnosi Layer 2:'), classes="card-title")
            yield Label("-", id="eth-sw-desc", classes="rationale-bullet")

    def on_mount(self):
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        if not data:
            return
        lan = data.get("lan") or {}
        eth = lan.get("ethernet") or {}
        p_if = lan.get("primary_interface") or {}

        is_active = eth.get("active") or eth.get("carrier") or eth.get("cable_connected") or (eth.get("speed_mbps") is not None)
        iface = eth.get("interface") or p_if.get("name") or "-"

        if is_active:
            self.query_one("#eth-status", Label).update(tr('Attivo e Connesso'))
            self.query_one("#eth-iface", Label).update(str(iface))
            spd = eth.get("speed_mbps")
            self.query_one("#eth-speed", Label).update(f"{spd} Mbps" if spd else tr('Non rilevata'))
            self.query_one("#eth-duplex", Label).update(str(eth.get("duplex") or "-"))
            self.query_one("#eth-media", Label).update(str(eth.get("media_description") or "-"))
            carr = eth.get("carrier")
            self.query_one("#eth-carrier", Label).update(tr('Rilevato (Link Up)') if carr else (tr('Assente') if carr is False else "-"))
            cable = eth.get("cable_connected")
            self.query_one("#eth-cable", Label).update(tr('Connesso') if cable else (tr('Scollegato') if cable is False else "-"))
            self.query_one("#eth-mtu", Label).update(f"{p_if.get('mtu', '-')} bytes" if p_if.get('mtu') else "-")
        else:
            self.query_one("#eth-status", Label).update(tr('Non attiva / Cavo scollegato'))
            self.query_one("#eth-iface", Label).update(str(iface))
            self.query_one("#eth-speed", Label).update("-")
            self.query_one("#eth-duplex", Label).update("-")
            self.query_one("#eth-media", Label).update("-")
            self.query_one("#eth-carrier", Label).update(tr('Assente (Link Down)'))
            self.query_one("#eth-cable", Label).update(tr('Non rilevato'))
            self.query_one("#eth-mtu", Label).update("-")

        sw = eth.get("switch_info") or lan.get("switch_discovery") or {}
        self.query_one("#eth-sw-type", Label).update(str(report_text(sw.get("switch_type")) or tr('Switch L2 Unmanaged (Trasparente)')))
        self.query_one("#eth-sw-name", Label).update(str(sw.get("switch_name") or "-"))
        self.query_one("#eth-sw-model", Label).update(str(sw.get("switch_model") or "-"))
        self.query_one("#eth-sw-port", Label).update(str(sw.get("port_id") or "-"))
        self.query_one("#eth-sw-vlan", Label).update(str(sw.get("vlan") or "-"))
        self.query_one("#eth-sw-proto", Label).update(str(sw.get("protocol") or tr('Nessuno (LLDP/CDP non rilevati)')))
        self.query_one("#eth-sw-mgmt", Label).update(str(sw.get("management_ip") or "-"))
        self.query_one("#eth-sw-desc", Label).update(str(report_text(sw.get("description")) or tr('Nessun frame di gestione L2 intercettato.')))


class LanView(VerticalScroll):
    """Scheda 4: Configurazione LAN, Indirizzamento IP, Gateway, DHCP e DNSSEC."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(classes="card"):
            yield Label(tr('›  SCHEDA DI RETE & CONFIGURAZIONE LAN'), classes="card-title")
            yield _make_kv(tr('Interfaccia Attiva'), val_id="lan-iface", val_class="kv-val-green")
            yield _make_kv(tr('Indirizzo Fisico (MAC)'), val_id="lan-mac")
            yield _make_kv(tr('Produttore Hardware (OUI)'), val_id="lan-oui")
            yield _make_kv(tr('Indirizzo IPv4 Locale'), val_id="lan-ip", val_class="kv-val-green")
            yield _make_kv(tr('Maschera di Sottorete'), val_id="lan-mask")
            yield _make_kv(tr('Indirizzo Broadcast'), val_id="lan-bcast")
            yield _make_kv(tr('MTU Interfaccia'), val_id="lan-mtu")
            yield _make_kv(tr('IPv6 Link-Local / Globale'), val_id="lan-ipv6")

        with Container(classes="card"):
            yield Label(tr('›  GATEWAY, DHCP & RISOLUZIONE DNS'), classes="card-title")
            yield _make_kv(tr('Default Gateway (Router)'), val_id="lan-gw", val_class="kv-val-cyan")
            yield _make_kv(tr('MAC Address Router'), val_id="lan-gw-mac")
            yield _make_kv(tr('Produttore Router (OUI)'), val_id="lan-gw-oui")
            yield _make_kv(tr('Server DHCP'), val_id="lan-dhcp")
            yield _make_kv(tr('Durata Concessione (Lease)'), val_id="lan-lease")
            yield _make_kv(tr('Server DNS di Sistema'), val_id="lan-dns")
            yield _make_kv(tr('Tempo Risoluzione DNS Locale'), val_id="lan-dns-time")

        with Container(classes="card"):
            yield Label(tr('›  CONVALIDA CRITTOGRAFICA DNSSEC PER RISOLUTORE'), classes="card-title")
            table = DataTable(id="table-dnssec")
            table.zebra_stripes = True
            table.can_focus = True
            table.cursor_type = "row"
            yield table

    def on_mount(self):
        tbl = self.query_one("#table-dnssec", DataTable)
        tbl.can_focus = True
        tbl.cursor_type = "row"
        tbl.add_columns(tr('Server DNS'), tr('PTR Hostname'), tr('Tipo'), tr('Stato Convalida DNSSEC'))
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        if not data:
            return
        lan = data.get("lan") or {}
        p_if = lan.get("primary_interface") or {}
        self.query_one("#lan-iface", Label).update(f"{p_if.get('name', '-')} ({p_if.get('type', '-')})")
        self.query_one("#lan-mac", Label).update(str(p_if.get("mac", "-")))
        self.query_one("#lan-oui", Label).update(str(p_if.get("vendor", "-")))
        self.query_one("#lan-ip", Label).update(str(p_if.get("ipv4", "-")))
        self.query_one("#lan-mask", Label).update(f"{p_if.get('netmask', '-')} (/{p_if.get('cidr', '-')})")
        self.query_one("#lan-bcast", Label).update(str(p_if.get("broadcast", "-")))
        self.query_one("#lan-mtu", Label).update(f"{p_if.get('mtu', '-')} bytes" if p_if.get("mtu") else "-")
        ipv6_list = p_if.get("ipv6_list") or []
        if ipv6_list:
            ip6_strs = [f"{x.get('address')}/{x.get('prefix')}" for x in ipv6_list if x.get('address')]
            self.query_one("#lan-ipv6", Label).update(", ".join(ip6_strs[:2]))
        else:
            self.query_one("#lan-ipv6", Label).update(str(p_if.get("ipv6_link_local", "-") or "-"))

        gw = lan.get("gateway") or {}
        self.query_one("#lan-gw", Label).update(str(gw.get("ipv4", "-")))
        self.query_one("#lan-gw-mac", Label).update(str(gw.get("mac", "-")))
        self.query_one("#lan-gw-oui", Label).update(str(report_text(gw.get("vendor", "-"))))
        dhcp = lan.get("dhcp") or {}
        self.query_one("#lan-dhcp", Label).update(str(dhcp.get("server", "-")))
        lease_s = dhcp.get("lease_time_s")
        self.query_one("#lan-lease", Label).update(tr('{0:.1f} ore ({1}s)', lease_s / 3600, lease_s) if lease_s else "-")
        dns = lan.get("dns") or {}
        srvs = dns.get("resolvers") or dns.get("nameservers") or []
        self.query_one("#lan-dns", Label).update(", ".join(srvs) if srvs else "-")
        time_ms = dns.get("local_resolution_time_ms")
        self.query_one("#lan-dns-time", Label).update(f"{time_ms:.1f} ms" if time_ms is not None else "-")

        tbl = self.query_one("#table-dnssec", DataTable)
        tbl.clear()
        dnssec = lan.get("dnssec") or {}
        resolvers = dnssec.get("resolvers") or []
        if not resolvers:
            for s in srvs:
                resolvers.append({"ip": s, "rdns": "-", "type": tr('Configurato'), "status": tr('Non testato')})
        for r in resolvers:
            tbl.add_row(
                str(r.get("ip") or "-"),
                str(r.get("rdns") or "-"),
                str(report_text(r.get("type")) or tr('Configurato')),
                str(report_text(r.get("status") or r.get("validation_status")) or "-")
            )


class WanView(VerticalScroll):
    """Scheda 3: Connessione Internet, Geointelligence WAN e Analisi NAT (STUN)."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(classes="card"):
            yield Label(tr('›  CONNESSIONE INTERNET & GEOINTELLIGENCE WAN'), classes="card-title")
            yield _make_kv(tr('Indirizzo IPv4 Pubblico'), val_id="wan-ip4")
            yield _make_kv(tr('Indirizzo IPv6 Pubblico'), val_id="wan-ip6")
            yield _make_kv(tr('Connettività Dual-Stack'), val_id="wan-dualstack")
            yield _make_kv(tr('Reverse DNS (PTR Hostname)'), val_id="wan-ptr")
            yield _make_kv(tr('Provider Internet (ISP)'), val_id="wan-isp")
            yield _make_kv(tr('Autonomous System (ASN)'), val_id="wan-asn")
            yield _make_kv(tr('Posizione Geografica'), val_id="wan-geo")
            yield _make_kv(tr('Coordinate Lat / Lon'), val_id="wan-coords")
            yield _make_kv(tr('Fuso Orario Rete'), val_id="wan-tz")
            yield _make_kv(tr('Stato Privacy / VPN / Proxy'), val_id="wan-privacy")
            yield _make_kv(tr('Path MTU Misurato (DF)'), val_id="wan-pmtu")

        with Container(classes="card"):
            yield Label(tr('›  ANALISI NAT & SICUREZZA ROUTER (STUN RFC 5389)'), classes="card-title")
            yield _make_kv(tr('Tipologia NAT Mappata'), val_id="wan-nat-type")
            yield _make_kv(tr('Comportamento Mappatura'), val_id="wan-nat-behavior")
            yield _make_kv(tr('Porta Esterna STUN Mappata'), val_id="wan-nat-port")
            yield _make_kv("Carrier-Grade NAT (CGNAT)", val_id="wan-cgnat")
            yield _make_kv(tr('UPnP IGD Router'), val_id="wan-upnp")
            yield _make_kv(tr('NAT-PMP Router'), val_id="wan-natpmp")

    def on_mount(self):
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        if not data:
            return
        wan = data.get("wan") or {}
        self.query_one("#wan-ip4", Label).update(str(wan.get("public_ipv4") or tr('Non rilevato')))
        self.query_one("#wan-ip6", Label).update(str(wan.get("public_ipv6") or tr('Non Rilevato (IPv4-Only)')))
        self.query_one("#wan-dualstack", Label).update(tr('Attivo') if wan.get("dual_stack_enabled") else tr('Disabilitato / Non presente'))
        self.query_one("#wan-ptr", Label).update(str(wan.get("reverse_dns") or "-"))
        self.query_one("#wan-isp", Label).update(str(wan.get("isp") or "-"))
        self.query_one("#wan-asn", Label).update(f"{wan.get('asn', '-')} ({wan.get('org', '-')})")
        geo_str = f"{wan.get('city', '-')}, {wan.get('region', '-')} - {wan.get('country', '-')}"
        self.query_one("#wan-geo", Label).update(geo_str)
        coords = wan.get("coordinates") or {}
        c_lat, c_lon = coords.get("latitude"), coords.get("longitude")
        self.query_one("#wan-coords", Label).update(f"{c_lat}, {c_lon}" if c_lat and c_lon else "-")
        self.query_one("#wan-tz", Label).update(str(wan.get("timezone", "-")))
        priv = wan.get("privacy_and_routing") or {}
        self.query_one("#wan-privacy", Label).update(str(report_text(priv.get("type")) or tr('Nessun indizio di VPN/proxy')))
        ixp = data.get("ixp") or {}
        pmtu = ixp.get("path_mtu")
        self.query_one("#wan-pmtu", Label).update(f"{pmtu} bytes" if pmtu else "-")

        nat = wan.get("nat") or {}
        self.query_one("#wan-nat-type", Label).update(str(report_text(nat.get("nat_type")) or "-"))
        self.query_one("#wan-nat-behavior", Label).update(str(report_text(nat.get("mapping_behavior")) or "-"))
        self.query_one("#wan-nat-port", Label).update(str(nat.get("mapped_external_port") or "-"))
        cgnat = tr('Rilevato (RFC 6598)') if nat.get("cgnat_detected") else tr('Non rilevato (IP pubblico)')
        self.query_one("#wan-cgnat", Label).update(cgnat)
        rs = wan.get("router_services") or {}
        self.query_one("#wan-upnp", Label).update(str(report_text(rs.get("upnp_status_text")) or "-"))
        self.query_one("#wan-natpmp", Label).update(str(report_text(rs.get("nat_pmp_status_text")) or "-"))


class PerformanceView(VerticalScroll):
    """Scheda 4: Matrice Latenza, Diagnosi Bufferbloat e Test di Velocità."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(classes="card"):
            yield Label(tr('›  MATRICE DI LATENZA TARGET'), classes="card-title")
            table = DataTable(id="table-targets")
            table.zebra_stripes = True
            table.can_focus = True
            table.cursor_type = "row"
            yield table

        with Container(classes="card"):
            yield Label(tr('›  DIAGNOSI BUFFERBLOAT SOTTO CARICO'), classes="card-title")
            yield _make_kv(tr('Latenza a Riposo (Idle Baseline)'), val_id="perf-bb-idle")
            yield _make_kv(tr('Latenza Sotto Carico Download'), val_id="perf-bb-dl")
            yield _make_kv(tr('Latenza Sotto Carico Upload'), val_id="perf-bb-ul")
            yield _make_kv(tr('Valutazione Grado Bufferbloat'), val_id="perf-bb-grade", val_class="kv-val-green")
            yield _make_kv(tr('Diagnosi Coda Router'), val_id="perf-bb-desc")

        with Container(classes="card"):
            yield Label(tr('›  TEST DI VELOCITÀ & THROUGHPUT STREAMING'), classes="card-title")
            yield _make_kv(tr('Download (Regime Sostenuto)'), val_id="perf-dl-mbps", val_class="kv-val-green")
            yield _make_kv(tr('Download (Picco / Stabilità)'), val_id="perf-dl-peak")
            yield _make_kv(tr('Upload (Regime Sostenuto)'), val_id="perf-ul-mbps", val_class="kv-val-green")
            yield _make_kv(tr('Upload (Picco / Stabilità)'), val_id="perf-ul-peak")
            yield _make_kv(tr('Dati Totali Trasferiti / Durata'), val_id="perf-data-transferred")
            yield _make_kv(tr('Server Speedtest Utilizzati'), val_id="perf-servers")
            yield _make_kv(tr('Limite Loopback Tool (Interprete)'), val_id="perf-ceiling")
            yield _make_kv(tr('Accounting Traffico Interfaccia'), val_id="perf-accounting")

    def on_mount(self):
        tbl = self.query_one("#table-targets", DataTable)
        tbl.add_columns("Target", "Host IP", tr('Tipo'), "Min RTT (ms)", tr('Mediana (ms)'), "Max RTT (ms)", "Jitter (ms)", tr('Loss (%)'))
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        if not data:
            return
        perf = data.get("performance") or {}
        targets = perf.get("latency_targets") or perf.get("targets") or {}
        if not targets:
            targets = {}
            if perf.get("gateway_latency"):
                targets[tr('Gateway Locale')] = perf["gateway_latency"]
            if perf.get("primary_latency"):
                targets[perf["primary_latency"].get("name", tr('Primary Target'))] = perf["primary_latency"]

        tbl = self.query_one("#table-targets", DataTable)
        tbl.clear()
        for name, t in targets.items():
            tbl.add_row(
                report_text(name),
                str(t.get("host") or "-"),
                str(t.get("type") or "-"),
                f"{t.get('min_ms', '-'):.2f}" if isinstance(t.get('min_ms'), (int, float)) else "-",
                f"{t.get('median_ms', '-'):.2f}" if isinstance(t.get('median_ms'), (int, float)) else "-",
                f"{t.get('max_ms', '-'):.2f}" if isinstance(t.get('max_ms'), (int, float)) else "-",
                f"{t.get('jitter_ms', '-'):.2f}" if isinstance(t.get('jitter_ms'), (int, float)) else "-",
                f"{t.get('packet_loss_pct', 0.0):.1f}%"
            )

        bb = perf.get("bufferbloat") or {}
        self.query_one("#perf-bb-idle", Label).update(f"{bb.get('idle_latency_ms', '-')} ms" if bb.get("idle_latency_ms") else "-")
        dl_d = bb.get("download_delta_ms")
        self.query_one("#perf-bb-dl", Label).update(f"{bb.get('download_loaded_ms', '-')} ms (Delta: +{dl_d:.2f} ms)" if dl_d is not None else "-")
        ul_d = bb.get("upload_delta_ms")
        self.query_one("#perf-bb-ul", Label).update(f"{bb.get('upload_loaded_ms', '-')} ms (Delta: +{ul_d:.2f} ms)" if ul_d is not None else "-")
        self.query_one("#perf-bb-grade", Label).update(tr('Grado {0}', bb.get('grade', tr('N/D'))))
        self.query_one("#perf-bb-desc", Label).update(str(report_text(bb.get("description")) or tr('Scansione rapida o test non eseguito')))

        speed = perf.get("speed") or {}
        dl_m = speed.get("download_mbps")
        ul_m = speed.get("upload_mbps")
        self.query_one("#perf-dl-mbps", Label).update(f"{dl_m:.1f} Mbps" if dl_m is not None else tr('N/D (Scansione Rapida)'))
        dl_pk = speed.get("download_peak_mbps")
        dl_st = speed.get("download_stability_pct")
        self.query_one("#perf-dl-peak", Label).update(tr('Picco: {0:.1f} Mbps | Stabilità: {1:.1f}%', dl_pk, dl_st) if dl_pk is not None else "-")
        self.query_one("#perf-ul-mbps", Label).update(f"{ul_m:.1f} Mbps" if ul_m is not None else tr('N/D'))
        ul_pk = speed.get("upload_peak_mbps")
        ul_st = speed.get("upload_stability_pct")
        self.query_one("#perf-ul-peak", Label).update(tr('Picco: {0:.1f} Mbps | Stabilità: {1:.1f}%', ul_pk, ul_st) if ul_pk is not None else "-")
        b_tx = speed.get("bytes_transferred")
        t_dur = speed.get("test_duration_s")
        self.query_one("#perf-data-transferred", Label).update(f"{b_tx / (1024*1024):.1f} MB in {t_dur:.1f} s" if b_tx and t_dur else "-")
        srvs = speed.get("servers_used") or []
        self.query_one("#perf-servers", Label).update(", ".join(srvs) if srvs else "Cloudflare Anycast")
        ceil = speed.get("tool_ceiling_mbps")
        self.query_one("#perf-ceiling", Label).update(f"{ceil:.1f} Mbps" if ceil else "-")
        ta = speed.get("traffic_accounting") or {}
        if ta:
            self.query_one("#perf-accounting", Label).update(tr('Interfaccia: {0:.1f} MB | Altri processi: {1:.1f} MB', ta.get('interface_bytes', 0)/(1024*1024), ta.get('other_traffic_bytes', 0)/(1024*1024)))
        else:
            self.query_one("#perf-accounting", Label).update("-")


class MediumView(VerticalScroll):
    """Scheda 5: Stima Mezzo Fisico, Modello Bayesiano, Hop 2 BNG e Access Profile."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(classes="card"):
            yield Label(tr("›  CLASSIFICAZIONE FISICA DELL'ULTIMO MIGLIO"), classes="card-title-emerald")
            yield _make_kv(tr('Mezzo Fisico Previsto'), val_id="med-predicted", val_class="kv-val-green")
            yield _make_kv(tr('Indice di Confidenza Modello'), val_id="med-conf")
            yield _make_kv(tr('Ripartizione Punteggi Tecnologie'), val_id="med-scores")
            yield Label(tr(WIFI_CLASSIFICATION_NOTE), classes="rationale-bullet")
            yield Label(tr('Evidenze e Contributi di Punteggio:'), classes="sub-title")
            yield Label("-", id="med-rationale", classes="rationale-bullet")

        with Container(classes="card"):
            yield Label(tr('›  CONDIZIONI DI ACCESSO E PRESTAZIONI'), classes="card-title")
            yield Label("-", id="med-access-performance", classes="rationale-bullet", markup=False)

        with Container(classes="card"):
            yield Label(tr('›  PARAMETRI DI ACCESSO HOP 2 (BNG / FIRST HOP PROVIDER)'), classes="card-title")
            yield _make_kv(tr('Indirizzo Gateway Operatore (BNG)'), val_id="med-bng-ip")
            yield _make_kv(tr('Latenza Minima di Tratta (Min RTT)'), val_id="med-bng-min")
            yield _make_kv(tr('Mediana / Coda p95 Salto'), val_id="med-bng-med")
            yield _make_kv(tr('Jitter IPDV / Tail Variance'), val_id="med-bng-jit")

        with Container(classes="card"):
            yield Label(tr('›  PROFILO LATENZA SALTO PER SALTO (ACCESS PROFILE)'), classes="card-title")
            table = DataTable(id="table-hops")
            table.zebra_stripes = True
            table.can_focus = True
            table.cursor_type = "row"
            yield table

        with Container(classes="card"):
            yield Label(tr('›  BANDWIDTH-DELAY PRODUCT (BDP) & QUALITÀ VOCALE ITU-T'), classes="card-title")
            yield _make_kv("Bandwidth-Delay Product (BDP)", val_id="med-bdp-bytes")
            yield _make_kv(tr('Finestra TCP Consigliata'), val_id="med-tcp-win")
            yield _make_kv(tr('Capacità Canale in Transito'), val_id="med-bdp-desc")
            yield _make_kv(tr('Score Vocale ITU-T G.107 (MOS)'), val_id="med-mos")
            yield _make_kv(tr('Fattore di Trasmissione (R-Factor)'), val_id="med-rfac")

    def on_mount(self):
        tbl = self.query_one("#table-hops", DataTable)
        tbl.add_columns(tr('Salto'), tr('Indirizzo IP'), "Min RTT (ms)", tr('Mediana (ms)'), tr('Delta Floor'), tr('Ruolo Canonico'), tr('Ruolo Fisico / Note'))
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        if not data:
            return
        est = data.get("estimations") or {}
        phys = est.get("physical_medium") or {}
        self.query_one("#med-predicted", Label).update(str(report_text(phys.get("predicted_medium", tr('Indeterminato')))))
        conf = phys.get("confidence_pct", 0.0)
        unattr = phys.get("unattributed_pct", 0.0)
        self.query_one("#med-conf", Label).update(tr('{0:.1f}% (Quota Non Attribuita: {1:.1f}%)', conf, unattr))

        scores = phys.get("scores_breakdown") or {}
        sc_parts = []
        for k, v in scores.items():
            short_k = report_text(k).split("(")[0].strip()
            sc_parts.append(f"{short_k}: {v:.0f}")
        self.query_one("#med-scores", Label).update(" | ".join(sc_parts) if sc_parts else "-")

        rat = phys.get("rationale") or []
        self.query_one("#med-rationale", Label).update("\n".join(f"• {report_text(r)}" for r in rat) if rat else tr('Nessuna evidenza registrata'))

        access_summary = [access_line(line) for line in (est.get("access_performance") or {}).get("summary") or []]
        self.query_one("#med-access-performance", Label).update("\n".join(access_summary) or "-")

        ixp = data.get("ixp") or {}
        bng = ixp.get("hop2_bng") or {}
        self.query_one("#med-bng-ip", Label).update(str(bng.get("ip") or tr('Nessun hop BNG responsivo')))
        min_ms = bng.get("min_ms")
        self.query_one("#med-bng-min", Label).update(f"{min_ms:.2f} ms" if min_ms is not None else "-")
        med_ms = bng.get("median_ms")
        p95_ms = bng.get("p95_ms")
        self.query_one("#med-bng-med", Label).update(tr('Mediana: {0:.2f} ms | p95: {1:.2f} ms', med_ms, p95_ms) if med_ms is not None and p95_ms is not None else "-")
        jit_ms = bng.get("jitter_ms")
        tail_ms = bng.get("tail_variance_ms")
        self.query_one("#med-bng-jit", Label).update(f"Jitter: {jit_ms:.2f} ms | Tail: {tail_ms:.2f} ms" if jit_ms is not None and tail_ms is not None else "-")

        # Table Access Profile
        tbl = self.query_one("#table-hops", DataTable)
        tbl.clear()
        acc = ixp.get("access_profile") or {}
        hops = acc.get("hops") or ixp.get("traceroute_hops") or []
        for h in hops:
            h_num = str(h.get("hop", "-"))
            ip_str = str(h.get("ip") or "*")
            min_r = f"{h.get('min_ms', '-'):.2f}" if isinstance(h.get('min_ms'), (int, float)) else (tr('N/D') if ip_str == "*" else f"{h.get('rtt_ms'):.2f}" if h.get("rtt_ms") else tr('N/D'))
            med_r = f"{h.get('median_ms', '-'):.2f}" if isinstance(h.get('median_ms'), (int, float)) else tr('N/D')
            df = h.get("floor_increment_ms")
            df_str = f"+{df:.2f} ms" if isinstance(df, (int, float)) and df > 0 else ("~0.00 ms" if isinstance(df, (int, float)) else tr('N/D'))
            tbl.add_row(
                h_num,
                ip_str,
                min_r,
                med_r,
                df_str,
                str(report_text(h.get("role")) or "-"),
                str(report_text(h.get("role_note")) or "-")
            )

        bdp = est.get("bandwidth_delay_product") or {}
        b_bytes = bdp.get("bdp_bytes")
        b_mb = bdp.get("bdp_mb")
        self.query_one("#med-bdp-bytes", Label).update(f"{b_bytes} bytes ({b_mb} MB)" if b_bytes else tr('N/D (misura non valida)'))
        self.query_one("#med-tcp-win", Label).update(f"{bdp.get('recommended_tcp_window_kb')} KB" if bdp.get("recommended_tcp_window_kb") else tr('N/D'))
        self.query_one("#med-bdp-desc", Label).update(str(report_text(bdp.get("pipe_capacity_description")) or "-"))

        voice = est.get("voice_quality_mos") or {}
        self.query_one("#med-mos", Label).update(f"{voice.get('mos_score', tr('N/D'))} / 4.5 ({report_text(voice.get('quality_rating', tr('N/D')))})")
        self.query_one("#med-rfac", Label).update(f"{voice.get('r_factor', tr('N/D'))} / 100")


class IxpView(VerticalScroll):
    """Scheda 6: Intelligence IXP, Routing Ottico e Strutture PeeringDB."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(classes="card"):
            yield Label(tr('›  MAPPA INFRASTRUTTURALE DEL TRAFFICO (BACKHAUL & METRO FLOW)'), classes="card-title")
            yield Label(tr(' [Client Locale] ──> [Accesso BRAS/DSLAM] ──> [Core Regionale] ──> [Carrier Transit Tier-1] ──> [Hub / Datacenter Campus] ──> [Edge Anycast]'), id="flow-breadcrumb", classes="breadcrumb-flow")
            yield _make_kv(tr('1. Client Locale'), val_id="flow-client")
            yield _make_kv(tr('2. Accesso BRAS / DSLAM'), val_id="flow-access")
            yield _make_kv(tr('3. Core Regionale / Aggregazione'), val_id="flow-core")
            yield _make_kv(tr('4. Carrier Transit Tier-1 / Dorsale'), val_id="flow-carrier")
            yield _make_kv(tr('5. Hub / Datacenter Campus Fisico'), val_id="flow-datacenter")
            yield _make_kv(tr('6. Edge Anycast di Destinazione'), val_id="flow-edge")

        with Container(classes="card"):
            yield Label(tr('›  FACILITY & DATACENTER CAMPUS IDENTIFICATO'), classes="card-title")
            yield _make_kv(tr('Nome Struttura / Facility'), val_id="fac-name", val_class="kv-val-cyan")
            yield _make_kv(tr('Campus Tecnologico'), val_id="fac-campus")
            yield _make_kv(tr('Indirizzo Fisico'), val_id="fac-address")
            yield _make_kv(tr('Area Metropolitana (Metro PoP)'), val_id="fac-metro")
            yield _make_kv(tr('Operatore / Gestore'), val_id="fac-operator")
            yield _make_kv(tr('ASN Principali Ospitati'), val_id="fac-asns")
            yield _make_kv(tr('Tipologia Interconnessione'), val_id="fac-interconnect")
            yield _make_kv(tr('Coordinate Geografiche GPS'), val_id="fac-coords")

        with Container(classes="card"):
            yield Label(tr('›  ANALISI DIVERGENZA MULTI-TARGET (EXIT POPS & CARRIERS)'), classes="card-title")
            yield Label(tr('Nessuna divergenza multi-target acquisita'), id="div-summary", classes="dim")
            table_div = DataTable(id="table-divergence")
            table_div.zebra_stripes = True
            table_div.can_focus = True
            table_div.cursor_type = "row"
            yield table_div

        with Container(classes="card"):
            yield Label(tr('›  INTELLIGENCE PEERING IXP & AS-BOUNDARY'), classes="card-title")
            yield _make_kv(tr('Internet eXchange / Hub Peering'), val_id="ixp-detected", val_class="kv-val-cyan")
            yield _make_kv(tr('Struttura / Campus IXP'), val_id="ixp-facility")
            yield _make_kv(tr('Città IXP'), val_id="ixp-city")
            yield _make_kv(tr('Tipologia Interconnessione'), val_id="ixp-type")
            yield _make_kv(tr('Metodo di Identificazione'), val_id="ixp-method")
            yield _make_kv(tr('PoP Anycast Rilevato (Cloudflare)'), val_id="ixp-colo")
            yield _make_kv(tr('Interfaccia Peering / Egress (Hop IP)'), val_id="ixp-egress")

        with Container(classes="card"):
            yield Label(tr('›  EFFICIENZA DI ROUTING OTTICO & FIBRA'), classes="card-title")
            yield _make_kv(tr('Distanza Geodetica Ortodromica'), val_id="ixp-dist")
            yield _make_kv(tr('Tratta Fibra Ottica Stimata'), val_id="ixp-fiber")
            yield _make_kv(tr('Latenza Luce in Fibra (Minimo Fisico)'), val_id="ixp-light")
            yield _make_kv(tr('RTT Tratta Misurato'), val_id="ixp-rtt-meas")
            yield _make_kv(tr('Indice di Efficienza di Routing'), val_id="ixp-eff", val_class="kv-val-green")
            yield _make_kv(tr('Valutazione Detour di Peering'), val_id="ixp-detour")
            yield _make_kv(tr('Base di Calcolo Efficienza'), val_id="ixp-calc-basis")
            yield _make_kv(tr('Ritardo di Accodamento & Switch'), val_id="ixp-delay")

        with Container(classes="card"):
            yield Label("", id="presence-access", classes="card-title", markup=False)
            yield Label("", id="presence-related", markup=False)
            yield Label("", id="presence-notes", classes="dim", markup=False)

        for region, label in PRESENCE_REGIONS:
            for kind, title in PRESENCE_TITLES.items():
                table_id = self._presence_table(region, kind)
                with Container(id=f"card-{table_id}", classes="card"):
                    yield Label(f"›  {title.upper()} · {label.upper()}", classes="card-title", markup=False)
                    yield Label("", id=f"gap-{table_id}", classes="dim", markup=False)
                    table = DataTable(id=table_id, zebra_stripes=True, cursor_type="row")
                    table.can_focus = True
                    yield table

    @staticmethod
    def _presence_table(region, kind):
        if kind == "exchange_groups":
            return "table-peeringdb" if region == "italy" else f"table-peeringdb-{region}"
        return f"table-presence-facilities-{region}"

    def on_mount(self):
        for region, _ in PRESENCE_REGIONS:
            exchanges = self._presence_table(region, "exchange_groups")
            facilities = self._presence_table(region, "facility_groups")
            self.query_one(f"#{exchanges}", DataTable).add_columns(
                tr('Punto di interscambio'), tr('Città'), tr('Paese'), tr('Partecipanti'), tr('Fonti'))
            self.query_one(f"#{facilities}", DataTable).add_columns(
                tr('Struttura'), tr('Città'), tr('Paese'), tr('Rete'), tr('Evidenza'), tr('Fonti'))
            if region == "unlocated":
                for table_id in (exchanges, facilities):
                    self.query_one(f"#card-{table_id}").display = False
        tbl_div = self.query_one("#table-divergence", DataTable)
        tbl_div.add_columns("Target", tr('Indirizzo IP'), "RTT Min (ms)", tr('Exit PoP / Metro'), tr('Carrier Handoff / ASN'))
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        if not data:
            return
        ixp = data.get("ixp") or {}

        # Mappa infrastrutturale del traffico
        topo_flow = ixp.get("topological_flow") or {}
        stages = topo_flow.get("stages") or []
        bc = topo_flow.get("breadcrumb") or tr('[Client Locale] ──> [Accesso BRAS/DSLAM] ──> [Core Regionale] ──> [Carrier Transit Tier-1] ──> [Hub / Datacenter Campus] ──> [Edge Anycast]')
        self.query_one("#flow-breadcrumb", Label).update(bc)
        stg_map = {s.get("role"): s.get("node") for s in stages}
        self.query_one("#flow-client", Label).update(str(stg_map.get(tr('Client Locale')) or "-"))
        self.query_one("#flow-access", Label).update(str(stg_map.get(tr('Accesso BRAS/DSLAM')) or "-"))
        self.query_one("#flow-core", Label).update(str(stg_map.get(tr('Core Regionale')) or "-"))
        self.query_one("#flow-carrier", Label).update(str(stg_map.get("Carrier Transit Tier-1") or "-"))
        self.query_one("#flow-datacenter", Label).update(str(stg_map.get("Hub / Datacenter Campus") or "-"))
        self.query_one("#flow-edge", Label).update(str(stg_map.get("Edge Anycast") or "-"))

        # Facility & Datacenter Campus
        est = data.get("estimations") or {}
        opt = est.get("optical_routing") or {}
        fac = ixp.get("datacenter_facility") or opt.get("datacenter_facility") or {}
        self.query_one("#fac-name", Label).update(str(fac.get("facility_name") or "-"))
        self.query_one("#fac-campus", Label).update(str(fac.get("campus") or "-"))
        self.query_one("#fac-address", Label).update(str(fac.get("address") or "-"))
        self.query_one("#fac-metro", Label).update(f"{fac.get('city', '-')} [{fac.get('metro_code', '-')}]" if fac.get("city") else "-")
        self.query_one("#fac-operator", Label).update(str(fac.get("operator") or "-"))
        asns_str = ", ".join(f"AS{a}" for a in fac.get("host_asns", [])[:8]) if fac.get("host_asns") else "-"
        self.query_one("#fac-asns", Label).update(asns_str)
        self.query_one("#fac-interconnect", Label).update(str(fac.get("interconnect_type") or "-"))
        coords = fac.get("coordinates") or {}
        coords_str = f"Lat: {coords.get('lat')}, Lon: {coords.get('lon')}" if (coords.get('lat') and coords.get('lon')) else "-"
        self.query_one("#fac-coords", Label).update(coords_str)

        # Divergenza multi-target
        tbl_div = self.query_one("#table-divergence", DataTable)
        tbl_div.clear()
        mt = ixp.get("multi_target_analysis") or {}
        targets_dict = mt.get("targets") or {}
        div_desc = mt.get("divergence_description") or (tr('Scansione Quick / Dati divergenza non acquisiti') if not targets_dict else tr('Divergenza Multi-Target'))
        self.query_one("#div-summary", Label).update(div_desc)
        if targets_dict:
            for tk, tv in targets_dict.items():
                lbl = tv.get("label") or tk.replace("_", " ").title()
                tip = str(tv.get("target_ip") or "-")
                trtt = f"{tv.get('min_rtt_ms'):.1f}" if tv.get("min_rtt_ms") is not None else "*"
                tpop = str(tv.get("exit_pop") or "-")
                tcar = str(tv.get("handoff_carrier") or "-")
                tbl_div.add_row(lbl, tip, trtt, tpop, tcar)
        else:
            tbl_div.add_row(tr('Nessun target parallelo'), "-", "-", "-", "-")

        # Sezione PEERING IXP classica
        self.query_one("#ixp-detected", Label).update(str(report_text(ixp.get("detected_ixp")) or tr('Non identificato')))
        self.query_one("#ixp-facility", Label).update(str(ixp.get("ixp_facility") or "-"))
        self.query_one("#ixp-city", Label).update(str(ixp.get("ixp_city") or "-"))
        self.query_one("#ixp-type", Label).update(str(report_text(ixp.get("peering_type")) or "-"))
        self.query_one("#ixp-method", Label).update(tr('{0} (Confidenza: {1})', report_text(ixp.get('detection_method', '-')), report_text(ixp.get('confidence', '-'))))
        self.query_one("#ixp-colo", Label).update(str(ixp.get("anycast_colo") or "-"))
        self.query_one("#ixp-egress", Label).update(str(ixp.get("matched_hop_ip") or "-"))

        # Routing Ottico classico
        d_km = opt.get("straight_line_distance_km")
        self.query_one("#ixp-dist", Label).update(f"~{d_km:.1f} km" if d_km is not None else "-")
        f_km = opt.get("estimated_fiber_path_km")
        self.query_one("#ixp-fiber", Label).update(tr('~{0:.1f} km (con detour 1.35x)', f_km) if f_km is not None else "-")
        l_ms = opt.get("theoretical_optical_min_rtt_ms")
        self.query_one("#ixp-light", Label).update(f"{l_ms:.2f} ms" if l_ms is not None else "-")
        m_ms = opt.get("measured_rtt_ms")
        self.query_one("#ixp-rtt-meas", Label).update(f"{m_ms:.2f} ms" if m_ms is not None else "-")
        eff = opt.get("routing_efficiency_pct")
        self.query_one("#ixp-eff", Label).update(f"{eff:.1f}%" if eff is not None else tr('Non applicabile'))
        self.query_one("#ixp-detour", Label).update(str(report_text(opt.get("detour_rating")) or "-"))
        self.query_one("#ixp-calc-basis", Label).update(str(report_text(opt.get("calculation_basis")) or "-"))
        delay = opt.get("switching_and_queuing_delay_ms")
        self.query_one("#ixp-delay", Label).update(f"{delay:.2f} ms" if delay is not None else "-")

        wan = data.get("wan") or {}
        presence = presence_display(ixp)
        self.query_one("#presence-access", Label).update(network_identity(wan, presence))
        related = related_display(presence)
        related_label = self.query_one("#presence-related", Label)
        related_label.update(related)
        related_label.display = bool(related)
        self.query_one("#presence-notes", Label).update("\n".join(presence_notes(presence)))
        for kind in PRESENCE_TITLES:
            self.query_one(f"#card-{self._presence_table('unlocated', kind)}").display = False
        for region, kind, _, rows, gap in presence_sections(presence, access_asn(wan)):
            table_id = self._presence_table(region, kind)
            self.query_one(f"#card-{table_id}").display = True
            note = self.query_one(f"#gap-{table_id}", Label)
            note.update(gap)
            note.display = bool(gap)
            table = self.query_one(f"#{table_id}", DataTable)
            table.clear()
            table.display = bool(rows)
            for row in rows:
                cells = exchange_row(row) if kind == "exchange_groups" else facility_row(row)
                source_links = Text()
                sources = {(source["name"], source["url"]) for source in row_sources(row)}
                for name, url in sorted(sources):
                    if source_links:
                        source_links.append(", ")
                    source_links.append(name, style=Style(link=url))
                table.add_row(*(Text(cell) for cell in cells), source_links or Text("-"))


class DevicesView(VerticalScroll):
    """Scheda 7: Dispositivi rilevati nella LAN (ARP, mDNS, UPnP, DHCP)."""
    data = reactive(None)

    def compose(self) -> ComposeResult:
        with Container(classes="card"):
            yield Label(tr('›  QUESTO DISPOSITIVO (HOST LOCALE)'), classes="card-title")
            yield _make_kv(tr('Indirizzo IPv4 Locale'), val_id="dev-this-ip")
            yield _make_kv(tr('Indirizzo MAC'), val_id="dev-this-mac")
            yield _make_kv(tr('Produttore Hardware (OUI)'), val_id="dev-this-vendor")
            yield _make_kv(tr('Nome Host Locale'), val_id="dev-this-host")

        with Container(classes="card"):
            yield Label(tr('›  DISPOSITIVI RILEVATI NELLA RETE LAN'), classes="card-title")
            yield Label("-", id="dev-total-label", classes="hero-subtitle")
            table = DataTable(id="table-devices")
            table.zebra_stripes = True
            table.can_focus = True
            table.cursor_type = "row"
            yield table

    def on_mount(self):
        tbl = self.query_one("#table-devices", DataTable)
        tbl.add_columns(tr('Indirizzo IP'), "MAC Address", tr('Produttore Hardware (OUI)'), tr('Nome Host / mDNS'), tr('Fonti Discovery'), tr('Indirizzi IPv6'))
        self._update_display(self.data)

    def watch_data(self, new_data):
        if self.is_mounted:
            self._update_display(new_data)

    def _update_display(self, data):
        if not data:
            return
        lan = data.get("lan") or {}
        td = lan.get("this_device") or {}
        self.query_one("#dev-this-ip", Label).update(str(td.get("ip") or "-"))
        self.query_one("#dev-this-mac", Label).update(str(td.get("mac") or "-"))
        self.query_one("#dev-this-vendor", Label).update(str(report_text(td.get("vendor")) or "-"))
        self.query_one("#dev-this-host", Label).update(str(td.get("hostname") or "-"))

        devs = lan.get("lan_devices") or []
        self.query_one("#dev-total-label", Label).update(tr('Totale Dispositivi Rilevati nella LAN: {0} host attivi', len(devs)))
        tbl = self.query_one("#table-devices", DataTable)
        tbl.clear()
        for d in devs:
            ipv6_str = ", ".join(d.get("ipv6_addresses") or []) if d.get("ipv6_addresses") else "-"
            tbl.add_row(
                str(d.get("ip") or "-"),
                str(report_text(d.get("mac")) or "-"),
                str(report_text(d.get("vendor")) or tr('N/D')),
                str(d.get("hostname") or "-"),
                str(d.get("how_found") or "-"),
                ipv6_str
            )

