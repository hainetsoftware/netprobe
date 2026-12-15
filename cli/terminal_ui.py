"""
Interfaccia utente da riga di comando (CLI) per NetProbe di Hai Network.
Fornisce output a colori ANSI, tabelle Unicode, formattazione dati ad alta leggibilità
e riepiloghi visuali delle stime di rete.
"""

from core.i18n import t as tr

import sys
import os
from typing import Dict, Any, List
from core.access_performance import WIFI_CLASSIFICATION_NOTE
from core.report_text import access_line, report_text
from core.peering_presence import format_presence_rows
from core.system_info import format_system_header

# Assicura encoding UTF-8 per console multipiattaforma (Windows cp1252 / CI fix)
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


class TerminalUI:
    # Codici colore ANSI
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    
    CYAN = "\033[36m"
    BRIGHT_CYAN = "\033[96m"
    BLUE = "\033[34m"
    BRIGHT_BLUE = "\033[94m"
    GREEN = "\033[32m"
    BRIGHT_GREEN = "\033[92m"
    YELLOW = "\033[33m"
    BRIGHT_YELLOW = "\033[93m"
    RED = "\033[31m"
    BRIGHT_RED = "\033[91m"
    MAGENTA = "\033[35m"
    BRIGHT_MAGENTA = "\033[95m"
    WHITE = "\033[97m"
    BG_DARK = "\033[40m"

    def __init__(self, no_color: bool = False):
        if no_color or os.environ.get("NO_COLOR"):
            for attr in dir(self):
                if attr.isupper() and not attr.startswith("_"):
                    setattr(self, attr, "")

    def print_banner(self, system_info: Dict[str, Any]):
        """Stampa il banner di benvenuto dell'applicazione."""
        print(f"\n{self.BOLD}NetProbe · Hai Network{self.RESET}")
        print(tr('{0}Advanced LAN & Internet Intelligence and Estimation Suite{1}', self.DIM, self.RESET))
        print(f"{self.DIM}{'─' * 78}{self.RESET}")
        root_badge = tr('{0}[ELEVATED/ROOT]{1}', self.BRIGHT_RED, self.RESET) if system_info.get("is_root") else tr('{0}[USER MODE]{1}', self.DIM, self.RESET)
        
        print(f"{format_system_header(system_info)}  {root_badge}\n")

    def print_section_header(self, title: str, icon: str = "›"):
        """Stampa l'intestazione di una sezione."""
        print(f"{self.BRIGHT_YELLOW}{self.BOLD}{icon}  {title.upper()}{self.RESET}")
        print(f"{self.DIM}{'─' * 78}{self.RESET}")

    def print_kv(self, key: str, value: Any, unit: str = "", highlight: bool = False, indent: int = 2):
        """Stampa una coppia chiave-valore allineata."""
        space = " " * indent
        val_str = str(value) if value is not None else tr('N/D')
        if val_str == "N/A":
            val_str = tr('N/D')
        color = self.BRIGHT_GREEN if highlight else self.WHITE
        if unit:
            val_str += f" {self.DIM}{unit}{self.RESET}"
        print(f"{space}{self.CYAN}{key:<32}{self.RESET} : {color}{val_str}{self.RESET}")

    def render_full_report(self, full_data: Dict[str, Any]):
        """Renderizza l'intero report diagnostico formattato."""
        lan = full_data.get("lan", {})
        wan = full_data.get("wan", {})
        perf = full_data.get("performance", {})
        est = full_data.get("estimations", {})
        scan_status = full_data.get("scan_status") or {}
        if scan_status.get("partial"):
            from core.scan_runner import stage_label
            missing = [stage_label(k) for k in (scan_status.get("incomplete_stages") or [])]
            missing_str = ", ".join(missing) if missing else tr("alcune misure")
            if scan_status.get("timed_out"):
                deadline_val = int(round(scan_status.get("deadline_s") or 90))
                elapsed_val = scan_status.get("elapsed_s")
                banner = tr("[WARN] Report parziale al limite temporale ({0}s, trascorsi {1}s). Misure incomplete: {2}", deadline_val, elapsed_val, missing_str)
            else:
                banner = tr("[WARN] Report parziale (errore in alcune fasi). Misure incomplete: {0}", missing_str)
            print(f"{self.YELLOW}{self.BOLD}{banner}{self.RESET}\n")
        self.print_section_header(tr('Sistema & Interfaccia Attiva'))
        print(format_system_header(full_data.get('system') or {}, lan))
        print()

        # ==========================================
        # 1. INTERFACCIA PRIMARIA & HARDWARE LAN
        # ==========================================
        self.print_section_header(tr('1. Scheda di Rete & Configurazione LAN'), "›")
        p_iface = lan.get("primary_interface") or {}
        p_name = p_iface.get("name") or lan.get("primary_interface_name") or tr('N/D')
        
        self.print_kv(tr('Interfaccia Attiva'), f"{p_name} ({lan.get('interface_type') or report_text(p_iface.get('type')) or tr('N/D')})", highlight=True)
        self.print_kv(tr('Indirizzo Fisico (MAC)'), p_iface.get("mac"))
        self.print_kv(tr('Produttore Hardware (OUI)'), report_text(p_iface.get("vendor")))
        self.print_kv(tr('Indirizzo IPv4 Locale'), p_iface.get("ipv4"), highlight=True)
        self.print_kv(tr('Maschera di Sottorete'), p_iface.get("netmask"))
        self.print_kv(tr('Indirizzo Broadcast'), p_iface.get("broadcast"))
        self.print_kv(tr('MTU Interfaccia'), p_iface.get("mtu"), "bytes")
        
        # IPv6
        ipv6_list = p_iface.get("ipv6_list", [])
        if ipv6_list:
            for idx, ip6 in enumerate(ipv6_list):
                self.print_kv(f"IPv6 ({ip6.get('type')})", f"{ip6.get('address')}/{ip6.get('prefix')}")
        else:
            self.print_kv(tr('Indirizzi IPv6'), tr('Nessun indirizzo IPv6 configurato'))

        # Media Wi-Fi o Ethernet
        wifi = lan.get("wifi", {})
        ethernet = lan.get("ethernet", {})
        ifname = p_iface.get("name", "")
        iface_type = lan.get("interface_type") or p_iface.get("interface_type") or report_text(p_iface.get("type")) or ""
        is_wifi_link = (iface_type == "Wi-Fi")
        is_eth_link = (iface_type == "Ethernet") or (not is_wifi_link and bool(ethernet.get("active") or ethernet.get("speed_mbps") is not None or ethernet.get("cable_connected")))

        if is_wifi_link:
            print(tr('\n  {0}{1}Parametri Radio Wi-Fi Wireless ({2}):{3}', self.BOLD, self.BRIGHT_MAGENTA, ifname, self.RESET))
            if wifi.get("ssid_hidden_by_os"):
                ssid_str = tr('Nascosto dal sistema (serve il permesso Posizione)')
            else:
                ssid_str = wifi.get("ssid") or tr('Connesso')
            self.print_kv(tr('SSID Rete'), ssid_str, highlight=True, indent=4)
            if wifi.get("bssid"):
                self.print_kv(tr('BSSID (Access Point MAC)'), f"{wifi.get('bssid')} ({wifi.get('bssid_vendor')})", indent=4)
            if wifi.get("wifi_generation") or wifi.get("phy_mode"):
                self.print_kv(tr('Standard / Generazione'), f"{wifi.get('wifi_generation') or ''} [{wifi.get('phy_mode') or ''}]", indent=4)
            if wifi.get("channel") or wifi.get("frequency_ghz"):
                self.print_kv(tr('Banda & Canale'), tr('{0} (Canale {1})', wifi.get('frequency_ghz') or '', wifi.get('channel') or ''), indent=4)
            if wifi.get("rssi_dbm") is not None:
                self.print_kv(tr('Potenza Segnale (RSSI)'), wifi.get("rssi_dbm"), "dBm", indent=4)
            if wifi.get("noise_dbm") is not None:
                self.print_kv(tr('Rumore di Fondo (Noise)'), wifi.get("noise_dbm"), "dBm", indent=4)
            if wifi.get("snr_db") is not None:
                self.print_kv(tr('Rapporto Segnale/Rumore (SNR)'), wifi.get("snr_db"), "dB", indent=4)
            if wifi.get("signal_quality_pct") is not None:
                self.print_kv(tr('Qualità Segnale'), f"{wifi.get('signal_quality_pct')}%", indent=4)
            if wifi.get("tx_rate_mbps") is not None:
                self.print_kv(tr('Link Speed (Tx Rate)'), wifi.get("tx_rate_mbps"), "Mbps", highlight=True, indent=4)
            if wifi.get("mcs_index") is not None:
                self.print_kv(tr('MCS Index (Modulazione)'), wifi.get("mcs_index"), indent=4)
            if wifi.get("security"):
                self.print_kv(tr('Sicurezza & Crittografia'), wifi.get("security"), indent=4)
        elif is_eth_link:
            print(tr('\n  {0}{1}Parametri Connessione Cablata Ethernet ({2}):{3}', self.BOLD, self.BRIGHT_BLUE, ifname, self.RESET))
            self.print_kv(tr('Velocità di Link Negoziata'), ethernet.get("speed_mbps") or tr('Non rilevata'), "Mbps", highlight=True, indent=4)
            self.print_kv(tr('Modalità Duplex'), ethernet.get("duplex") or "--", indent=4)
            self.print_kv(tr('Descrizione Media'), ethernet.get("media_description") or "--", indent=4)
            self.print_kv(tr('Stato Cavo'), tr('Attivo / Connesso') if ethernet.get("cable_connected") else tr('Non rilevato'), indent=4)

            # Switch Discovery info
            sw = ethernet.get("switch_info")
            if sw:
                print(tr('\n    {0}Apparato Switch Collegato:{1}', self.BOLD, self.RESET))
                if sw.get("detected"):
                    if sw.get("switch_name"):
                        self.print_kv(tr('Nome Switch'), sw.get("switch_name"), highlight=True, indent=6)
                    if sw.get("switch_model"):
                        self.print_kv(tr('Modello Apparato'), sw.get("switch_model"), indent=6)
                    if sw.get("port_id"):
                        self.print_kv(tr('Porta Switch (Link)'), sw.get("port_id"), highlight=True, indent=6)
                    if sw.get("vlan"):
                        self.print_kv(tr('VLAN Porta'), sw.get("vlan"), indent=6)
                    if sw.get("management_ip"):
                        self.print_kv(tr('IP Gestione Switch'), sw.get("management_ip"), indent=6)
                    if sw.get("protocol"):
                        self.print_kv(tr('Protocollo di Rilevamento'), sw.get("protocol"), indent=6)
                else:
                    self.print_kv(tr('Tipologia Switch'), sw.get("switch_type", tr('Switch L2 Unmanaged')), indent=6)
                    if sw.get("description"):
                        print(f"      {self.DIM}↳ {report_text(sw.get('description'))}{self.RESET}")

        print()

        # ==========================================
        # 2. GATEWAY, DHCP & DNS
        # ==========================================
        self.print_section_header(tr('2. Gateway, DHCP & Risoluzione DNS'), "›")
        gw = lan.get("gateway", {})
        self.print_kv(tr('Default Gateway (Router)'), gw.get("ipv4"), highlight=True)
        self.print_kv(tr('MAC Address Router'), gw.get("mac"))
        self.print_kv(tr('Produttore Router (OUI)'), report_text(gw.get("vendor")))
        
        # DHCP
        dhcp = lan.get("dhcp", {})
        if dhcp.get("server_ip"):
            self.print_kv(tr('Server DHCP'), dhcp.get("server_ip"))
            self.print_kv(tr('Durata Concessione (Lease)'), report_text(dhcp.get("lease_time_human")))
            if dhcp.get("bootfile"):
                self.print_kv("Bootfile / PXE", dhcp.get("bootfile"))

        # DNS
        dns = lan.get("dns", {})
        resolvers = dns.get("resolvers", [])
        self.print_kv(tr('Server DNS di Sistema'), ", ".join(resolvers) if resolvers else tr('Nessuno'))
        
        dns_bm = lan.get("dns_benchmark", {})
        if dns_bm.get("system_resolver_latency_ms") is not None:
            self.print_kv(tr('Tempo Risoluzione DNS Locale'), f"{dns_bm.get('system_resolver_latency_ms')} ms")
        
        resolvers_dnssec = dns_bm.get("resolvers_dnssec") or []
        if resolvers_dnssec:
            res_parts = []
            for r in resolvers_dnssec:
                st = r.get("status", tr('inconclusivo'))
                if st == tr('validante'):
                    res_parts.append(tr('{0}{1}: validante{2}', self.BRIGHT_GREEN, r['ip'], self.RESET))
                elif tr('non validante') in st.lower():
                    res_parts.append(f"{self.YELLOW}{r['ip']}: {st}{self.RESET}")
                else:
                    res_parts.append(tr('{0}{1}: inconclusivo{2}', self.DIM, r['ip'], self.RESET))
            self.print_kv(tr('Convalida Crittografica DNSSEC'), " | ".join(res_parts))
        else:
            dnssec_badge = tr('{0}VALIDANTE{1}', self.BRIGHT_GREEN, self.RESET) if dns_bm.get("dnssec_validation_active") else tr('{0}NON VALIDANTE{1}', self.YELLOW, self.RESET)
            self.print_kv(tr('Convalida Crittografica DNSSEC'), dnssec_badge)
        print()

        # ==========================================
        # 3. INTERNET & INTELLIGENCE WAN
        # ==========================================
        self.print_section_header(tr('3. Connessione Internet & Geointelligence WAN'), "›")
        self.print_kv(tr('Indirizzo IPv4 Pubblico'), wan.get("public_ipv4"), highlight=True)
        ipv6_pub = wan.get("public_ipv6")
        ipv6_status = f"{ipv6_pub} {self.BRIGHT_GREEN}(Dual-Stack OK){self.RESET}" if ipv6_pub else tr('{0}Non Rilevato (IPv4-Only){1}', self.DIM, self.RESET)
        self.print_kv(tr('Indirizzo IPv6 Pubblico'), ipv6_status)
        self.print_kv(tr('Reverse DNS (PTR Hostname)'), wan.get("reverse_dns"))
        self.print_kv(tr('Provider Internet (ISP)'), wan.get("isp"), highlight=True)
        asn = wan.get('asn')
        org = wan.get('org')
        if asn or org:
            asn_str = f"{asn or tr('N/D')} ({org or tr('N/D')})"
        else:
            asn_str = tr('N/D')
        self.print_kv(tr('Autonomous System (ASN)'), asn_str)

        city = wan.get('city')
        region = wan.get('region')
        country = wan.get('country')
        if city or region or country:
            geo_parts = [p for p in (city, region) if p]
            loc_str = ", ".join(geo_parts)
            if country:
                loc_str = f"{loc_str} - {country}" if loc_str else country
        else:
            loc_str = tr('N/D')
        self.print_kv(tr('Posizione Geografica'), loc_str)

        coords = wan.get("coordinates", {})
        if coords.get("latitude") and coords.get("longitude"):
            self.print_kv(tr('Coordinate Lat / Lon'), f"{coords.get('latitude')}, {coords.get('longitude')}")
        self.print_kv(tr('Fuso Orario Rete'), wan.get("timezone"))
        
        privacy = wan.get("privacy_and_routing", {})
        priv_type = report_text(privacy.get('type'))
        if priv_type:
            priv_badge = f"{self.BRIGHT_YELLOW}{priv_type}{self.RESET}" if privacy.get("is_vpn_or_proxy") else f"{self.BRIGHT_GREEN}{priv_type}{self.RESET}"
        else:
            priv_badge = tr('N/D')
        self.print_kv(tr('Stato Privacy / VPN / Proxy'), priv_badge)
        path_mtu = full_data.get("ixp", {}).get("path_mtu")
        self.print_kv(tr('Path MTU Misurato (DF)'), tr('N/D') if path_mtu is None else f"{path_mtu} bytes")
        print()

        # ==========================================
        # 4. ARCHITETTURA NAT & FIREWALL (STUN RFC 5389)
        # ==========================================
        self.print_section_header(tr('4. Analisi NAT & Sicurezza Router (STUN RFC 5389)'), "›")
        nat = wan.get("nat", {})
        self.print_kv(tr('Tipologia NAT Mappata'), report_text(nat.get("nat_type")), highlight=True)
        self.print_kv(tr('Comportamento Mappatura'), report_text(nat.get("mapping_behavior")))
        self.print_kv(tr('Porta Esterna STUN Mappata'), nat.get("mapped_external_port"))
        pm = full_data.get("estimations", {}).get("physical_medium", {})
        pred_med = str(pm.get("predicted_medium", "")).lower()
        conf_val = pm.get("confidence_pct")
        conf_num = float(conf_val) if conf_val is not None else 100.0
        is_ambig = pm.get("ambiguous", False)
        is_mobile_pred = "mobile" in pred_med or "cellular" in pred_med
        is_mobile_confident = is_mobile_pred and conf_num >= 60.0 and not is_ambig
        wan_ip_ok = bool(wan.get("public_ipv4"))
        if nat.get("cgnat_detected"):
            cgnat_badge = tr('{0}RILEVATO (RFC 6598){1}', self.BRIGHT_RED, self.RESET)
        elif is_mobile_confident:
            cgnat_badge = tr('{0}non rilevabile (su rete mobile il CGNAT è probabile){1}', self.YELLOW, self.RESET)
        elif not wan_ip_ok:
            cgnat_badge = tr('{0}non rilevabile (IP pubblico assente){1}', self.YELLOW, self.RESET)
        else:
            cgnat_badge = tr('{0}non rilevabile (nessun indizio di CGNAT: IP pubblico fuori da 100.64.0.0/10){1}', self.BRIGHT_GREEN, self.RESET)
        self.print_kv("Carrier-Grade NAT (CGNAT)", cgnat_badge)
        
        services = wan.get("router_services", {})
        upnp_text = services.get("upnp_status_text") or (tr('ATTIVO') if services.get("upnp_igd_available") else tr('Nessuna risposta (UPnP non rilevato)'))
        upnp_badge = tr('{0}ATTIVO{1}', self.YELLOW, self.RESET) if services.get("upnp_igd_available") else f"{self.DIM}{upnp_text}{self.RESET}"
        self.print_kv(tr('UPnP IGD Router'), upnp_badge)

        pmp_text = services.get("nat_pmp_status_text") or (tr('ATTIVO') if services.get("nat_pmp_available") else tr('Nessuna risposta (NAT-PMP non rilevato)'))
        pmp_badge = tr('{0}ATTIVO{1}', self.YELLOW, self.RESET) if services.get("nat_pmp_available") else f"{self.DIM}{pmp_text}{self.RESET}"
        self.print_kv(tr('NAT-PMP Router'), pmp_badge)
        print()

        # ==========================================
        # 5. PERFORMANCE, BUFFERBLOAT & VELOCITÀ
        # ==========================================
        self.print_section_header(tr('5. Performance, Latenza, Bufferbloat & Banda'), "›")
        targets = perf.get("latency_targets", {})
        
        # Tabella Latenza
        print(f"  {self.BOLD}{tr('Target'):<22} {'Min (ms)':<10} {tr('Mediana'):<10} {'Max (ms)':<10} {'Jitter RFC3550':<16} {tr('Loss'):<8}{self.RESET}")
        print(f"  {self.DIM}{'─' * 74}{self.RESET}")
        for name, t in targets.items():
            if t.get("reachable"):
                print(f"  {self.WHITE}{report_text(name):<22}{self.RESET} {t.get('min_ms', 0):<10.2f} {t.get('median_ms', 0):<10.2f} {t.get('max_ms', 0):<10.2f} {t.get('jitter_ms', 0):<16.2f} {t.get('packet_loss_pct', 0)}%")
            else:
                print(tr('  {0}{1:<22} Non raggiungibile / Filtrato ICMP{2}', self.DIM, report_text(name), self.RESET))
        print()

        # Bufferbloat Bidirezionale
        bb = perf.get("bufferbloat", {})
        grade_colors = {
            "A+": self.BRIGHT_GREEN, "A": self.BRIGHT_GREEN,
            "B": self.GREEN, "C": self.YELLOW,
            "D": self.BRIGHT_RED, "F": self.RED
        }
        g_col = grade_colors.get(bb.get("grade", "C"), self.WHITE)
        grade_val = bb.get('grade')
        max_delta = bb.get('max_delta_ms')
        if grade_val is None:
            self.print_kv(tr('Valutazione Bufferbloat'), tr('N/D'))
        else:
            delta_str = f" (Max Delta: +{max_delta} ms)" if max_delta is not None else ""
            self.print_kv(tr('Valutazione Bufferbloat'), tr('{0}{1}Grado {2}{3}{4}', g_col, self.BOLD, grade_val, self.RESET, delta_str))
        self.print_kv(tr('Latenza a Riposo (Idle)'), tr('N/D') if bb.get("idle_latency_ms") is None else f"{bb.get('idle_latency_ms')} ms")

        dl_loaded = bb.get("download_loaded_ms")
        dl_delta = bb.get("download_delta_ms")
        if dl_loaded is None:
            dl_str = tr('N/D')
        else:
            dl_delta_str = f" (+{dl_delta} ms)" if dl_delta is not None else ""
            dl_str = f"{dl_loaded} ms{dl_delta_str}"
        self.print_kv(tr('Latenza Sotto Carico Download'), dl_str)

        ul_loaded = bb.get("upload_loaded_ms")
        ul_delta = bb.get("upload_delta_ms")
        if ul_loaded is None:
            ul_str = tr('N/D')
        else:
            ul_delta_str = f" (+{ul_delta} ms)" if ul_delta is not None else ""
            ul_str = f"{ul_loaded} ms{ul_delta_str}"
        self.print_kv(tr('Latenza Sotto Carico Upload'), ul_str)
        self.print_kv(tr('Diagnosi Coda Router'), report_text(bb.get("description")) or tr('N/D'))

        # Velocità e Throughput Streaming Continuo
        speed = perf.get("speed", {})
        dl_dict = speed.get("download") or {}
        ul_dict = speed.get("upload") or {}

        # Download
        dl_mbps = speed.get("download_mbps")
        dl_valid = dl_dict.get("valid", dl_mbps is not None)
        dl_bytes = speed.get("bytes_downloaded", 0) / (1024 * 1024)
        if dl_valid and dl_mbps is not None:
            dl_peak = speed.get("download_peak_mbps") or dl_mbps
            dl_stab = speed.get("download_stability_pct")
            stab_str = tr(' [Stabilità: {0}%]', dl_stab) if dl_stab is not None else ""
            self.print_kv(tr('Download (Sostenuto / Regime)'), f"{self.BOLD}{dl_mbps}{self.RESET}", tr('Mbps  (Picco: {0} Mbps{1})', dl_peak, stab_str), highlight=True)
        else:
            dl_reason = report_text(dl_dict.get("invalid_reason") or speed.get("invalid_reason")) or tr('misura non valida o fallita')
            self.print_kv(tr('Download (Sostenuto / Regime)'), tr('{0}N/D{1} ({2})', self.YELLOW, self.RESET, dl_reason))

        # Upload
        ul_mbps = speed.get("upload_mbps")
        ul_valid = ul_dict.get("valid", ul_mbps is not None)
        ul_bytes = speed.get("bytes_uploaded", 0) / (1024 * 1024)
        if ul_valid and ul_mbps is not None:
            ul_peak = speed.get("upload_peak_mbps") or ul_mbps
            ul_stab = speed.get("upload_stability_pct")
            ul_stab_str = tr(' [Stabilità: {0}%]', ul_stab) if ul_stab is not None else ""
            self.print_kv(tr('Upload (Sostenuto / Regime)'), f"{self.BOLD}{ul_mbps}{self.RESET}", tr('Mbps  (Picco: {0} Mbps{1})', ul_peak, ul_stab_str), highlight=True)
        else:
            ul_reason = report_text(ul_dict.get("invalid_reason") or speed.get("invalid_reason")) or tr('misura non valida o fallita')
            self.print_kv(tr('Upload (Sostenuto / Regime)'), tr('{0}N/D{1} ({2})', self.YELLOW, self.RESET, ul_reason))

        tot_mb = speed.get("bytes_transferred", 0) / (1024 * 1024)
        dur = speed.get("test_duration_s", 0)
        if tot_mb > 0 or dur > 0:
            self.print_kv(tr('Traffico e Durata Speedtest'), tr('{0:.1f} MB trasferiti (DL: {1:.1f} MB, UL: {2:.1f} MB) in {3}s', tot_mb, dl_bytes, ul_bytes, dur))

        # Riepilogo errori speedtest se presenti
        speed_errors = speed.get("errors") or []
        if (not dl_valid or not ul_valid) and speed_errors:
            err_summaries = []
            for err in speed_errors[:3]:
                phase = err.get("direction") or err.get("phase") or "stream"
                status = err.get("status")
                msg = err.get("error") or err.get("reason") or "errore"
                if status:
                    err_summaries.append(f"{phase} HTTP {status} ({msg})")
                else:
                    err_summaries.append(f"{phase}: {msg}")
            if len(speed_errors) > 3:
                err_summaries.append(tr('...ed altri {0} errori', len(speed_errors) - 3))
            self.print_kv(tr('Errori Speedtest Rilevati'), f"{self.RED}{'; '.join(err_summaries)}{self.RESET}")

        if speed.get("tool_ceiling_mbps") is not None:
            ceil_mbps = speed["tool_ceiling_mbps"]
            ceil_warn = tr(' {0}[WARN] (>50% ceiling interprete){1}', self.YELLOW, self.RESET) if speed.get("ceiling_warning") else ""
            self.print_kv(tr('Calibrazione Limite Tool (Loopback)'), f"{ceil_mbps} Mbps{ceil_warn}")
        if speed.get("servers_used"):
            agree_str = tr(' (concordanti in download)') if speed.get("endpoints_agreement") is True else (tr(' (discordanti in download)') if speed.get("endpoints_agreement") is False else "")
            self.print_kv(tr('Server Speedtest Utilizzati'), f"{', '.join(speed['servers_used'])}{agree_str}")
        if speed.get("other_process_bytes") is not None:
            other_kb = speed["other_process_bytes"] / 1024
            other_pct = speed.get("other_process_pct", 0.0)
            self.print_kv(tr('Traffico Altri Processi (psutil)'), tr('{0:.1f} KB stimati ({1}% del traffico su interfaccia)', other_kb, other_pct))
        print()

        # ==========================================
        # 6. STIME AVANZATE, MODELLI FISICI & ITU-T G.107
        # ==========================================
        self.print_section_header(tr('6. Modelli Matematici, Stime Fisiche & Score Qualità'), "›")
        
        # Mezzo Fisico Ultimo Miglio
        med = est.get("physical_medium", {})
        display_med = report_text(med.get("verdict_label") or med.get("predicted_medium")) or tr('N/D')
        self.print_kv(tr('Mezzo Fisico Ultimo Miglio'), f"{self.BOLD}{display_med}{self.RESET}", highlight=True)
        print(f"  {self.DIM}{tr(WIFI_CLASSIFICATION_NOTE)}{self.RESET}")
        conf = med.get("confidence_pct")
        self.print_kv(tr('Indice di Confidenza Modello'), tr('N/D') if conf is None else f"{conf}%")
        alts = med.get("alternatives", [])
        if alts:
            alt_strs = [f"{report_text(a.get('medium'))} ({a.get('score')} pt, {a.get('confidence_share_pct')}%)" for a in alts]
            self.print_kv(tr('Ipotesi Alternative'), ", ".join(alt_strs))
        unassigned = med.get("unassigned_pct")
        if unassigned is not None:
            self.print_kv(tr('Non Attribuito'), f"{unassigned}%")
        mq = med.get("measurement_quality") or est.get("measurement_quality") or {}
        if mq.get("noisy"):
            print(tr('  {0}[WARN]  Misura disturbata: possibile traffico concorrente sulla linea (streaming, backup). Ripetere a linea libera per una stima più affidabile.{1}', self.YELLOW, self.RESET))
        bng = med.get("bng_hop", {})
        if bng and bng.get("ip"):
            cgnat_tag = " [CGNAT RFC 6598]" if bng.get("cgnat_hop") else ""
            bng_details = tr('{0}{1}  [Min RTT: {2} ms, Mediana: {3} ms, Jitter IPDV: {4} ms', bng.get('ip'), cgnat_tag, bng.get('min_ms'), bng.get('median_ms'), bng.get('jitter_ms'))
            if bng.get("tail_variance_ms"):
                bng_details += tr(', Coda p95: +{0} ms', bng.get('tail_variance_ms'))
            bng_details += "]"
            self.print_kv(tr('Primo salto pubblico responsivo'), bng_details)
        for r in med.get("rationale", []):
            print(f"    {self.DIM}↳ {report_text(r)}{self.RESET}")
        print()

        access_summary = [access_line(line) for line in (est.get("access_performance") or {}).get("summary") or []]
        if access_summary:
            self.print_section_header(tr('Condizioni di accesso e prestazioni'))
            for line in access_summary:
                print(f"  {line}")
            print()

        # Profilo Latenza Salto per Salto (Access Profile - Non calibrato)
        ixp = full_data.get("ixp", {})
        acc_prof = ixp.get("access_profile") or {}
        prof_hops = acc_prof.get("hops") or []
        if prof_hops:
            print(tr('  {0}Profilo Latenza Salto per Salto (Access Profile - Non calibrato):{1}', self.BOLD, self.RESET))
            print(f"  {'Hop':<4} {tr('Indirizzo IP'):<18} {'Min RTT':<11} {tr('Mediana'):<11} {'Delta Floor':<14} {'Ruolo / Note'}")
            print(f"  {'-'*75}")
            for ph in prof_hops[:10]:
                h_num = ph.get("hop")
                h_ip = ph.get("ip") or "*"
                if h_ip == "*" or ph.get("min_ms") is None:
                    h_ip = "*"
                    h_min = tr('N/D')
                    h_med = tr('N/D')
                    h_inc = tr('N/D')
                    h_role = report_text(ph.get("role"))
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
                print(f"  {h_num:<4} {h_ip:<18} {h_min:<11} {h_med:<11} {h_inc:<14} {h_role}")
            print()

        # Routing Ottico & Internet eXchange
        opt = est.get("optical_routing", {})
        ixp = full_data.get("ixp", {})
        ixp_name = opt.get("nearest_ixp_name") or tr('N/D')
        is_unidentified = "non identificato" in str(ixp_name).lower() or ixp_name in ("N/D", "N/A")
        self.print_kv(tr('Internet eXchange / Hub Peering'), f"{self.BOLD}{report_text(ixp_name)}{self.RESET}", highlight=True)
        if not is_unidentified and opt.get("ixp_facility"):
            self.print_kv(tr('Struttura / Campus IXP'), opt.get("ixp_facility"))
        peering_type_val = opt.get("peering_type") if not is_unidentified else None
        self.print_kv(tr('Tipologia Interconnessione'), report_text(peering_type_val) or tr('N/D'))
        det_method_val = tr('{0} (Confidenza: {1})', report_text(ixp.get('detection_method')), report_text(ixp.get('confidence'))) if (not is_unidentified and report_text(ixp.get("detection_method"))) else tr('N/D')
        self.print_kv(tr('Metodo di Identificazione'), det_method_val)
        if ixp.get("anycast_colo"):
            self.print_kv(tr('PoP Anycast Rilevato (Cloudflare)'), f"{ixp.get('anycast_colo')} ({opt.get('ixp_city', '')})")
        if not is_unidentified and ixp.get("matched_hop_ip"):
            hop_str = f"{ixp.get('matched_hop_ip')}"
            if ixp.get("matched_subnet"):
                hop_str += f" (Subnet: {ixp.get('matched_subnet')})"
            self.print_kv(tr('Interfaccia Peering / Egress (Hop IP)'), hop_str)
        if opt.get("calculation_basis"):
            self.print_kv(tr('Base di Calcolo Efficienza'), report_text(opt.get("calculation_basis")))
        _nd = lambda v, u="": tr('N/D') if v is None else f"{v}{u}"
        dist_km = opt.get("straight_line_distance_km")
        target_city = tr(' verso {0}', opt.get('ixp_city')) if opt.get('ixp_city') else ""
        self.print_kv(tr('Distanza Geodetica Ortodromica'), tr('N/D') if dist_km is None else f"~{dist_km} km{target_city}")
        fiber_km = opt.get("estimated_fiber_path_km")
        self.print_kv(tr('Tratta Fibra Ottica Stimata'), tr('N/D') if fiber_km is None else tr('~{0} km (con detour infrastrutturale)', fiber_km))
        min_opt_rtt = opt.get("theoretical_optical_min_rtt_ms")
        self.print_kv(tr('Latenza Luce in Fibra (Minimo Fisico)'), tr('N/D') if min_opt_rtt is None else tr('{0} ms (RTT Misurato: {1})', min_opt_rtt, _nd(opt.get('measured_rtt_ms'), ' ms')))
        if opt.get("routing_efficiency_pct") is None:
            reason = report_text(opt.get("not_applicable_reason")) or tr('dati insufficienti')
            self.print_kv(tr('Indice di Efficienza di Routing'), tr('N/D ({0})', reason))
        else:
            self.print_kv(tr('Indice di Efficienza di Routing'), f"{opt.get('routing_efficiency_pct')}% ({report_text(opt.get('detour_rating'))})")
        self.print_kv(tr('Ritardo di Accodamento & Switch'), _nd(opt.get('switching_and_queuing_delay_ms'), ' ms'))

        # Facility Datacenter & Mappa Infrastrutturale
        fac = ixp.get("datacenter_facility") or opt.get("datacenter_facility")
        if fac:
            self.print_kv(tr('Datacenter Campus Fisico'), f"{fac.get('facility_name')} ({fac.get('address')})")
            if fac.get("operator"):
                self.print_kv(tr('Operatore / Consorzio Campus'), fac.get("operator"))

        topo_flow = ixp.get("topological_flow")
        if topo_flow and topo_flow.get("breadcrumb"):
            print(tr('  {0}Mappa Infrastrutturale del Traffico:{1}', self.BOLD, self.RESET))
            print(f"  {self.BRIGHT_CYAN}{topo_flow.get('breadcrumb')}{self.RESET}")

        mt_analysis = ixp.get("multi_target_analysis") or {}
        targets_dict = mt_analysis.get("targets") or {}
        if targets_dict:
            print(tr('  {0}Divergenza Multi-Target (Exit PoPs & Carriers):{1}', self.BOLD, self.RESET))
            for tk, tv in targets_dict.items():
                t_lbl = tv.get("label") or tk.replace("_", " ").title()
                t_rtt = f"{tv.get('min_rtt_ms'):.1f} ms" if tv.get("min_rtt_ms") is not None else "*"
                print(f"    • {t_lbl:<20} -> {tv.get('target_ip'):<15} {t_rtt:<10} [{tv.get('exit_pop')}] {tv.get('handoff_carrier')}")
        print()

        for line, style in format_presence_rows(full_data.get("wan") or {}, ixp):
            if style == "bold_yellow":
                self.print_section_header(line)
            else:
                print(f"  {line}")
        print()

        # BDP & Buffer TCP
        bdp = est.get("bandwidth_delay_product", {})
        if bdp.get("bdp_bytes") is None:
            bdp_desc = bdp.get("description") or tr('misura non valida')
            self.print_kv("Bandwidth-Delay Product (BDP)", tr('N/D ({0})', bdp_desc))
            self.print_kv(tr('Finestra TCP Consigliata (Socket Buffer)'), tr('N/D'))
        else:
            self.print_kv("Bandwidth-Delay Product (BDP)", f"{bdp.get('bdp_kb')} KB ({bdp.get('bdp_bytes')} bytes)")
            self.print_kv(tr('Finestra TCP Consigliata (Socket Buffer)'), f"{bdp.get('recommended_tcp_window_kb')} KB")
        print()

        # MOS ITU-T G.107
        mos = est.get("voice_quality_mos", {})
        mos_val = mos.get("mos_score")
        if mos_val is None:
            self.print_kv(tr('Score Vocale ITU-T G.107 (MOS)'), tr('N/D ({0})', report_text(mos.get('quality_rating')) or tr('Dati insufficienti')))
            self.print_kv(tr('Fattore di Trasmissione (R-Factor)'), tr('N/D'))
        else:
            mos_color = self.BRIGHT_GREEN if mos_val >= 4.0 else (self.YELLOW if mos_val >= 3.5 else self.RED)
            self.print_kv(tr('Score Vocale ITU-T G.107 (MOS)'), f"{mos_color}{self.BOLD}{mos_val} / 4.5{self.RESET} ({report_text(mos.get('quality_rating'))})")
            self.print_kv(tr('Fattore di Trasmissione (R-Factor)'), f"{mos.get('r_factor')} / 100")
        print()

        # Rating Applicativo
        apps = est.get("application_suitability", {})
        print(tr('  {0}Valutazione Idoneità Applicativa Real-Time:{1}', self.BOLD, self.RESET))
        for app_key, app_name in [
            ("competitive_gaming", tr('Gaming Competitivo / Esport')),
            ("video_streaming", tr('Streaming Video 4K HDR & 8K')),
            ("video_conferencing", tr('Smart Working & Zoom/Teams')),
            ("cloud_gaming", "Cloud Gaming (GeForce NOW/Parsec)")
        ]:
            info = apps.get(app_key, {})
            status = report_text(info.get("status", "N/A"))
            score = info.get("score")
            if score is None:
                col = self.DIM
                score_str = tr('N/D')
            else:
                col = self.BRIGHT_GREEN if score >= 80 else (self.YELLOW if score >= 60 else self.RED)
                score_str = f"{score}/100"
            print(f"    • {self.WHITE}{app_name:<34}{self.RESET}: {col}{self.BOLD}{status:<12}{self.RESET} ({score_str}) - {self.DIM}{report_text(info.get('desc')) or tr('N/D')}{self.RESET}")

        print(f"\n{self.DIM}{'─' * 78}{self.RESET}\n")

        # Dispositivi rilevati
        perm_warn = report_text(lan.get("permissions_warning"))
        if perm_warn:
            print(f"  {self.YELLOW}[WARN]  {perm_warn}{self.RESET}\n")

        this_dev = lan.get("this_device")
        if this_dev:
            print(tr('  {0}Questo Dispositivo (Host Locale):{1}', self.BOLD, self.RESET))
            h_name = f" ({this_dev['hostname']})" if this_dev.get("hostname") else ""
            print(f"    • {self.BRIGHT_GREEN}{this_dev.get('ip', tr('N/D')):<15}{self.RESET}  {self.WHITE}{this_dev.get('mac', tr('N/D')):<17}{self.RESET}  {self.DIM}{report_text(this_dev.get('vendor', tr('N/D')))}{self.RESET}{h_name}  [{this_dev.get('type', 'LAN')}]")
            print()

        devices = lan.get("lan_devices") or lan.get("arp_table", [])
        if devices:
            print(tr('  {0}Dispositivi Rilevati nella LAN ({1} host):{2}', self.BOLD, len(devices), self.RESET))
            for d in devices[:15]:
                h_name = f" ({d['hostname']})" if (d.get("hostname") and d["hostname"] != "N/D") else ""
                src = f" [{d.get('how_found')}]" if d.get("how_found") else ""
                mac_val = report_text(d.get("mac")) or tr('N/D')
                vendor_val = report_text(d.get("vendor")) or tr('N/D')
                v6_extra = ""
                if d.get("ipv6_addresses"):
                    v6_extra = f"  {self.DIM}(+{len(d['ipv6_addresses'])} IPv6: {d['ipv6_addresses'][0]}){self.RESET}"
                print(f"    • {self.CYAN}{d['ip']:<15}{self.RESET}  {self.WHITE}{mac_val:<17}{self.RESET}  {self.DIM}{vendor_val}{self.RESET}{h_name}{v6_extra}{self.DIM}{src}{self.RESET}")
            if len(devices) > 15:
                print(tr('    {0}... e altri {1} host rilevati.{2}', self.DIM, len(devices) - 15, self.RESET))
            print()
