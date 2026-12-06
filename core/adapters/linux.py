"""
Adapter Linux per NetProbe.
Estrae parametri di rete, interfacce, Wi-Fi, routing, DHCP e vicinato tramite comandi nativi Linux (ip, /proc, resolv.conf).
"""

import os
import re
import shutil
from typing import Dict, List, Any, Optional, Tuple

from core.adapters.base import OSAdapter
from core.oui_data import lookup_vendor, is_placeholder_mac
from core.platform_info import run_cmd


def normalize_mac(raw: Optional[str]) -> Optional[str]:
    """Normalizza un MAC address in formato canonico lowercase xx:xx:xx:xx:xx:xx."""
    if not raw:
        return None
    cleaned = raw.strip().replace("-", ":").replace(".", ":").lower()
    parts = cleaned.split(":")
    if len(parts) == 6:
        try:
            return ":".join(f"{int(p, 16):02x}" for p in parts)
        except ValueError:
            return None
    return None


class LinuxAdapter(OSAdapter):
    def get_hardware_ports(self) -> Dict[str, str]:
        ports = {}
        # Leggi /sys/class/net
        if os.path.exists("/sys/class/net"):
            for dev in os.listdir("/sys/class/net"):
                if dev == "lo":
                    continue
                # Rilevamento wireless: sysfs wireless, sysfs phy80211, oppure DEVTYPE=wlan in uevent
                is_wireless = os.path.exists(f"/sys/class/net/{dev}/wireless") or os.path.exists(f"/sys/class/net/{dev}/phy80211")
                if not is_wireless:
                    uevent_path = f"/sys/class/net/{dev}/uevent"
                    if os.path.exists(uevent_path):
                        try:
                            with open(uevent_path, "r") as f:
                                if "DEVTYPE=wlan" in f.read():
                                    is_wireless = True
                        except Exception:
                            pass
                if not is_wireless and dev.startswith("wl"):
                    is_wireless = True
                ports[dev] = "Wireless" if is_wireless else "Ethernet"
        return ports

    def get_wifi_device_name(self) -> Optional[str]:
        """Restituisce il nome dell'interfaccia Wi-Fi attiva o installata nel sistema (es. wlan0, wlp3s0)."""
        ports = self.get_hardware_ports()
        
        # 1. Se il default gateway usa una porta wireless, prioritizzala
        code, out, _ = run_cmd(["ip", "route", "show", "default"], timeout=2.0)
        if code == 0 and out:
            parts = out.split()
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    gw_dev = parts[idx + 1]
                    if ports.get(gw_dev) == "Wireless":
                        return gw_dev

        # 2. Prima interfaccia marcata come Wireless
        for dev, ptype in ports.items():
            if ptype == "Wireless":
                return dev

        # 3. Interroga iw dev
        code_iw, out_iw, _ = run_cmd(["iw", "dev"], timeout=2.0)
        if code_iw == 0 and out_iw:
            m = re.search(r"Interface\s+([a-zA-Z0-9_\-\.]+)", out_iw)
            if m:
                return m.group(1)

        # 4. Fallback scansione /sys/class/net
        if os.path.exists("/sys/class/net"):
            for dev in sorted(os.listdir("/sys/class/net")):
                if dev.startswith("wl"):
                    return dev

        return None

    def get_cellular_details(self, iface_name: str) -> Dict[str, Any]:
        """Read cached extended radio measurements for the modem carrying this route."""
        if not iface_name or not shutil.which("mmcli"):
            return {}
        code, output, _ = run_cmd(["mmcli", "--list-modems", "-K"], timeout=1.0)
        if code != 0:
            return {}
        for modem in re.findall(r"/org/freedesktop/ModemManager1/Modem/(\d+)", output):
            command = ["mmcli", "-m", modem, "-K"]
            code, details, _ = run_cmd(command, timeout=1.0)
            if code != 0:
                continue
            ports = re.findall(r"^modem\.generic\.ports\.value\[\d+\]\s*:\s*(\S+) \(net\)\s*$",
                               details, flags=re.M)
            if iface_name not in ports:
                continue
            result = {"interface": iface_name, "source": "modemmanager"}
            code, signal, _ = run_cmd([*command, "--signal-get"], timeout=1.0)
            if code != 0:
                return result
            measurements = {"5g": {}, "lte": {}}
            keys = {"rsrp": "rsrp_dbm", "rsrq": "rsrq_db", "snr": "snr_db"}
            for technology, metric, value in re.findall(
                r"^modem\.signal\.(5g|lte)\.(rsrp|rsrq|snr)\s*:\s*(-?\d+(?:\.\d+)?)",
                signal, flags=re.M
            ):
                measurements[technology][keys[metric]] = float(value)
            # Keep each observation with its radio technology, preferring measured RSRP.
            for technology, values in measurements.items():
                if "rsrp_dbm" in values:
                    return {**result, "technology": technology.upper(), **values}
            for technology, values in measurements.items():
                if values:
                    return {**result, "technology": technology.upper(), **values}
            return result
        return {}

    def get_interface_mac(self, iface_name: str) -> Optional[str]:
        if not iface_name:
            return None
        # /sys/class/net/<iface>/address
        sys_path = f"/sys/class/net/{iface_name}/address"
        if os.path.exists(sys_path):
            try:
                with open(sys_path, "r") as f:
                    raw = f.read().strip().lower()
                    norm = ":".join(f"{int(b, 16):02x}" for b in raw.split(":"))
                    if not is_placeholder_mac(norm):
                        return norm
            except Exception:
                pass
        return None

    def get_gateway_mac(self, gateway_ip: str, interface: Optional[str] = None) -> Optional[str]:
        if not gateway_ip:
            return None
        # 1. /proc/net/arp
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 4 and parts[0] == gateway_ip:
                            norm = parts[3].lower()
                            if not is_placeholder_mac(norm):
                                return norm
            except Exception:
                pass
        # 2. ip neigh show
        code, out, _ = run_cmd(["ip", "neigh", "show", gateway_ip], timeout=2.0)
        if code == 0 and out:
            m = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", out)
            if m:
                norm = m.group(1).lower()
                if not is_placeholder_mac(norm):
                    return norm
        return None

    def get_default_gateway(self) -> Dict[str, Any]:
        result = {
            "ipv4": None,
            "interface": None,
            "mac": None,
            "vendor": "Sconosciuto",
            "flags": None,
            "mtu": None
        }
        code, out, _ = run_cmd(["ip", "route", "show", "default"], timeout=2.0)
        if code == 0 and out:
            # default via 192.168.1.1 dev eth0 proto dhcp metric 100
            parts = out.split()
            if "via" in parts:
                idx = parts.index("via")
                if idx + 1 < len(parts):
                    result["ipv4"] = parts[idx + 1]
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    result["interface"] = parts[idx + 1]

        if result["ipv4"]:
            gw_mac = self.get_gateway_mac(result["ipv4"], result["interface"])
            if gw_mac and not is_placeholder_mac(gw_mac):
                result["mac"] = gw_mac
                result["vendor"] = lookup_vendor(gw_mac)
        return result

    def get_network_interfaces(self) -> Dict[str, Dict[str, Any]]:
        interfaces = {}
        hw_ports = self.get_hardware_ports()
        code, out, _ = run_cmd(["ip", "addr"], timeout=3.0)
        if code != 0 or not out:
            return interfaces

        current_name = None
        for line in out.splitlines():
            # 2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 ...
            m_header = re.match(r"^\d+:\s+([a-zA-Z0-9_\-\.]+):?\s+<([^>]+)>\s+mtu\s+(\d+)", line)
            if m_header:
                current_name = m_header.group(1).rstrip(":")
                flags_str = m_header.group(2)
                mtu_val = int(m_header.group(3))
                if "LOOPBACK" in flags_str or "lo" in current_name:
                    iface_type = "Loopback"
                elif hw_ports.get(current_name) == "Wireless" or "wl" in current_name:
                    iface_type = "Wi-Fi"
                else:
                    iface_type = "Ethernet"

                interfaces[current_name] = {
                    "name": current_name,
                    "is_up": "UP" in flags_str,
                    "is_running": "LOWER_UP" in flags_str or "UP" in flags_str,
                    "is_loopback": "LOOPBACK" in flags_str,
                    "flags": flags_str,
                    "mtu": mtu_val,
                    "mac": None,
                    "vendor": "Sconosciuto",
                    "ipv4": None,
                    "netmask": None,
                    "broadcast": None,
                    "ipv6_list": [],
                    "media": None,
                    "status": "active" if "UP" in flags_str else "inactive",
                    "type": iface_type
                }
                continue

            if not current_name or current_name not in interfaces:
                continue

            iface = interfaces[current_name]
            stripped = line.strip()

            m_mac = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", stripped)
            if m_mac:
                mac = m_mac.group(1).lower()
                if not is_placeholder_mac(mac):
                    iface["mac"] = mac
                    iface["vendor"] = lookup_vendor(mac)

            m_ip = re.search(r"inet\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d+)", stripped)
            if m_ip:
                iface["ipv4"] = m_ip.group(1)
                bits = int(m_ip.group(2))
                val = (0xffffffff << (32 - bits)) & 0xffffffff
                dotted = ".".join(str((val >> (8 * i)) & 0xff) for i in reversed(range(4)))
                iface["netmask"] = f"{dotted} (/{bits})"

            m_bcast = re.search(r"brd\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", stripped)
            if m_bcast:
                iface["broadcast"] = m_bcast.group(1)

            m_ip6 = re.search(r"inet6\s+([0-9a-fA-F:]+)/(\d+)", stripped)
            if m_ip6:
                addr = m_ip6.group(1)
                prefix = int(m_ip6.group(2))
                iface["ipv6_list"].append({
                    "address": addr,
                    "prefix": prefix,
                    "type": "Link-Local" if addr.lower().startswith("fe80") else "Global Unicast"
                })

        return interfaces

    def _get_wifi_noise(self, target_name: str, freq_mhz: Optional[float] = None) -> Tuple[Optional[float], Optional[str]]:
        """
        Recupera il livello di rumore (noise floor in dBm) reale per l'interfaccia Wi-Fi su Linux.
        Non inventa mai misurazioni artificiali (-90 dBm hardcoded).
        Fonti interrogate in ordine di preferenza:
        1. iw dev <iface> survey dump (rumore per la frequenza in uso o marcata [in use])
        2. iwconfig <iface> ("Noise level=<n> dBm")
        3. /proc/net/wireless colonna noise (accettata solo se nel range fisico plausibile [-120, -20] dBm,
           ignorando valori sentinella come -256 o 0).
        Ritorna una tupla (noise_dbm, source_id) oppure (None, None).
        """
        # 1. iw dev <target_name> survey dump
        try:
            code_surv, out_surv, _ = run_cmd(["iw", "dev", target_name, "survey", "dump"], timeout=2.0)
            if code_surv == 0 and out_surv:
                blocks = re.split(r"(?=Survey data for\s+)", out_surv)
                target_freq_int = int(round(freq_mhz)) if freq_mhz else None
                fallback_noise = None

                for b in blocks:
                    if not b.strip():
                        continue
                    m_noise = re.search(r"noise:\s*(-?\d+)\s*dBm", b, re.IGNORECASE)
                    if not m_noise:
                        continue
                    try:
                        n_val = float(m_noise.group(1))
                    except ValueError:
                        continue
                    if not (-120.0 <= n_val <= -20.0):
                        continue

                    # Priorità 1: blocco contrassegnato con [in use]
                    if "[in use]" in b:
                        return n_val, "os:iw_survey"

                    # Priorità 2: frequenza corrispondente a quella connessa
                    m_f = re.search(r"frequency:\s*(\d+)", b)
                    if m_f and target_freq_int and int(m_f.group(1)) == target_freq_int:
                        return n_val, "os:iw_survey"

                    if fallback_noise is None:
                        fallback_noise = n_val

                # Se unico blocco o se non abbiamo frequenza target per disambiguare
                if fallback_noise is not None and (len([b for b in blocks if b.strip()]) == 1 or target_freq_int is None):
                    return fallback_noise, "os:iw_survey"
        except Exception:
            pass

        # 2. iwconfig <target_name>
        try:
            code_iwc, out_iwc, _ = run_cmd(["iwconfig", target_name], timeout=1.5)
            if code_iwc != 0 or not out_iwc:
                code_iwc, out_iwc, _ = run_cmd(["iwconfig"], timeout=1.5)
            if code_iwc == 0 and out_iwc:
                m_noise = re.search(r"Noise level[=:]\s*(-?\d+)\s*dBm", out_iwc, re.IGNORECASE)
                if m_noise:
                    try:
                        n_val = float(m_noise.group(1))
                        if -120.0 <= n_val <= -20.0:
                            return n_val, "os:iwconfig"
                    except ValueError:
                        pass
        except Exception:
            pass

        # 3. /proc/net/wireless
        try:
            if os.path.exists("/proc/net/wireless"):
                with open("/proc/net/wireless", "r", encoding="utf-8") as f:
                    for line in f:
                        line_str = line.strip()
                        m_proc = re.search(r"^\s*" + re.escape(target_name) + r":\s*(.+)$", line_str)
                        if m_proc:
                            parts = m_proc.group(1).split()
                            # Colonne: status, Quality link, level, noise
                            if len(parts) >= 4:
                                raw_noise = parts[3].rstrip(".")
                                try:
                                    n_val = float(raw_noise)
                                    if -120.0 <= n_val <= -20.0 and n_val != 0.0:
                                        return n_val, "os:proc_net_wireless"
                                except ValueError:
                                    pass
        except Exception:
            pass

        return None, None

    def get_wifi_details(self, iface_name: Optional[str] = None, iface_type: Optional[str] = None) -> Dict[str, Any]:
        """
        Estrae parametri radio e metriche di connessione Wi-Fi su Linux.
        Utilizza iw dev link & info (nl80211 nativo veloce), integrato con nmcli dev wifi
        e fallback su /proc/net/wireless e iwconfig.
        """
        target_name = iface_name or self.get_wifi_device_name() or "wlan0"
        wifi_result = {
            "supported": False,
            "connected": False,
            "interface": target_name,
            "ssid": None,
            "bssid": None,
            "bssid_vendor": "Produttore non catalogato",
            "rssi_dbm": None,
            "noise_dbm": None,
            "snr_db": None,
            "signal_quality_pct": None,
            "channel": None,
            "frequency_ghz": None,
            "wifi_generation": None,
            "phy_mode": None,
            "tx_rate_mbps": None,
            "rx_rate_mbps": None,
            "mcs_index": None,
            "security": None,
            "ssid_hidden_by_os": False
        }
        field_sources: Dict[str, str] = {}

        # Se l'interfaccia attiva è chiaramente Ethernet, ritorna subito disconnesso
        if iface_type == "Ethernet":
            wifi_result["_field_sources"] = field_sources
            return wifi_result

        # Verifica supporto Wi-Fi tramite hardware ports o sysfs
        ports = self.get_hardware_ports()
        has_wireless = any(p == "Wireless" for p in ports.values())
        if not has_wireless and not os.path.exists(f"/sys/class/net/{target_name}/phy80211") and not os.path.exists(f"/sys/class/net/{target_name}/wireless"):
            # Verifica se iw dev trova qualsiasi interfaccia
            code_chk, out_chk, _ = run_cmd(["iw", "dev"], timeout=1.5)
            if code_chk == 0 and "Interface" in out_chk:
                wifi_result["supported"] = True
            else:
                wifi_result["_field_sources"] = field_sources
                return wifi_result
        else:
            wifi_result["supported"] = True

        freq_mhz = None

        # -------------------------------------------------------------
        # 1. Interrogazione primaria via iw dev <target_name> link & info
        # -------------------------------------------------------------
        code_link, out_link, _ = run_cmd(["iw", "dev", target_name, "link"], timeout=2.0)
        if code_link == 0 and out_link and "Not connected" not in out_link:
            wifi_result["connected"] = True

            # BSSID
            m_bssid = re.search(r"Connected to\s+([0-9a-fA-F:]{17})", out_link)
            if m_bssid:
                bssid_norm = normalize_mac(m_bssid.group(1))
                if bssid_norm:
                    wifi_result["bssid"] = bssid_norm
                    wifi_result["bssid_vendor"] = lookup_vendor(bssid_norm)
                    field_sources["bssid"] = "os:iw"

            # SSID
            m_ssid = re.search(r"SSID:\s+(.+)", out_link)
            if m_ssid:
                wifi_result["ssid"] = m_ssid.group(1).strip()
                field_sources["ssid"] = "os:iw"

            # Frequency
            m_freq = re.search(r"freq:\s+([0-9\.]+)", out_link)
            if m_freq:
                try:
                    freq_mhz = float(m_freq.group(1))
                    if freq_mhz < 3000:
                        wifi_result["frequency_ghz"] = "2.4 GHz"
                    elif freq_mhz < 5925:
                        wifi_result["frequency_ghz"] = "5 GHz"
                    else:
                        wifi_result["frequency_ghz"] = "6 GHz (Wi-Fi 6E/7)"
                    field_sources["frequency_ghz"] = "os:iw"
                except ValueError:
                    pass

            # RSSI dBm e qualità segnale
            # iw fornisce l'RSSI autoritativo del collegamento: calcoliamo signal_quality_pct
            # in modo matematicamente coerente tramite la formula unificata clamp(round(2 * (rssi + 100)), 0, 100).
            # Non assegniamo alcun noise floor hardcoded (-90 dBm).
            m_sig = re.search(r"signal:\s*(-?\d+)\s*dBm", out_link)
            if m_sig:
                try:
                    sig_val = int(m_sig.group(1))
                    wifi_result["rssi_dbm"] = sig_val
                    wifi_result["signal_quality_pct"] = max(0, min(100, int(round(2 * (sig_val + 100)))))
                    field_sources["rssi_dbm"] = "os:iw"
                    field_sources["signal_quality_pct"] = "inferred:rssi"
                except ValueError:
                    pass

            # Bitrates
            m_tx = re.search(r"tx bitrate:\s*([0-9\.]+)\s*MBit/s", out_link)
            if m_tx:
                try:
                    wifi_result["tx_rate_mbps"] = float(m_tx.group(1))
                    field_sources["tx_rate_mbps"] = "os:iw"
                except ValueError:
                    pass
            m_rx = re.search(r"rx bitrate:\s*([0-9\.]+)\s*MBit/s", out_link)
            if m_rx:
                try:
                    wifi_result["rx_rate_mbps"] = float(m_rx.group(1))
                    field_sources["rx_rate_mbps"] = "os:iw"
                except ValueError:
                    pass

            # MCS Index (prioritizza tx bitrate se presente)
            m_mcs = re.search(r"tx bitrate:.*?(?:EHT|HE|VHT|HT)-MCS\s*(\d+)", out_link)
            if not m_mcs:
                m_mcs = re.search(r"(?:EHT|HE|VHT|HT)-MCS\s*(\d+)", out_link)
            if m_mcs:
                try:
                    wifi_result["mcs_index"] = int(m_mcs.group(1))
                    field_sources["mcs_index"] = "os:iw"
                except ValueError:
                    pass

            # Wi-Fi Generation & PHY Mode
            if "EHT" in out_link:
                wifi_result["phy_mode"] = "802.11be"
                wifi_result["wifi_generation"] = "Wi-Fi 7 (802.11be)"
                field_sources["phy_mode"] = "os:iw"
                field_sources["wifi_generation"] = "inferred:phy_channel"
            elif "HE" in out_link:
                wifi_result["phy_mode"] = "802.11ax"
                field_sources["phy_mode"] = "os:iw"
                if freq_mhz and freq_mhz >= 5925:
                    wifi_result["wifi_generation"] = "Wi-Fi 6E (802.11ax)"
                else:
                    wifi_result["wifi_generation"] = "Wi-Fi 6 (802.11ax)"
                field_sources["wifi_generation"] = "inferred:phy_channel"
            elif "VHT" in out_link:
                wifi_result["phy_mode"] = "802.11ac"
                wifi_result["wifi_generation"] = "Wi-Fi 5 (802.11ac)"
                field_sources["phy_mode"] = "os:iw"
                field_sources["wifi_generation"] = "inferred:phy_channel"
            elif "HT" in out_link:
                wifi_result["phy_mode"] = "802.11n"
                wifi_result["wifi_generation"] = "Wi-Fi 4 (802.11n)"
                field_sources["phy_mode"] = "os:iw"
                field_sources["wifi_generation"] = "inferred:phy_channel"

            # Canale e info radio aggiuntive via iw dev <target_name> info
            code_info, out_info, _ = run_cmd(["iw", "dev", target_name, "info"], timeout=1.5)
            if code_info == 0 and out_info:
                m_chan = re.search(r"channel\s+(\d+)", out_info)
                if m_chan:
                    try:
                        wifi_result["channel"] = int(m_chan.group(1))
                        field_sources["channel"] = "os:iw"
                    except ValueError:
                        pass
                if not wifi_result["ssid"]:
                    m_ssid_info = re.search(r"ssid\s+(.+)", out_info)
                    if m_ssid_info:
                        wifi_result["ssid"] = m_ssid_info.group(1).strip()
                        field_sources["ssid"] = "os:iw"

        # -------------------------------------------------------------
        # 2. Informazioni complementari via nmcli dev wifi (Security, Signal %)
        # -------------------------------------------------------------
        code_nm, out_nm, _ = run_cmd(
            ["nmcli", "-t", "-m", "tabular", "-f", "active,ssid,bssid,mode,chan,freq,rate,signal,security,device", "dev", "wifi"],
            timeout=2.0
        )
        if code_nm == 0 and out_nm:
            for line in out_nm.splitlines():
                # Gestione colons con escape backslash: BSSID formattati F4\:23\:9C...
                parts = [p.replace(r"\:", ":") for p in re.split(r"(?<!\\):", line)]
                if parts and parts[0].strip().lower() == "yes":
                    # active:yes
                    nm_ssid = parts[1].strip() if len(parts) > 1 else None
                    nm_bssid = parts[2].strip() if len(parts) > 2 else None
                    nm_chan = parts[4].strip() if len(parts) > 4 else None
                    nm_freq_str = parts[5].strip() if len(parts) > 5 else None
                    nm_rate = parts[6].strip() if len(parts) > 6 else None
                    nm_signal = parts[7].strip() if len(parts) > 7 else None
                    nm_security = parts[8].strip() if len(parts) > 8 else None

                    wifi_result["supported"] = True
                    wifi_result["connected"] = True

                    if nm_security and not wifi_result["security"]:
                        wifi_result["security"] = nm_security
                        field_sources["security"] = "os:nmcli"

                    # Se l'RSSI è già stato rilevato in modo autoritativo (es. da iw), non sovrascrivere
                    # signal_quality_pct con la stima di nmcli. Usiamo nmcli solo come fallback quando RSSI
                    # è assente, derivando sia signal_quality_pct che rssi_dbm in modo matematicamente
                    # coerente (single source of truth).
                    if nm_signal and wifi_result["rssi_dbm"] is None:
                        try:
                            sig_pct = max(0, min(100, int(nm_signal)))
                            wifi_result["signal_quality_pct"] = sig_pct
                            wifi_result["rssi_dbm"] = int(round((sig_pct / 2.0) - 100))
                            field_sources["signal_quality_pct"] = "os:nmcli"
                            field_sources["rssi_dbm"] = "os:nmcli"
                        except ValueError:
                            pass

                    if not wifi_result["ssid"] and nm_ssid:
                        wifi_result["ssid"] = nm_ssid
                        field_sources["ssid"] = "os:nmcli"
                    if not wifi_result["bssid"] and nm_bssid:
                        bssid_norm = normalize_mac(nm_bssid)
                        if bssid_norm:
                            wifi_result["bssid"] = bssid_norm
                            wifi_result["bssid_vendor"] = lookup_vendor(bssid_norm)
                            field_sources["bssid"] = "os:nmcli"
                    if not wifi_result["channel"] and nm_chan:
                        try:
                            wifi_result["channel"] = int(nm_chan)
                            field_sources["channel"] = "os:nmcli"
                        except ValueError:
                            pass
                    if not wifi_result["frequency_ghz"] and nm_freq_str:
                        m_f = re.search(r"(\d+)", nm_freq_str)
                        if m_f:
                            try:
                                f_val = float(m_f.group(1))
                                if not freq_mhz:
                                    freq_mhz = f_val
                                if f_val < 3000:
                                    wifi_result["frequency_ghz"] = "2.4 GHz"
                                elif f_val < 5925:
                                    wifi_result["frequency_ghz"] = "5 GHz"
                                else:
                                    wifi_result["frequency_ghz"] = "6 GHz (Wi-Fi 6E/7)"
                                field_sources["frequency_ghz"] = "os:nmcli"
                            except ValueError:
                                pass
                    if not wifi_result["tx_rate_mbps"] and nm_rate:
                        m_r = re.search(r"([0-9\.]+)", nm_rate)
                        if m_r:
                            try:
                                wifi_result["tx_rate_mbps"] = float(m_r.group(1))
                                field_sources["tx_rate_mbps"] = "os:nmcli"
                            except ValueError:
                                pass
                    break

        # -------------------------------------------------------------
        # 3. Fallback su iwconfig se ancora non connesso
        # -------------------------------------------------------------
        if not wifi_result["connected"]:
            code_iwc, out_iwc, _ = run_cmd(["iwconfig", target_name], timeout=1.5)
            if code_iwc != 0 or not out_iwc:
                code_iwc, out_iwc, _ = run_cmd(["iwconfig"], timeout=1.5)
            if code_iwc == 0 and out_iwc and "no wireless extensions" not in out_iwc.lower():
                wifi_result["supported"] = True
                m_essid = re.search(r'ESSID:"([^"]+)"', out_iwc)
                if m_essid and m_essid.group(1) != "off/any":
                    wifi_result["connected"] = True
                    wifi_result["ssid"] = m_essid.group(1)
                    field_sources["ssid"] = "os:iwconfig"
                m_ap = re.search(r"Access Point:\s*([0-9a-fA-F:]{17})", out_iwc)
                if m_ap:
                    b_norm = normalize_mac(m_ap.group(1))
                    if b_norm:
                        wifi_result["bssid"] = b_norm
                        wifi_result["bssid_vendor"] = lookup_vendor(b_norm)
                        field_sources["bssid"] = "os:iwconfig"
                m_sig_iwc = re.search(r"Signal level=(-?\d+)\s*dBm", out_iwc)
                if m_sig_iwc:
                    try:
                        s_val = int(m_sig_iwc.group(1))
                        wifi_result["rssi_dbm"] = s_val
                        wifi_result["signal_quality_pct"] = max(0, min(100, int(round(2 * (s_val + 100)))))
                        field_sources["rssi_dbm"] = "os:iwconfig"
                        field_sources["signal_quality_pct"] = "inferred:rssi"
                    except ValueError:
                        pass
                m_freq_iwc = re.search(r"Frequency:([0-9\.]+)\s*GHz", out_iwc)
                if m_freq_iwc:
                    try:
                        fg = float(m_freq_iwc.group(1))
                        if not freq_mhz:
                            freq_mhz = fg * 1000.0
                        if fg < 3.0:
                            wifi_result["frequency_ghz"] = "2.4 GHz"
                        elif fg < 5.9:
                            wifi_result["frequency_ghz"] = "5 GHz"
                        else:
                            wifi_result["frequency_ghz"] = "6 GHz (Wi-Fi 6E/7)"
                        field_sources["frequency_ghz"] = "os:iwconfig"
                    except ValueError:
                        pass

        # -------------------------------------------------------------
        # 4. Rilevamento rumore reale (Noise Floor) e calcolo SNR
        # -------------------------------------------------------------
        if wifi_result["connected"]:
            n_val, n_src = self._get_wifi_noise(target_name, freq_mhz=freq_mhz)
            if n_val is not None:
                wifi_result["noise_dbm"] = round(n_val, 1)
                field_sources["noise_dbm"] = n_src
                if wifi_result["rssi_dbm"] is not None:
                    wifi_result["snr_db"] = round(wifi_result["rssi_dbm"] - wifi_result["noise_dbm"], 1)
                    field_sources["snr_db"] = "inferred:rf_delta"
            else:
                wifi_result["noise_dbm"] = None
                wifi_result["snr_db"] = None

        # -------------------------------------------------------------
        # 5. Derivazione finale canale & generazione da frequenza se mancanti
        # -------------------------------------------------------------
        if wifi_result["connected"]:
            if wifi_result["channel"] and not wifi_result["frequency_ghz"]:
                ch = wifi_result["channel"]
                if ch <= 14:
                    wifi_result["frequency_ghz"] = "2.4 GHz"
                elif 36 <= ch <= 177:
                    wifi_result["frequency_ghz"] = "5 GHz"
                elif ch >= 180:
                    wifi_result["frequency_ghz"] = "6 GHz (Wi-Fi 6E/7)"
                field_sources["frequency_ghz"] = "inferred:phy_channel"

            if not wifi_result["wifi_generation"] and wifi_result.get("phy_mode"):
                pm = wifi_result["phy_mode"].lower()
                if "802.11be" in pm:
                    wifi_result["wifi_generation"] = "Wi-Fi 7 (802.11be)"
                elif "802.11ax" in pm:
                    if wifi_result.get("frequency_ghz") and "6 GHz" in wifi_result["frequency_ghz"]:
                        wifi_result["wifi_generation"] = "Wi-Fi 6E (802.11ax)"
                    else:
                        wifi_result["wifi_generation"] = "Wi-Fi 6 (802.11ax)"
                elif "802.11ac" in pm:
                    wifi_result["wifi_generation"] = "Wi-Fi 5 (802.11ac)"
                elif "802.11n" in pm:
                    wifi_result["wifi_generation"] = "Wi-Fi 4 (802.11n)"
                elif "802.11g" in pm:
                    wifi_result["wifi_generation"] = "Wi-Fi 3 (802.11g)"
                elif "802.11a" in pm:
                    wifi_result["wifi_generation"] = "Wi-Fi 2 (802.11a)"
                elif "802.11b" in pm:
                    wifi_result["wifi_generation"] = "Wi-Fi 1 (802.11b)"
                field_sources["wifi_generation"] = "inferred:phy_channel"

        wifi_result["_field_sources"] = field_sources
        return wifi_result

    def get_ethernet_details(self, iface_name: Optional[str] = None, iface_type: Optional[str] = None) -> Dict[str, Any]:
        result = {
            "active": False,
            "cable_connected": False,
            "speed_mbps": None,
            "duplex": None,
            "media_description": None,
            "switch_info": None
        }
        # Se l'interfaccia specificata o attiva è Wi-Fi, non è Ethernet
        if iface_type == "Wi-Fi":
            return result

        target_iface = iface_name or self.get_default_gateway().get("interface")
        if not target_iface:
            return result

        result["interface"] = target_iface
        sys_path = f"/sys/class/net/{target_iface}"

        # Carrier / cable connection
        carrier_path = f"{sys_path}/carrier"
        if os.path.exists(carrier_path):
            try:
                with open(carrier_path, "r") as f:
                    c_val = f.read().strip()
                    if c_val == "1":
                        result["active"] = True
                        result["cable_connected"] = True
                        result["carrier"] = True
            except Exception:
                pass

        oper_path = f"{sys_path}/operstate"
        if os.path.exists(oper_path) and not result["active"]:
            try:
                with open(oper_path, "r") as f:
                    if f.read().strip().lower() == "up":
                        result["active"] = True
                        result["cable_connected"] = True
            except Exception:
                pass

        # Speed
        speed_path = f"{sys_path}/speed"
        if os.path.exists(speed_path):
            try:
                with open(speed_path, "r") as f:
                    s_val = int(f.read().strip())
                    if s_val > 0:
                        result["speed_mbps"] = s_val
            except Exception:
                pass

        # Duplex
        duplex_path = f"{sys_path}/duplex"
        if os.path.exists(duplex_path):
            try:
                with open(duplex_path, "r") as f:
                    d_val = f.read().strip().lower()
                    if "full" in d_val:
                        result["duplex"] = "full-duplex"
                    elif "half" in d_val:
                        result["duplex"] = "half-duplex"
                    else:
                        result["duplex"] = d_val
            except Exception:
                pass

        return result

    def get_dhcp_info(self, iface_name: Optional[str] = None) -> Dict[str, Any]:
        return {
            "server_ip": None,
            "lease_time_seconds": None,
            "lease_time_human": None,
            "lease_obtained": None,
            "lease_expires": None,
            "t1_renewal_seconds": None,
            "t2_rebinding_seconds": None,
            "tftp_server": None,
            "bootfile": None,
            "subnet_mask": None,
            "domain_name": None,
            "dns_servers": []
        }

    def get_dns_configuration(self) -> Dict[str, Any]:
        dns_config = {
            "resolvers": [],
            "search_domains": [],
            "domain": None,
            "system_dns_service": "/etc/resolv.conf",
            "is_encrypted": False,
            "encryption_type": None
        }
        if os.path.exists("/etc/resolv.conf"):
            try:
                with open("/etc/resolv.conf", "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("nameserver"):
                            parts = line.split()
                            if len(parts) >= 2 and parts[1] not in dns_config["resolvers"]:
                                dns_config["resolvers"].append(parts[1])
                        elif line.startswith("search"):
                            dns_config["search_domains"].extend(line.split()[1:])
                        elif line.startswith("domain"):
                            parts = line.split()
                            if len(parts) >= 2:
                                dns_config["domain"] = parts[1]
            except Exception:
                pass
        return dns_config

    def get_arp_table(self) -> List[Dict[str, Any]]:
        devices = []
        seen_ips = set()
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 6:
                            ip = parts[0]
                            mac = parts[3].lower()
                            if not is_placeholder_mac(mac) and ip not in seen_ips:
                                seen_ips.add(ip)
                                devices.append({
                                    "ip": ip,
                                    "mac": mac,
                                    "vendor": lookup_vendor(mac),
                                    "hostname": None,
                                    "source": "ARP Cache"
                                })
            except Exception:
                pass
        return devices
