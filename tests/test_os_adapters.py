"""
Test unitari per gli adapter di sistema operativo (MacOSAdapter, LinuxAdapter, WindowsAdapter)
utilizzando i golden fixtures reali e documentati.
"""

import os
import unittest
from unittest.mock import patch, mock_open

from core.adapters.macos import MacOSAdapter
from core.adapters.linux import LinuxAdapter
from core.adapters.windows import WindowsAdapter
from core.oui_data import is_placeholder_mac
from core.provenance import build_field_provenance


class TestOSAdapters(unittest.TestCase):
    def setUp(self):
        self.fixtures_dir = os.path.join(os.path.dirname(__file__), "fixtures", "os")

    def _read_fixture(self, os_name: str, filename: str) -> str:
        path = os.path.join(self.fixtures_dir, os_name, filename)
        with open(path, "r", encoding="utf-8") as f:
            return f.read()

    # ----------------------------------------------------
    # macOS Adapter Tests
    # ----------------------------------------------------
    def test_macos_route_get_default_fixture(self):
        adapter = MacOSAdapter()
        route_out = self._read_fixture("macos", "route_get_default.txt")

        with patch("core.adapters.macos.run_cmd", return_value=(0, route_out, "")):
            # Evita chiamata reale a system_profiler per questo test isolato
            with patch.object(adapter, "get_gateway_mac", return_value="78:90:a2:11:22:33"):
                gw = adapter.get_default_gateway()
                self.assertEqual(gw["ipv4"], "192.168.1.1")
                self.assertEqual(gw["interface"], "en0")
                self.assertEqual(gw["mac"], "78:90:a2:11:22:33")
                self.assertEqual(gw["vendor"], "ZTE Corporation")

    def test_macos_system_profiler_mac_extraction(self):
        adapter = MacOSAdapter()
        sp_out = self._read_fixture("macos", "system_profiler.txt")
        adapter._cached_system_profiler_network = sp_out

        gw_mac = adapter.get_gateway_mac("192.168.1.1")
        self.assertEqual(gw_mac, "78:90:a2:11:22:33")
        self.assertFalse(is_placeholder_mac(gw_mac))

        # Simula fallimento di networksetup e ipconfig per forzare l'estrazione da system_profiler
        with patch("core.adapters.macos.run_cmd", return_value=(1, "", "")):
            iface_mac = adapter.get_interface_mac("en0")
            self.assertEqual(iface_mac, "a8:8f:d9:11:22:33")
            self.assertFalse(is_placeholder_mac(iface_mac))

    def test_macos_arp_an_fixture(self):
        adapter = MacOSAdapter()
        adapter._get_sysctl_arp = lambda: []
        arp_out = self._read_fixture("macos", "arp_an.txt")

        with patch("core.adapters.macos.run_cmd", return_value=(0, arp_out, "")):
            entries = adapter.get_arp_table()
            self.assertGreater(len(entries), 5)
            ips = [e["ip"] for e in entries]
            self.assertIn("192.168.1.1", ips)
            self.assertIn("192.168.1.11", ips)
            # Nessun placeholder e nessun broadcast .255
            self.assertNotIn("192.168.1.255", ips)
            for e in entries:
                self.assertFalse(is_placeholder_mac(e["mac"]))
                self.assertEqual(len(e["mac"].split(":")), 6)

    def test_macos_scutil_dns_fixture(self):
        adapter = MacOSAdapter()
        dns_out = self._read_fixture("macos", "scutil_dns.txt")

        with patch("core.adapters.macos.run_cmd", return_value=(0, dns_out, "")):
            dns = adapter.get_dns_configuration()
            self.assertIn("192.168.1.11", dns["resolvers"])
            self.assertIn("192.168.1.1", dns["resolvers"])

    def test_macos_dhcp_getpacket_fixture(self):
        adapter = MacOSAdapter()
        dhcp_out = self._read_fixture("macos", "ipconfig_getpacket.txt")

        with patch("core.adapters.macos.run_cmd", return_value=(0, dhcp_out, "")):
            dhcp = adapter.get_dhcp_info("en0")
            self.assertEqual(dhcp["server_ip"], "192.168.1.1")
            self.assertEqual(dhcp["lease_time_seconds"], 86400)
            self.assertEqual(dhcp["subnet_mask"], "255.255.255.0")
            self.assertIn("192.168.1.11", dhcp["dns_servers"])

    # ----------------------------------------------------
    # Linux Adapter Tests
    # ----------------------------------------------------
    def test_linux_adapter_fixtures(self):
        adapter = LinuxAdapter()
        route_out = self._read_fixture("linux", "ip_route.txt")
        addr_out = self._read_fixture("linux", "ip_addr.txt")

        with patch("core.adapters.linux.run_cmd", return_value=(0, route_out, "")):
            with patch.object(adapter, "get_gateway_mac", return_value="78:90:a2:11:22:33"):
                gw = adapter.get_default_gateway()
                self.assertEqual(gw["ipv4"], "192.168.1.1")
                self.assertEqual(gw["interface"], "eth0")

        with patch("core.adapters.linux.run_cmd", return_value=(0, addr_out, "")):
            ifaces = adapter.get_network_interfaces()
            self.assertIn("eth0", ifaces)
            self.assertEqual(ifaces["eth0"]["ipv4"], "192.168.1.50")
            self.assertEqual(ifaces["eth0"]["mac"], "b8:27:eb:1a:2b:3c")
            self.assertEqual(ifaces["eth0"]["vendor"], "Raspberry Pi Foundation")

    def test_linux_wifi_parsing_connected(self):
        adapter = LinuxAdapter()
        mock_iw_link = """Connected to f4:23:9c:c2:e6:e7 (on wlan0)
\tSSID: FASTWEB-37GNU4
\tfreq: 5180.0
\tRX: 819116148 bytes (587719 packets)
\tTX: 48679640 bytes (207926 packets)
\tsignal: -45 dBm
\trx bitrate: 1080.6 MBit/s 80MHz HE-MCS 10 HE-NSS 2 HE-GI 0 HE-DCM 0
\ttx bitrate: 1200.9 MBit/s 80MHz HE-MCS 11 HE-NSS 2 HE-GI 0 HE-DCM 0
\tbss flags: short-preamble short-slot-time
\tdtim period: 1
\tbeacon int: 100
"""
        mock_iw_info = """Interface wlan0
\tifindex 3
\twdev 0x1
\taddr 70:a6:cc:b8:85:ee
\tssid FASTWEB-37GNU4
\ttype managed
\twiphy 0
\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz
\ttxpower 22.00 dBm
"""
        mock_nmcli = r"yes:FASTWEB-37GNU4:F4\:23\:9C\:C2\:E6\:E7:Infra:36:5180 MHz:1170 Mbit/s:95:WPA3:wlan0"

        def mock_run_cmd(cmd, *args, **kwargs):
            cmd_str = " ".join(cmd)
            if "iw dev wlan0 link" in cmd_str:
                return (0, mock_iw_link, "")
            elif "iw dev wlan0 info" in cmd_str:
                return (0, mock_iw_info, "")
            elif "nmcli" in cmd_str:
                return (0, mock_nmcli, "")
            return (1, "", "")

        with patch.object(adapter, "get_hardware_ports", return_value={"wlan0": "Wireless"}), \
             patch("core.adapters.linux.run_cmd", side_effect=mock_run_cmd):
            res = adapter.get_wifi_details("wlan0")
            self.assertTrue(res["supported"])
            self.assertTrue(res["connected"])
            self.assertEqual(res["ssid"], "FASTWEB-37GNU4")
            self.assertEqual(res["bssid"], "f4:23:9c:c2:e6:e7")
            self.assertEqual(res["bssid_vendor"], "SERNET (SUZHOU) TECHNOLOGIES CORPORATION")
            self.assertEqual(res["channel"], 36)
            self.assertEqual(res["frequency_ghz"], "5 GHz")
            self.assertEqual(res["wifi_generation"], "Wi-Fi 6 (802.11ax)")
            self.assertEqual(res["phy_mode"], "802.11ax")
            self.assertEqual(res["rssi_dbm"], -45)
            self.assertEqual(res["signal_quality_pct"], 100)
            self.assertIsNone(res["noise_dbm"])
            self.assertIsNone(res["snr_db"])
            self.assertEqual(res["tx_rate_mbps"], 1200.9)
            self.assertEqual(res["rx_rate_mbps"], 1080.6)
            self.assertEqual(res["mcs_index"], 11)
            self.assertEqual(res["security"], "WPA3")

    def test_linux_wifi_parsing_with_real_noise_survey(self):
        adapter = LinuxAdapter()
        mock_iw_link = """Connected to f4:23:9c:c2:e6:e7 (on wlan0)
\tSSID: FASTWEB-37GNU4
\tfreq: 5180.0
\tsignal: -45 dBm
"""
        mock_iw_survey = """Survey data for wlan0
\tfrequency:\t\t\t5180 MHz [in use]
\tnoise:\t\t\t\t-89 dBm
\tchannel active time:\t\t1000 ms
"""
        def mock_run_cmd(cmd, *args, **kwargs):
            cmd_str = " ".join(cmd)
            if "iw dev wlan0 link" in cmd_str:
                return (0, mock_iw_link, "")
            elif "survey dump" in cmd_str:
                return (0, mock_iw_survey, "")
            return (1, "", "")

        with patch.object(adapter, "get_hardware_ports", return_value={"wlan0": "Wireless"}), \
             patch("core.adapters.linux.run_cmd", side_effect=mock_run_cmd):
            res = adapter.get_wifi_details("wlan0")
            self.assertEqual(res["rssi_dbm"], -45)
            self.assertEqual(res["noise_dbm"], -89.0)
            self.assertAlmostEqual(res["snr_db"], 44.0, places=1)
            self.assertEqual(res["signal_quality_pct"], 100)
            self.assertEqual(res.get("_field_sources", {}).get("noise_dbm"), "os:iw_survey")

            prov = build_field_provenance({"system": {"os": "Linux"}, "lan": {"wifi": res}})
            self.assertEqual(prov["lan.wifi.noise_dbm"]["status"], "measured")
            self.assertEqual(prov["lan.wifi.noise_dbm"]["source"], "os:iw_survey")
            self.assertEqual(prov["lan.wifi.snr_db"]["status"], "inferred")
            self.assertEqual(prov["lan.wifi.snr_db"]["source"], "inferred:rf_delta")

    def test_linux_wifi_proc_net_wireless_sentinel_ignored(self):
        adapter = LinuxAdapter()
        mock_iw_link = """Connected to f4:23:9c:c2:e6:e7 (on wlan0)
\tSSID: FASTWEB-37GNU4
\tfreq: 5180.0
\tsignal: -45 dBm
"""
        mock_proc_content = "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n wlan0: 0000   66.  -44.  -256        0      0      0      0    912        0\n"

        def mock_run_cmd(cmd, *args, **kwargs):
            cmd_str = " ".join(cmd)
            if "iw dev wlan0 link" in cmd_str:
                return (0, mock_iw_link, "")
            return (1, "", "")

        with patch.object(adapter, "get_hardware_ports", return_value={"wlan0": "Wireless"}), \
             patch("core.adapters.linux.run_cmd", side_effect=mock_run_cmd), \
             patch("builtins.open", mock_open(read_data=mock_proc_content)), \
             patch("os.path.exists", return_value=True):
            res = adapter.get_wifi_details("wlan0")
            self.assertEqual(res["rssi_dbm"], -45)
            self.assertIsNone(res["noise_dbm"])
            self.assertIsNone(res["snr_db"])
            self.assertEqual(res["signal_quality_pct"], 100)

            prov = build_field_provenance({"system": {"os": "Linux"}, "lan": {"wifi": res}})
            self.assertEqual(prov["lan.wifi.noise_dbm"]["status"], "unavailable")
            self.assertEqual(prov["lan.wifi.snr_db"]["status"], "unavailable")

    def test_linux_wifi_iw_rssi_authoritative_over_nmcli(self):
        adapter = LinuxAdapter()
        mock_iw_link = """Connected to f4:23:9c:c2:e6:e7 (on wlan0)
\tSSID: FASTWEB-37GNU4
\tfreq: 5180.0
\tsignal: -45 dBm
"""
        mock_nmcli = r"yes:FASTWEB-37GNU4:F4\:23\:9C\:C2\:E6\:E7:Infra:36:5180 MHz:1170 Mbit/s:76:WPA3:wlan0"

        def mock_run_cmd(cmd, *args, **kwargs):
            cmd_str = " ".join(cmd)
            if "iw dev wlan0 link" in cmd_str:
                return (0, mock_iw_link, "")
            elif "nmcli" in cmd_str:
                return (0, mock_nmcli, "")
            return (1, "", "")

        with patch.object(adapter, "get_hardware_ports", return_value={"wlan0": "Wireless"}), \
             patch("core.adapters.linux.run_cmd", side_effect=mock_run_cmd):
            res = adapter.get_wifi_details("wlan0")
            # iw RSSI (-45) è autoritativo: signal_quality_pct = clamp(round(2*(-45+100)),0,100) = 100
            # Non deve essere sovrascritto dal 76 di nmcli
            self.assertEqual(res["rssi_dbm"], -45)
            self.assertEqual(res["signal_quality_pct"], 100)

    def test_linux_wifi_nmcli_signal_fallback_consistent(self):
        adapter = LinuxAdapter()
        # iw link senza riga signal:
        mock_iw_link = """Connected to f4:23:9c:c2:e6:e7 (on wlan0)
\tSSID: FASTWEB-37GNU4
\tfreq: 5180.0
"""
        mock_nmcli = r"yes:FASTWEB-37GNU4:F4\:23\:9C\:C2\:E6\:E7:Infra:36:5180 MHz:1170 Mbit/s:76:WPA3:wlan0"

        def mock_run_cmd(cmd, *args, **kwargs):
            cmd_str = " ".join(cmd)
            if "iw dev wlan0 link" in cmd_str:
                return (0, mock_iw_link, "")
            elif "nmcli" in cmd_str:
                return (0, mock_nmcli, "")
            return (1, "", "")

        with patch.object(adapter, "get_hardware_ports", return_value={"wlan0": "Wireless"}), \
             patch("core.adapters.linux.run_cmd", side_effect=mock_run_cmd):
            res = adapter.get_wifi_details("wlan0")
            self.assertEqual(res["signal_quality_pct"], 76)
            self.assertEqual(res["rssi_dbm"], -62)
            # Verifica consistenza bidirezionale
            self.assertEqual(max(0, min(100, int(round(2 * (res["rssi_dbm"] + 100))))), 76)

    def test_linux_wifi_provenance_platform_aware(self):
        report = {
            "system": {"os": "Linux"},
            "lan": {
                "wifi": {
                    "connected": True,
                    "ssid": "FASTWEB-37GNU4",
                    "bssid": "f4:23:9c:c2:e6:e7",
                    "rssi_dbm": -45,
                    "noise_dbm": None,
                    "snr_db": None,
                    "signal_quality_pct": 100,
                    "channel": 36,
                    "frequency_ghz": "5 GHz",
                    "wifi_generation": "Wi-Fi 6 (802.11ax)",
                    "security": "WPA3",
                    "_field_sources": {
                        "ssid": "os:iw",
                        "bssid": "os:iw",
                        "rssi_dbm": "os:iw",
                        "channel": "os:iw",
                        "frequency_ghz": "os:iw",
                        "security": "os:nmcli",
                        "signal_quality_pct": "inferred:rssi",
                        "wifi_generation": "inferred:phy_channel"
                    }
                }
            }
        }
        prov = build_field_provenance(report)
        wifi_prov = {k: v for k, v in prov.items() if ".wifi." in k}

        # Nessuna sorgente deve indicare os:corewlan su Linux
        for k, entry in wifi_prov.items():
            self.assertNotIn("corewlan", entry["source"], f"Il campo {k} usa ancora corewlan su Linux: {entry}")

        self.assertEqual(wifi_prov["lan.wifi.ssid"]["source"], "os:iw")
        self.assertEqual(wifi_prov["lan.wifi.security"]["source"], "os:nmcli")
        self.assertEqual(wifi_prov["lan.wifi.signal_quality_pct"]["source"], "inferred:rssi")
        self.assertEqual(wifi_prov["lan.wifi.signal_quality_pct"]["status"], "inferred")

        # Il rumore assente non deve MAI essere marcato come measured
        self.assertEqual(wifi_prov["lan.wifi.noise_dbm"]["status"], "unavailable")
        self.assertNotEqual(wifi_prov["lan.wifi.noise_dbm"]["status"], "measured")
        self.assertEqual(wifi_prov["lan.wifi.snr_db"]["status"], "unavailable")

    def test_linux_wifi_parsing_disconnected(self):
        adapter = LinuxAdapter()
        def mock_run_cmd(cmd, *args, **kwargs):
            cmd_str = " ".join(cmd)
            if "iw dev wlan0 link" in cmd_str:
                return (0, "Not connected.\n", "")
            return (1, "", "")

        with patch("core.adapters.linux.run_cmd", side_effect=mock_run_cmd):
            res = adapter.get_wifi_details("wlan0")
            self.assertFalse(res["connected"])
            self.assertIsNone(res["ssid"])

    def test_linux_wifi_when_active_ethernet(self):
        adapter = LinuxAdapter()
        res = adapter.get_wifi_details(iface_type="Ethernet")
        self.assertFalse(res["connected"])

    def test_linux_hardware_ports_and_device_name(self):
        adapter = LinuxAdapter()
        with patch("os.path.exists") as mock_exists, patch("os.listdir", return_value=["lo", "eth0", "wlan0"]):
            def mock_exists_fn(p):
                if p == "/sys/class/net":
                    return True
                if p == "/sys/class/net/wlan0/phy80211":
                    return True
                return False
            mock_exists.side_effect = mock_exists_fn
            ports = adapter.get_hardware_ports()
            self.assertEqual(ports.get("wlan0"), "Wireless")
            self.assertEqual(ports.get("eth0"), "Ethernet")

            dev = adapter.get_wifi_device_name()
            self.assertEqual(dev, "wlan0")

    # ----------------------------------------------------
    # Windows Adapter Tests
    # ----------------------------------------------------
    def test_windows_adapter_fixtures(self):
        adapter = WindowsAdapter()
        route_out = self._read_fixture("windows", "get_net_route.csv")
        adapter_out = self._read_fixture("windows", "get_net_adapter.json")
        arp_out = self._read_fixture("windows", "arp_a.txt")

        with patch("core.adapters.windows.run_cmd", return_value=(0, route_out, "")):
            with patch.object(adapter, "get_gateway_mac", return_value="78:90:a2:11:22:33"):
                gw = adapter.get_default_gateway()
                self.assertEqual(gw["ipv4"], "192.168.1.1")
                self.assertEqual(gw["interface"], "Ethernet0")

        with patch("core.adapters.windows.run_cmd", return_value=(0, adapter_out, "")):
            ifaces = adapter.get_network_interfaces()
            self.assertIn("Ethernet0", ifaces)
            self.assertEqual(ifaces["Ethernet0"]["ipv4"], "192.168.1.100")
            self.assertEqual(ifaces["Ethernet0"]["mac"], "00:0c:29:ab:cd:ef")

        with patch("core.adapters.windows.run_cmd", return_value=(0, arp_out, "")):
            entries = adapter.get_arp_table()
            ips = [e["ip"] for e in entries]
            self.assertIn("192.168.1.1", ips)
            self.assertIn("192.168.1.11", ips)
            self.assertNotIn("192.168.1.255", ips)


    def test_windows_wifi_parsing_connected(self):
        adapter = WindowsAdapter()
        mock_wlan = """There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : connected
    SSID                   : Telecom-Fiber-5G
    BSSID                  : 78:90:a2:0b:7a:d4
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Band                   : 5 GHz
    Channel                : 36
    Receive rate (Mbps)    : 1201
    Transmit rate (Mbps)   : 1201
    Signal                 : 96%
"""
        with patch("core.adapters.windows.run_cmd", return_value=(0, mock_wlan, "")):
            res = adapter.get_wifi_details()
            self.assertTrue(res["supported"])
            self.assertTrue(res["connected"])
            self.assertEqual(res["ssid"], "Telecom-Fiber-5G")
            self.assertEqual(res["bssid"], "78:90:a2:0b:7a:d4")
            self.assertEqual(res["wifi_generation"], "Wi-Fi 6 (802.11ax)")
            self.assertEqual(res["channel"], 36)
            self.assertEqual(res["frequency_ghz"], 5.18)
            self.assertEqual(res["signal_quality_pct"], 96)
            self.assertEqual(res["rssi_dbm"], -52)
            self.assertEqual(res["noise_dbm"], -90.0)
            self.assertEqual(res["snr_db"], 38.0)
            self.assertEqual(res["tx_rate_mbps"], 1201.0)
            self.assertEqual(res["rx_rate_mbps"], 1201.0)
            self.assertEqual(res["security"], "WPA2-Personal / CCMP")

    def test_windows_wifi_disconnected(self):
        adapter = WindowsAdapter()
        mock_wlan = """There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : disconnected
"""
        with patch("core.adapters.windows.run_cmd", return_value=(0, mock_wlan, "")):
            res = adapter.get_wifi_details()
            self.assertTrue(res["supported"])
            self.assertFalse(res["connected"])
            self.assertIsNone(res["ssid"])

    def test_windows_wifi_when_active_ethernet(self):
        adapter = WindowsAdapter()
        res = adapter.get_wifi_details(iface_type="Ethernet")
        self.assertFalse(res["connected"])

    def test_windows_dhcp_parsing(self):
        adapter = WindowsAdapter()
        mock_ipconfig = """Ethernet adapter Ethernet 2:

   Connection-specific DNS Suffix  . : homenet.telecomitalia.it
   Description . . . . . . . . . . . : Intel(R) Ethernet Controller (3) I225-V
   Physical Address. . . . . . . . . : 50-EB-F6-95-3B-C1
   DHCP Enabled. . . . . . . . . . . : Yes
   IPv4 Address. . . . . . . . . . . : 192.168.1.83(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1
   DHCP Server . . . . . . . . . . . : 192.168.1.1
   DNS Servers . . . . . . . . . . . : 192.168.1.11
                                       192.168.1.1
"""
        with patch("core.adapters.windows.run_cmd", return_value=(0, mock_ipconfig, "")):
            dhcp = adapter.get_dhcp_info("Ethernet 2")
            self.assertEqual(dhcp["server_ip"], "192.168.1.1")
            self.assertEqual(dhcp["subnet_mask"], "255.255.255.0")
            self.assertEqual(dhcp["domain_name"], "homenet.telecomitalia.it")
            self.assertIn("192.168.1.11", dhcp["dns_servers"])

    def test_windows_dns_configuration(self):
        adapter = WindowsAdapter()
        mock_ipconfig = """Windows IP Configuration

   DNS Servers . . . . . . . . . . . : 192.168.1.11
                                       192.168.1.1
"""
        with patch("core.adapters.windows.run_cmd", return_value=(0, mock_ipconfig, "")):
            dns = adapter.get_dns_configuration()
            self.assertIn("192.168.1.11", dns["resolvers"])
            self.assertIn("192.168.1.1", dns["resolvers"])
            self.assertEqual(dns["system_dns_service"], "Windows DNS Client")


if __name__ == "__main__":
    unittest.main()
