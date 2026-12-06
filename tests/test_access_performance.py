from unittest.mock import patch

from core.adapters.linux import LinuxAdapter
from core.estimators import NetworkEstimator


def estimate(lan, *, gateway_jitter=1, provider_jitter=7, speed=None):
    performance = {
        "gateway_latency": {"median_ms": 4, "jitter_ms": gateway_jitter},
        "primary_latency": {"median_ms": 20, "jitter_ms": 12, "samples": [20] * 18 + [40, 45]},
        "speed": speed if speed is not None else {"download_mbps": 80, "upload_mbps": 40},
    }
    ixp = {"hop2_bng": {"min_ms": 10, "median_ms": 14, "p95_ms": 30, "jitter_ms": provider_jitter,
                         "is_responsive": True}}
    return NetworkEstimator().calculate_all(lan, {}, performance, ixp)["access_performance"]


def test_cellular_signal_and_performance_are_kept_together():
    result = estimate({"interface_type": "Cellular", "cellular": {"rsrp_dbm": -112}})
    assert result["links"]["cellular"] == {"rsrp_dbm": -112}
    assert result["latency"]["provider"]["p95_ms"] == 30
    assert result["latency"]["end_to_end"]["p95_ms"] == 40
    assert result["throughput"] == {"download_mbps": 80, "upload_mbps": 40}
    assert any("segnale cellulare debole" in note for note in result["interpretation"])
    assert any("p95 verso Internet" in note for note in result["interpretation"])
    assert any("jitter sale da 1 ms" in note for note in result["interpretation"])


def test_wifi_hotspot_preserves_local_evidence_and_missing_radio_data():
    result = estimate({"interface_type": "Wi-Fi", "gateway": {"ipv4": "172.20.10.1"},
                       "wifi": {"wifi_generation": "Wi-Fi 6", "channel": 36,
                                "channel_utilization_pct": 85, "snr_db": 12}},
                      gateway_jitter=7)
    assert result["links"]["wifi"]["wifi_generation"] == "Wi-Fi 6"
    assert result["links"]["cellular"] == {}
    notes = " ".join(result["interpretation"])
    assert "alta occupazione" in notes
    assert "basso rapporto segnale/rumore" in notes
    assert "jitter misurato verso il gateway (7 ms)" in notes
    assert "Misure radio cellulari non disponibili" in notes


def test_wired_capacity_and_direction_specific_validity():
    result = estimate({"interface_type": "Ethernet", "ethernet": {"speed_mbps": 100,
                                                                 "duplex": "half-duplex"}},
                      speed={"valid": False, "download": {"valid": True}, "download_mbps": 80,
                             "upload": {"valid": False}, "upload_mbps": 40})
    assert result["throughput"] == {"download_mbps": 80}
    notes = " ".join(result["interpretation"])
    assert "download 80%" in notes
    assert "upload" not in notes
    assert "half-duplex" in notes


def test_missing_throughput_or_samples_do_not_create_measurements():
    result = NetworkEstimator().calculate_all(
        {"interface_type": "Ethernet"}, {},
        {"primary_latency": {"median_ms": 20, "samples": [20, 20, 40]}})["access_performance"]
    assert result["throughput"] == {}
    assert result["latency"] == {"end_to_end": {"median_ms": 20}}
    assert any("insufficienti" in note for note in result["interpretation"])


def test_linux_radio_lookup_matches_only_the_active_modem_port():
    values = [
        ("modem-list.value[1] : /org/freedesktop/ModemManager1/Modem/1\n"
         "modem-list.value[2] : /org/freedesktop/ModemManager1/Modem/2"),
        "modem.generic.ports.value[2] : wwan1 (net)",
        "modem.generic.ports.value[2] : wwan0 (net)",
        ("modem.signal.5g.rsrp : -111.20 dBm\n"
         "modem.signal.5g.snr : 2 dB\n"
         "modem.signal.lte.rsrq : -10 dB"),
    ]
    with patch("core.adapters.linux.shutil.which", return_value="/usr/bin/mmcli"), \
            patch("core.adapters.linux.run_cmd", side_effect=[(0, value, "") for value in values]) as run:
        radio = LinuxAdapter().get_cellular_details("wwan0")
    assert run.call_args.args[0] == ["mmcli", "-m", "2", "-K", "--signal-get"]
    assert radio == {"source": "modemmanager", "interface": "wwan0", "technology": "5G",
                     "rsrp_dbm": -111.2, "snr_db": 2.0}
    result = estimate({"interface_type": "Ethernet", "cellular": radio, "ethernet": {"speed_mbps": 100}})
    assert "ethernet" not in result["links"]
    assert result["links"]["cellular"]["rsrp_dbm"] == -111.2
