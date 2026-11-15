import unittest
from core.estimators import NetworkEstimator


class TestEstimators(unittest.TestCase):
    def setUp(self):
        self.est = NetworkEstimator()

    def test_congested_tim_dsl_remains_fttc(self):
        copper = 'FTTC / VDSL2 (Fibra Misto Rame)'
        fwa = 'FWA (Fixed Wireless Access / Eolo / Linkem)'
        for floor, iqr, delta in ((9, 30, 98), (34, 63, 39.5)):
            with self.subTest(floor=floor, iqr=iqr):
                result = self.est.estimate_physical_medium(
                    {'gateway': {'ipv4': '192.168.1.1', 'vendor': 'ZTE', 'model': 'H388X'},
                     'primary_interface': {'mtu': 1492}}, {'asn': 3269},
                    {'speed': {'download_mbps': 90, 'upload_mbps': 15.4},
                     'bufferbloat': {'download_delta_ms': delta, 'upload_delta_ms': 10}},
                    {'hop2_bng': {'min_ms': floor, 'median_ms': floor + 32, 'spread_ms': 32,
                                  'iqr_ms': iqr, 'is_responsive': True}})
                self.assertEqual(result['predicted_medium'], copper)
                self.assertGreater(result['scores_breakdown'][copper], result['scores_breakdown'][fwa])
                self.assertFalse(result['insufficient_data'])
                self.assertTrue(result['measurement_quality']['noisy_latency'])
                self.assertTrue(result['measurement_quality']['is_congested'])
                self.assertEqual(result['bng_hop']['min_ms'], floor)
                self.assertIn('Dispersione di latenza elevata rilevata ma attribuita a congestione/bufferbloat; euristiche radio disattivate.',
                              result['rationale'])

    def test_congestion_guard_thresholds_and_idle_radio_evidence(self):
        for perf, spikes, congested in (
            ({'bufferbloat': {'download_delta_ms': 35}}, 0, False),
            ({'bufferbloat': {'download_delta_ms': 35.01}}, 0, True),
            ({'gateway_latency': {'iqr_ms': 8}}, 0, False),
            ({'gateway_latency': {'iqr_ms': 8.01}}, 0, True),
            ({}, .25, False), ({}, .26, False),
        ):
            with self.subTest(perf=perf, spikes=spikes):
                result = self.est.estimate_physical_medium({}, {}, perf,
                    {'hop2_bng': {'min_ms': 34, 'spread_ms': 32, 'iqr_ms': 30,
                                  'spike_fraction': spikes, 'is_responsive': True}})
                self.assertEqual(result['measurement_quality']['is_congested'], congested)
                self.assertEqual(result['scores_breakdown']['FWA (Fixed Wireless Access / Eolo / Linkem)'],
                                 0 if congested else 20)

    def test_vodafone_5g_hotspot_with_high_throughput_and_idle_jitter(self):
        lan = {'interface_type': 'Wi-Fi', 'gateway': {'mac': 'f6:32:17:eb:af:01'},
               'dhcp': {'lease_time_seconds': 3599}}
        wan = {'asn': 'AS30722', 'reverse_dns': 'mob-31-158-46-145.net.vodafone.it'}
        perf = {'speed': {'download_mbps': 415.48, 'upload_mbps': 93.81},
                'primary_latency': {'iqr_ms': 42.5}, 'gateway_latency': {'iqr_ms': 1.8},
                'bufferbloat': {'download_delta_ms': 38.59}}
        hop = {'hop': 2, 'ip': '172.17.49.187', 'min_ms': 61.7, 'iqr_ms': 141.02}
        legacy_hop = {'hop': 2, 'ip': hop['ip'], 'floor_ms': hop['min_ms']}
        for first_hop in (hop, legacy_hop):
            with self.subTest(first_hop=first_hop):
                result = self.est.estimate_physical_medium(lan, wan, perf, {
                    'hop2_bng': None, 'access_profile': {'first_isp_hop': first_hop, 'hops': [hop]}})
                self.assertEqual(result['predicted_medium'], 'Mobile Cellular (4G LTE / 5G Mobile Hotspot)')
                self.assertGreaterEqual(result['confidence_pct'], 70.0)
                self.assertFalse(result['measurement_quality']['is_congested'])
                self.assertEqual(result['bng_hop']['min_ms'], 61.7)
                self.assertEqual(result['bng_hop']['iqr_ms'], 141.02)
                self.assertIn('Fingerprint hotspot mobile rilevato (MAC gateway randomizzato + lease DHCP ~1h).',
                              result['rationale'])
                self.assertFalse(any(r.startswith('Throughput elevato') for r in result['rationale']))

    def test_ftth_throughput_bonus_requires_a_low_latency_provider_hop(self):
        ftth = 'FTTH (Fibra Ottica Pura GPON / XGS-PON)'
        for down, minimum, rdns, bonus in ((300, 14.9, '', 50), (299.9, 14.9, '', 0),
                                           (300, 15, '', 0), (900, None, '', 0),
                                           (900, 2, 'pool.vodafone.it', 0)):
            with self.subTest(down=down, minimum=minimum, rdns=rdns):
                result = self.est.estimate_physical_medium({}, {'reverse_dns': rdns},
                    {'speed': {'download_mbps': down, 'upload_mbps': 75}, 'primary_latency': {'min_ms': 1.0}},
                    {'hop2_bng': {'min_ms': minimum, 'is_responsive': minimum is not None}})
                self.assertEqual(sum(e['contributions'][ftth] for e in result['evidence']
                                     if e['reason'].startswith('Throughput elevato')), bonus)

    def test_hotspot_fingerprint_accepts_explicit_usb_tethering(self):
        lan = {'interface_type': 'Ethernet', 'primary_interface': {'description': 'iPhone USB'},
               'gateway': {'vendor': 'Locally Administered'}, 'dhcp': {'lease_time_seconds': 3600}}
        mobile = 'Mobile Cellular (4G LTE / 5G Mobile Hotspot)'
        result = self.est.estimate_physical_medium(lan, {}, {})
        self.assertEqual(result['scores_breakdown'][mobile], 25)
        lan['primary_interface']['description'] = 'USB Ethernet'
        result = self.est.estimate_physical_medium(lan, {}, {})
        self.assertEqual(result['scores_breakdown'][mobile], 0)

    def test_tim_dsl_fingerprints_and_capacity_limits(self):
        copper = 'FTTC / VDSL2 (Fibra Misto Rame)'
        for key in ('model', 'vendor', 'http_server'):
            for marker in ('ZTE', 'H388X', 'Technicolor', 'TIM Hub', 'Sercomm', 'DGA4132'):
                for upload, points in ((35, 45), (55, 0)):
                    with self.subTest(key=key, marker=marker, upload=upload):
                        result = self.est.estimate_physical_medium({'gateway': {key: marker}},
                            {'asn': 'AS3269'}, {'speed': {'upload_mbps': upload}})
                        self.assertEqual(result['scores_breakdown'][copper], points)
        for asn, speed in ((32690, {'upload_mbps': 15}),
                           (3269, {'valid': False, 'upload_mbps': 15}), (3269, {})):
            result = self.est.estimate_physical_medium({'gateway': {'model': 'H388X'}},
                {'asn': asn}, {'speed': speed})
            self.assertEqual(result['scores_breakdown'][copper], 0)

    def test_congested_latency_uses_minimum_floor(self):
        result = self.est.estimate_physical_medium({}, {},
            {'bufferbloat': {'download_delta_ms': 98}},
            {'hop2_bng': {'min_ms': 1, 'median_ms': 33, 'spread_ms': 32,
                          'iqr_ms': 63, 'is_responsive': True}})
        self.assertEqual(result['scores_breakdown']['FTTH (Fibra Ottica Pura GPON / XGS-PON)'], 25)
        result = self.est.estimate_physical_medium({}, {},
            {'primary_latency': {'min_ms': 34, 'median_ms': 66, 'iqr_ms': 63},
             'bufferbloat': {'download_delta_ms': 98}})
        self.assertEqual(result['scores_breakdown']['FWA (Fixed Wireless Access / Eolo / Linkem)'], 0)

    def test_ftth_estimation(self):
        lan_data = {"gateway": {"ipv4": "192.168.1.1"}, "primary_interface": {"mtu": 1500}}
        wan_data = {"isp": "Fastweb", "org": "Fastweb SpA", "asn": "AS12874", "nat": {}}
        perf_data = {
            "primary_latency": {"min_ms": 2.1, "jitter_ms": 0.4},
            "speed": {"download_mbps": 850.0, "upload_mbps": 280.0}
        }
        ixp_data = {
            "hop2_bng": {"ip": "10.0.0.1", "min_ms": 1.8, "median_ms": 2.0, "jitter_ms": 0.3, "is_responsive": True}
        }
        res = self.est.estimate_physical_medium(lan_data, wan_data, perf_data, ixp_data=ixp_data)
        self.assertIn("FTTH", res["predicted_medium"])
        self.assertGreater(res["confidence_pct"], 80.0)

    def test_fttc_veto_on_high_upload(self):
        # Upload 55 Mbps è fisicamente impossibile su VDSL2 profilo 35b (cappato a 35 Mbps)
        lan_data = {"gateway": {"ipv4": "192.168.1.1"}, "primary_interface": {"mtu": 1492}}
        wan_data = {"isp": "TIM", "org": "Telecom Italia", "asn": "AS3269", "nat": {}}
        perf_data = {
            "primary_latency": {"min_ms": 8.0, "jitter_ms": 1.0},
            "speed": {"download_mbps": 120.0, "upload_mbps": 55.0}
        }
        ixp_data = {
            "hop2_bng": {"ip": "172.16.0.1", "min_ms": 7.5, "median_ms": 8.0, "jitter_ms": 0.8, "is_responsive": True}
        }
        res = self.est.estimate_physical_medium(lan_data, wan_data, perf_data, ixp_data=ixp_data)
        # Non deve essere classificato come FTTC
        self.assertNotIn("FTTC", res["predicted_medium"])
        self.assertTrue(any("35.0 Mbps" in r for r in res["rationale"]))

    def test_fttc_classification(self):
        # Linea FTTC classica: 18 Mbps upload (entro 21.6/35 Mbps), BNG a 8.5 ms, MTU 1492 PPPoE
        lan_data = {"gateway": {"ipv4": "192.168.1.1"}, "primary_interface": {"mtu": 1492}}
        wan_data = {"isp": "TIM", "org": "Telecom Italia", "asn": "AS3269", "nat": {}}
        perf_data = {
            "primary_latency": {"min_ms": 8.8, "jitter_ms": 0.8},
            "speed": {"download_mbps": 95.0, "upload_mbps": 19.5}
        }
        ixp_data = {
            "hop2_bng": {"ip": "172.16.0.1", "min_ms": 8.2, "median_ms": 8.5, "jitter_ms": 0.6, "is_responsive": True}
        }
        res = self.est.estimate_physical_medium(lan_data, wan_data, perf_data, ixp_data=ixp_data)
        self.assertIn("FTTC", res["predicted_medium"])

    def test_ios_hotspot_cellular_fingerprint(self):
        # Gateway 172.20.10.1 identifica in modo univoco iPhone Personal Hotspot
        lan_data = {"gateway": {"ipv4": "172.20.10.1"}, "primary_interface": {"mtu": 1500}}
        wan_data = {"isp": "WindTre", "org": "Wind Tre SpA", "asn": "AS1267", "nat": {"cgnat_detected": True}}
        perf_data = {
            "primary_latency": {"min_ms": 35.0, "jitter_ms": 7.5},
            "speed": {"download_mbps": 45.0, "upload_mbps": 12.0}
        }
        ixp_data = {
            "hop2_bng": {"ip": "100.110.147.129", "min_ms": 32.0, "median_ms": 40.0, "jitter_ms": 8.0, "is_responsive": True}
        }
        res = self.est.estimate_physical_medium(lan_data, wan_data, perf_data, ixp_data=ixp_data)
        self.assertIn("Mobile", res["predicted_medium"])
        self.assertGreaterEqual(res["confidence_pct"], 80.0)

    def test_eolo_fwa(self):
        lan_data = {"gateway": {"ipv4": "192.168.1.1"}, "primary_interface": {"mtu": 1500}}
        wan_data = {"isp": "EOLO", "org": "Eolo SpA", "asn": "AS8612", "nat": {}}
        perf_data = {
            "primary_latency": {"min_ms": 14.0, "jitter_ms": 2.2},
            "speed": {"download_mbps": 100.0, "upload_mbps": 20.0}
        }
        res = self.est.estimate_physical_medium(lan_data, wan_data, perf_data)
        self.assertIn("FWA", res["predicted_medium"])

    def test_mos_reference_points(self):
        ok = {"primary_latency": {"median_ms": 0.0, "jitter_ms": 0.0, "packet_loss_pct": 0.0}}
        self.assertAlmostEqual(self.est.calculate_itu_mos(ok)["r_factor"], 93.2, places=1)
        lossy = {"primary_latency": {"median_ms": 0.0, "jitter_ms": 0.0, "packet_loss_pct": 1.0}}
        self.assertAlmostEqual(self.est.calculate_itu_mos(lossy)["r_factor"], 93.2 - 95 / 5.3, places=1)

    def test_degraded_vodafone_hotspot_with_failed_speedtest(self):
        lan = {'gateway': {'ipv4': '10.172.9.33'}, 'primary_interface': {'type': 'Wi-Fi'}}
        wan = {'asn': 30722, 'reverse_dns': 'mob-83-225-140-156.net.vodafone.it'}
        perf = {'speed': {'valid': False, 'download_mbps': None, 'download_bytes': 100000},
                'gateway_latency': {'min_ms': 2},
                'primary_latency': {'min_ms': 40, 'median_ms': 65, 'iqr_ms': 15, 'jitter_ms': 20}}
        for bng in (None, {'min_ms': 40, 'median_ms': 65, 'iqr_ms': 15, 'is_responsive': True}):
            with self.subTest(bng=bng):
                result = self.est.estimate_physical_medium(lan, wan, perf, {'hop2_bng': bng})
                self.assertEqual(result['predicted_medium'], 'Mobile Cellular (4G LTE / 5G Mobile Hotspot)')
                self.assertGreaterEqual(result['confidence_pct'], 60)
                self.assertFalse(result['insufficient_data'])

    def test_dynamic_gateway_requires_radio_latency(self):
        for gateway in ('10.172.9.33', '172.17.9.129'):
            result = self.est.estimate_physical_medium({'gateway': {'ipv4': gateway}}, {},
                {'primary_latency': {'min_ms': 2, 'median_ms': 2.2}})
            self.assertEqual(result['scores_breakdown']['Mobile Cellular (4G LTE / 5G Mobile Hotspot)'], 0)

    def test_failed_or_small_speedtest_cannot_override_radio_evidence(self):
        for speed in ({'valid': False}, {'valid': True, 'bytes_transferred': 100000}):
            with self.subTest(speed=speed):
                result = self.est.estimate_physical_medium(
                    {'gateway': {'ipv4': '10.172.9.33'}},
                    {'reverse_dns': 'mob-83-225-140-156.net.vodafone.it'},
                    {'primary_latency': {'min_ms': 40, 'median_ms': 65},
                     'speed': dict(speed, download_mbps=900, upload_mbps=300)})
                self.assertIn('Mobile', result['predicted_medium'])
                self.assertGreaterEqual(result['confidence_pct'], 60)
                self.assertEqual(result['scores_breakdown']['FTTH (Fibra Ottica Pura GPON / XGS-PON)'], 0)

    def test_randomized_wifi_gateway_adds_only_conditional_evidence(self):
        lan = {'gateway': {'ipv4': '192.168.50.1',
                          'vendor': 'Indirizzo MAC privato/randomizzato (Locally Administered)'},
               'primary_interface': {'type': 'Wi-Fi'}}
        result = self.est.estimate_physical_medium(lan, {},
            {'primary_latency': {'min_ms': 40, 'median_ms': 65}})
        self.assertIn('Mobile', result['predicted_medium'])
        lan['primary_interface']['type'] = 'Ethernet'
        result = self.est.estimate_physical_medium(lan, {},
            {'primary_latency': {'min_ms': 40, 'median_ms': 65}})
        self.assertTrue(result['insufficient_data'])

    def test_mobile_rdns_matches_tokens_only(self):
        for hostname in ('mob-83.net.vodafone.it', 'mob.example.net', 'r-lte.example.net',
                         'r.hsupa.example.net', 'r-5g.example.net', 'fwa.example.net',
                         'dynamic.vodafone.it', 'pool.vodafone.it', 'pool.windtre.it',
                         'immobile.example.net', 'shelter.example.net', 'www.windtre.it'):
            result = self.est.estimate_physical_medium({}, {'reverse_dns': hostname}, {})
            expected = 0 if hostname.startswith(('immobile', 'shelter', 'www')) else 55
            self.assertEqual(result['scores_breakdown']['Mobile Cellular (4G LTE / 5G Mobile Hotspot)'], expected)

    def test_optical_guardrails_do_not_depend_on_medium_prediction(self):
        ixp = {'detected_ixp': 'Roma (Hub NaMeX)', 'ixp_city': 'Roma',
               'matched_hop_ip': '185.191.181.71', 'rtt_to_ixp_ms': 55, 'anycast_colo': 'FCO'}
        for rdns, bng, latency in (
            ('mob-83-225-140-156.net.vodafone.it', None, {'min_ms': 40}),
            ('', {'min_ms': 40, 'spread_ms': 12}, {'min_ms': 40}),
            ('', {'min_ms': 40, 'iqr_ms': 8}, {'min_ms': 40}),
            ('', None, {'min_ms': 40, 'median_ms': 65, 'jitter_ms': 20}),
        ):
            with self.subTest(rdns=rdns, bng=bng, latency=latency):
                wan = {'coordinates': {'latitude': 43.72, 'longitude': 10.4}, 'reverse_dns': rdns}
                perf = {'primary_latency': latency, 'gateway_latency': {'min_ms': 2}}
                result = self.est.estimate_optical_routing(wan, perf, dict(ixp, hop2_bng=bng),
                                                         'Indeterminato (dati insufficienti)')
                self.assertFalse(result['applicable'])
                self.assertIsNone(result['routing_efficiency_pct'])
                self.assertEqual(result['detour_rating'], 'Non applicabile')
                self.assertEqual(result['not_applicable_reason'],
                    'Non applicabile su collegamenti mobili o con latenza di accesso instabile/radio')

    def test_mos_insufficient_data(self):
        res = self.est.calculate_itu_mos({})
        self.assertTrue(res["insufficient_data"])
        self.assertIsNone(res["mos_score"])

    def test_routing_efficiency_not_applicable_on_hotspot(self):
        wan = {"coordinates": {"latitude": 45.5, "longitude": 9.2}, "nat": {"cgnat_detected": True}}
        perf = {"primary_latency": {"min_ms": 48.0}}
        res = self.est.estimate_optical_routing(wan, perf, None, "Mobile Cellular (4G LTE / 5G Mobile Hotspot)")
        self.assertIsNone(res["routing_efficiency_pct"])
        self.assertFalse(res["applicable"])

    def test_routing_efficiency_vpn_not_applicable(self):
        wan = {"coordinates": {"latitude": 41.9, "longitude": 12.5},
               "privacy_and_routing": {"is_vpn_or_proxy": True}}
        res = self.est.estimate_optical_routing(wan, {"primary_latency": {"min_ms": 30.0}})
        self.assertFalse(res["applicable"])

    def test_insufficient_data_medium(self):
        res = self.est.estimate_physical_medium({}, {}, {})
        self.assertTrue(res["insufficient_data"])
        self.assertLessEqual(res["confidence_pct"], 25.0)

    def test_asn_exact_match(self):
        wan = {"asn": "AS38612", "nat": {}}
        res = self.est.estimate_physical_medium({}, wan, {})
        self.assertEqual(res["scores_breakdown"]["FWA (Fixed Wireless Access / Eolo / Linkem)"], 0.0)

    def test_hop2_no_gap_between_4_2_and_5_5(self):
        ixp = {"hop2_bng": {"ip": "10.0.0.1", "min_ms": 4.8, "jitter_ms": 0.5, "is_responsive": True}}
        res = self.est.estimate_physical_medium({}, {}, {"primary_latency": {"min_ms": 6.0}}, ixp)
        self.assertGreater(res["scores_breakdown"]["FTTC / VDSL2 (Fibra Misto Rame)"], 0.0)


if __name__ == "__main__":
    unittest.main()
