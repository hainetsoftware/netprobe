"""Public-source regressions exercised with the repository's TIM FTTC capture."""

import asyncio
import copy
import json
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

import pytest
from textual.widgets import DataTable, Label, TabbedContent

from core.i18n import set_language
from core.ixp_analyzer import IXPAnalyzer
from core.peering_presence import network_identity
from tui.app import NetProbeTUIApp
from tui.views import format_routing_ixp


@pytest.fixture(autouse=True)
def italian_labels():
    set_language("it")
    try:
        yield
    finally:
        set_language()


NAMEX = "https://www.namex.it/namex-roma/"
MIX = "https://www.mix-it.net/asn-connessi/"
ROSTERS = {
    NAMEX: b"""<table><tr><td><a>TIM</a></td><td><strong>3269</strong></td><td>100G + 100G</td></tr>
    <tr><td>Telecom Italia Sparkle</td><td>6762</td><td>10G</td></tr>
    <tr><td>Wind Tre</td><td>1267</td><td>100G</td></tr>
    <tr><td>Private only</td><td>6453</td><td>MMR/PNI</td></tr>
    <tr><td>Pending</td><td>6454</td><td>pending</td></tr></table>""",
    MIX: b"""<div class="asnTableRow brxe-block brx-grid">
    <div><a>Telecom Italia</a></div><div><a>3269</a></div></div>""",
}
TIM = {"id": 14298, "asn": 3269, "org_id": 17704, "name": "Telecom Italia S.p.a."}
SPARKLE = {"id": 31, "asn": 6762, "name": "Telecom Italia Sparkle"}
EUROPE = {"id": 18, "name": "LINX LON1", "city": "London", "country": "GB", "region_continent": "Europe"}
WORLD = {"id": 1, "name": "Equinix Ashburn", "city": "Ashburn", "country": "US", "region_continent": "North America"}
PEERINGDB = {
    "net?asn__in=3269,6762": [TIM, SPARKLE],
    "net?org_id=17704": [TIM],
    # AS3269 has no network-to-exchange rows in PeeringDB.
    "netixlan?asn__in=3269,6762": [{"ix_id": row["id"], "asn": 6762} for row in (WORLD, EUROPE)],
    "ix?id__in=1,18": [WORLD, EUROPE],
    "netfac?net_id__in=14298,31": [{"net_id": 31, "fac_id": 1}, {"net_id": 999, "fac_id": 2}],
    "fac?id__in=1&fields=id,name,city,country,region_continent": [
        {**WORLD, "name": "Equinix DC1-DC15,DC21-DC22 - Ashburn"},
    ],
}


@pytest.fixture
def tim_capture():
    return json.loads((Path(__file__).parent / "fixtures" / "real_wifi_fttc.anon.json").read_text())


def load_tim_report(tmp_path, capture, failed_sources=(), responses=PEERINGDB):
    def response(request, **kwargs):
        url = request.full_url
        key = url.split("/api/", 1)[-1]
        if key in failed_sources:
            raise URLError("fixture source unavailable")
        if url in ROSTERS:
            return BytesIO(ROSTERS[url])
        return BytesIO(json.dumps({"data": responses[key]}).encode())

    analyzer = IXPAnalyzer(str(tmp_path))
    with patch("urllib.request.urlopen", side_effect=response):
        lookup = analyzer.get_peeringdb_for_asn(3269)
    ixp = capture["ixp"]
    capture["ixp"] = analyzer.reclassify_offline(
        capture["wan"], ixp["traceroute_hops"], hop2_metrics=ixp.get("hop2_bng"), peeringdb_info=lookup,
    )
    return lookup


def test_tim_membership_and_facility_evidence(tmp_path, tim_capture):
    lookup = load_tim_report(tmp_path, tim_capture)
    assert not lookup["netixlan"]
    assert not lookup["netfac"]
    presence = tim_capture["ixp"]["network_presence"]
    assert presence["unavailable"] == []
    exchanges = {row["name"]: row["participants"] for row in presence["exchange_groups"]["italy"]}
    assert [(p["name"], p["asn"], p["sources"][0]["url"]) for p in exchanges["Namex Roma"]] == [
        ("TIM", 3269, NAMEX), ("Telecom Italia Sparkle", 6762, NAMEX),
    ]
    mix, = exchanges["MIX Milano"]
    assert (mix["name"], mix["asn"], mix["sources"][0]["url"]) == ("Telecom Italia", 3269, MIX)
    facilities = presence["facility_groups"]
    assert facilities["italy"] == []
    assert [(row["asn"], row["kind"]) for row in facilities["europe"]] == [(6762, "pop")]
    assert {row["kind"] for row in facilities["world"]} == {"facility", "pop"}
    assert {row["asn"] for row in facilities["world"]} == {6762}
    assert presence["related_networks"][0]["relationship"] == "backbone"
    assert not tim_capture["ixp"]["peeringdb_facilities"]


def test_peeringdb_and_exchange_sources_merge_by_asn(tmp_path, tim_capture):
    responses = copy.deepcopy(PEERINGDB)
    responses["netixlan?asn__in=3269,6762"].append({"ix_id": 121, "asn": 6762})
    responses["ix?id__in=1,121,18"] = [WORLD, EUROPE, {"id": 121, "name": "Namex Rome"}]
    load_tim_report(tmp_path, tim_capture, responses=responses)
    rows = tim_capture["ixp"]["network_presence"]["exchange_groups"]["italy"]
    namex, = [row for row in rows if row["ix_id"] == 121]
    assert [p["asn"] for p in namex["participants"]] == [3269, 6762]
    assert [s["name"] for s in namex["participants"][1]["sources"]] == ["PeeringDB", "Namex"]


@pytest.mark.parametrize("fail_mix", [False, True])
def test_ixp_keyboard_navigation_with_captured_tim_line(tmp_path, tim_capture, fail_mix):
    failed = (MIX, "netfac?net_id__in=14298,31") if fail_mix else ()
    load_tim_report(tmp_path, tim_capture, failed)
    app = NetProbeTUIApp(initial_data=tim_capture, auto_scan=False)
    async def navigate():
        async with app.run_test(size=(150, 46)) as pilot:
            await pilot.press("8")
            assert app.query_one(TabbedContent).active == "tab-ixp"
            assert "TIM (Telecom Italia S.p.A.) · AS3269" in str(app.query_one("#presence-access", Label).content)
            assert "AS6762 Telecom Italia Sparkle (backbone correlato)" in str(
                app.query_one("#presence-related", Label).content)
            table = app.query_one("#table-peeringdb", DataTable)
            italy = {str(row[0]): row for row in (table.get_row_at(i) for i in range(table.row_count))}
            assert str(italy["Namex Roma"][3]) == "AS3269 TIM (accesso), AS6762 Telecom Italia Sparkle (backbone correlato)"
            assert "Namex" in str(italy["Namex Roma"][4])
            assert ("MIX Milano" in italy) != fail_mix
            assert app.query_one("#table-presence-facilities-italy", DataTable).row_count == 0
            gap = app.query_one("#gap-table-presence-facilities-italy", Label)
            assert "Nessun dato su strutture o PoP" in str(gap.content)
            europe = app.query_one("#table-presence-facilities-europe", DataTable)
            assert "AS6762 Telecom Italia Sparkle" in str(europe.get_row_at(0)[3])
            assert str(europe.get_row_at(0)[4]) == "PoP documentato"
            world = app.query_one("#table-presence-facilities-world", DataTable)
            assert any(str(world.get_row_at(i)[1]) == "Santiago" for i in range(world.row_count))
            notes = str(app.query_one("#presence-notes", Label).content)
            assert "Le adesioni IXP non confermano il transito" in notes
            assert ("Fonti non disponibili · PeeringDB (adesioni a strutture), MIX" in notes) == fail_mix

    asyncio.run(navigate())

    plain = "\n".join(line for line, _ in format_routing_ixp(tim_capture))
    assert "Namex Roma | Roma | IT | AS3269 TIM" in plain
    assert NAMEX in plain
    assert "Nessun dato su strutture o PoP" in plain


def test_failed_refresh_keeps_last_verified_sources(tmp_path, tim_capture):
    load_tim_report(tmp_path, tim_capture)
    cache = tmp_path / "peeringdb_cache.json"
    records = json.loads(cache.read_text())
    records["3269"]["timestamp"] = 0
    cache.write_text(json.dumps(records))
    load_tim_report(tmp_path, tim_capture, [MIX, "netfac?net_id__in=14298,31"])
    presence = tim_capture["ixp"]["network_presence"]
    assert presence["cached_sources"] == ["PeeringDB (adesioni a strutture)", "MIX"]
    assert any(row["name"] == "MIX Milano" for row in presence["exchange_groups"]["italy"])
    assert any(row["kind"] == "facility" for row in presence["facility_groups"]["world"])


def test_access_isp_uncertainty():
    assert network_identity({"asn": "AS3269 / AS6762", "isp": "TIM"}, {}).startswith("ISP di accesso incerto")
    assert network_identity({"asn": "AS3269", "privacy_and_routing": {"is_vpn_or_proxy": True}}, {}).startswith(
        "ISP di accesso incerto")
