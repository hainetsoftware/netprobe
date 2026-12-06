"""Collect and display public presence separately from measured routing evidence."""

from core.i18n import t

import re
import urllib.request
from html.parser import HTMLParser


IXP_REGIONS = (
    ("italy", 'Italia'),
    ("europe", 'Europa fuori Italia'),
    ("world", 'Resto del mondo'),
)
PRESENCE_REGIONS = (*IXP_REGIONS, ("unlocated", 'Località non classificata'))
PRESENCE_TITLES = {
    "exchange_groups": 'Presenza IXP',
    "facility_groups": 'Strutture di interconnessione e PoP',
}
COVERAGE_NOTE = 'PeeringDB ha copertura variabile; gli elenchi IXP integrativi coprono Namex Roma e MIX Milano.'
EVIDENCE_NOTE = "Le adesioni IXP non confermano il transito del traffico, una struttura o un PoP dell'operatore."

RELATED_NETWORKS = {
    3269: {6762: {
        "name": "Telecom Italia Sparkle",
        "relationship": "backbone",
        "source": "https://www.gruppotim.it/en/press-archive/corporate/2025/PR-TIM-Sale-of-Sparkle.html",
    }},
}

# Use the PeeringDB IX ID when the exchange publishes the list for that IX.
EXCHANGE_LISTS = (
    ("Namex", "https://www.namex.it/namex-roma/", 121, "Namex Roma", "Roma", "table"),
    ("MIX", "https://www.mix-it.net/asn-connessi/", 35, "MIX Milano", "Milano", "asnTableRow"),
)

# Operator announcements identifying these PoPs and their IP backbone.
DOCUMENTED_POPS = (
    (6762, "Ascenty", "Santiago", "CL", "South America",
     "https://www.tisparkle.com/node/1131"),
    (6762, "Digita Data Center", "Helsinki", "FI", "Europe",
     "https://www.tisparkle.com/media/press-release/sparkle-expands-its-reach-europe-new-point-presence-helsinki"),
)


class ExchangeRoster(HTMLParser):
    """Read participant names and ASNs from HTML table or grid rows."""

    def __init__(self, layout):
        super().__init__()
        self.layout = layout
        self.records = []
        self.cells = []
        self.depth = 0
        self.in_cell = False

    def handle_starttag(self, tag, attrs):
        if self.layout == "table":
            if tag == "tr":
                self.depth = 1
                self.cells = []
            elif tag == "td" and self.depth:
                self.cells.append("")
                self.in_cell = True
        elif tag == "div":
            if self.depth:
                self.depth += 1
            elif self.layout in (dict(attrs).get("class") or "").split():
                self.depth = 1
                self.cells = []
        elif tag == "a" and self.depth:
            self.cells.append("")
            self.in_cell = True

    def handle_endtag(self, tag):
        if self.layout == "table":
            if tag == "td":
                self.in_cell = False
            elif tag == "tr" and self.depth:
                self.depth = 0
                self.finish_row()
        elif tag == "a":
            self.in_cell = False
        elif tag == "div" and self.depth:
            self.depth -= 1
            if not self.depth:
                self.finish_row()

    def handle_data(self, data):
        if self.in_cell and self.cells:
            self.cells[-1] += data

    def finish_row(self):
        self.in_cell = False
        cells = [" ".join(cell.split()) for cell in self.cells]
        if len(cells) < 2 or not cells[0] or not re.fullmatch(r"(?:AS)?[0-9]+", cells[1], re.I):
            return
        # The Namex list also includes pending ports and private/MMR-only connections.
        if self.layout == "table" and (len(cells) < 3 or not re.search(r"\b\d+\s*[GMT]\b", cells[2], re.I)):
            return
        self.records.append((int(re.sub(r"^AS", "", cells[1], flags=re.I)), cells[0]))


def exchange_roster(source, asns):
    label, url, ix_id, name, city, layout = source
    parser = ExchangeRoster(layout)
    req = urllib.request.Request(url, headers={"User-Agent": "NetProbe/2.0 (Network Peering Intelligence)"})
    with urllib.request.urlopen(req, timeout=6) as response:
        parser.feed(response.read().decode("utf-8"))
    if not parser.records:
        raise ValueError(f"Empty or unrecognized {label} roster")
    exchange = {"name": name, "city": city, "country": "IT", "region_continent": "Europe"}
    memberships = [
        {"ix_id": ix_id, "asn": asn, "participant": participant, "source": {"name": label, "url": url}}
        for asn, participant in parser.records if asn in asns
    ]
    return ix_id, exchange, memberships


def peeringdb_source(asn):
    return {"name": "PeeringDB", "url": f"https://www.peeringdb.com/asn/{asn}"}


def region_for(country, continent):
    if country == "IT":
        return "italy"
    if not country or not continent:
        return "unlocated"
    return "europe" if continent == "Europe" else "world"


def empty_groups():
    return {key: [] for key, _ in PRESENCE_REGIONS}


def group_exchanges(memberships, exchanges, networks):
    """Deduplicate exchanges by ID and memberships by ASN, preserving each source."""
    by_id = {}
    for member in memberships:
        ix_id, asn = member.get("ix_id"), member.get("asn")
        if asn not in networks or not ix_id or member.get("operational") is False or member.get("status", "ok") != "ok":
            continue
        exchange = exchanges.get(ix_id, {})
        row = by_id.setdefault(ix_id, {
            "ix_id": ix_id,
            "name": exchange.get("name") or member.get("name") or f"IX {ix_id}",
            "city": exchange.get("city"),
            "country": exchange.get("country"),
            "participants": {},
        })
        network = networks[asn]
        name = member.get("participant") or network.get("name")
        participant = row["participants"].setdefault(asn, {"asn": asn, **network, "sources": []})
        if member.get("participant"):
            participant["name"] = name
        source = {**(member.get("source") or peeringdb_source(asn)), "participant": name}
        if source not in participant["sources"]:
            participant["sources"].append(source)

    groups = empty_groups()
    for row in sorted(by_id.values(), key=lambda item: (item["name"].casefold(), item["ix_id"])):
        continent = exchanges.get(row["ix_id"], {}).get("region_continent")
        row["participants"] = [p for _, p in sorted(row["participants"].items())]
        groups[region_for(row["country"], continent)].append(row)
    return groups


def group_facilities(netfac, facilities, networks):
    groups = empty_groups()
    seen = set()
    for member in netfac:
        asn, fac_id = member["asn"], member.get("fac_id")
        if not fac_id or (asn, fac_id) in seen or member.get("status", "ok") != "ok":
            continue
        seen.add((asn, fac_id))
        facility = facilities.get(fac_id) or member
        country = facility.get("country")
        groups[region_for(country, facility.get("region_continent"))].append({
            "kind": "facility", "name": facility.get("name"), "city": facility.get("city"),
            "country": country, "asn": asn, "network": networks[asn],
            "sources": [peeringdb_source(asn)],
        })
    for asn, name, city, country, continent, url in DOCUMENTED_POPS:
        if asn in networks:
            groups[region_for(country, continent)].append({
                "kind": "pop", "name": name, "city": city, "country": country, "asn": asn,
                "network": networks[asn], "sources": [{"name": "Sparkle", "url": url}],
            })
    for rows in groups.values():
        rows.sort(key=lambda row: ((row["city"] or "").casefold(), (row["name"] or "").casefold(), row["asn"]))
    return groups


def access_asn(wan):
    match = re.fullmatch(r"(?:AS)?([1-9][0-9]*)", str(wan.get("asn") or "").strip(), re.I)
    return int(match[1]) if match else None


def network_identity(wan, presence):
    asn = access_asn(wan)
    name = wan.get("isp") or presence.get("access_name")
    if asn == 3269 and (not name or "telecom italia" in name.casefold()):
        name = f"TIM ({name})" if name else "TIM"
    masked = (wan.get("privacy_and_routing") or {}).get("is_vpn_or_proxy")
    network = " · ".join(part for part in (name, f"AS{asn}" if asn else "") if part)
    if not asn or masked:
        return t('ISP di accesso incerto') + (t(' · rete WAN rilevata {0}', network) if network else "")
    return t('ISP di accesso rilevato · {0}', network)


def participant_name(item):
    labels = {
        "access": t('accesso'), "backbone": t('backbone correlato'), "related": t('rete correlata'),
        "affiliate": t('affiliata'),  # Existing exports
    }
    name = f"AS{item['asn']} {item.get('name') or ''}".rstrip()
    label = labels.get(item.get("relationship"))
    return f"{name} ({label})" if label else name


def related_display(presence):
    names = [participant_name(item) for item in presence.get("related_networks", [])]
    return t('Reti correlate · ') + ", ".join(names) if names else ""


def presence_display(ixp):
    """Read current reports and retain the limited exchange evidence in older reports."""
    if "network_presence" in ixp:
        return ixp["network_presence"]
    exchanges = ixp.get("peeringdb_exchange_groups") or {"unlocated": ixp.get("peeringdb_facilities") or []}
    return {"exchange_groups": exchanges, "facility_groups": {}, "availability": "legacy"}


def presence_notes(presence):
    notes = [t(COVERAGE_NOTE), t(EVIDENCE_NOTE)]
    missing = presence.get("unavailable") or []
    if missing:
        notes.append(t('Fonti non disponibili · ') + ", ".join(map(t, missing)))
    cached = presence.get("cached_sources") or []
    if cached:
        notes.append(t('Ultimi dati verificati in cache · ') + ", ".join(map(t, cached)))
    if presence.get("availability") == "legacy":
        notes.append(t('Il report non contiene una verifica aggiornata delle adesioni, delle strutture o dei PoP.'))
    return notes


def empty_presence(kind, asn, has_rows=False):
    evidence = t('adesioni IXP') if kind == "exchange_groups" else t('strutture o PoP')
    if not asn:
        return t("Nessun dato per l'ISP di accesso · ASN non rilevato.")
    if has_rows:
        return t('Nessun dato su {0} per AS{1} nelle fonti disponibili.', evidence, asn)
    return t('Nessun dato su {0} nelle fonti disponibili per questa area.', evidence)


def exchange_row(exchange):
    participants = ", ".join(participant_name(item) for item in exchange.get("participants", []))
    return (exchange["name"], exchange.get("city") or "-", exchange.get("country") or "-", participants or "-")


def facility_row(facility):
    kind = t('PoP documentato') if facility["kind"] == "pop" else t('Interconnessione')
    return (facility.get("name") or "-", facility.get("city") or "-", facility.get("country") or "-",
            participant_name({"asn": facility["asn"], **facility["network"]}), kind)


def row_sources(row):
    return [source for participant in row.get("participants", [row])
            for source in participant.get("sources", [])]


def presence_sections(presence, asn):
    for region, label in PRESENCE_REGIONS:
        for kind, title in PRESENCE_TITLES.items():
            rows = presence.get(kind, {}).get(region, [])
            if region == "unlocated" and not rows:
                continue
            gap = (""
                   if has_access_presence(kind, rows, asn)
                   else empty_presence(kind, asn, bool(rows)))
            yield region, kind, f"{t(title)} · {t(label)}", rows, gap


def format_presence_rows(wan, ixp):
    presence = presence_display(ixp)
    yield network_identity(wan, presence), "bold_white"
    related = related_display(presence)
    if related:
        yield related, "normal"
    for note in presence_notes(presence):
        yield note, "dim"
    sources = {}

    def references(record):
        numbers = []
        for source in record.get("sources", []):
            key = source["name"], source["url"]
            number = sources.setdefault(key, len(sources) + 1)
            if number not in numbers:
                numbers.append(number)
        return "".join(f" [{number}]" for number in numbers)

    for _, kind, title, rows, gap in presence_sections(presence, access_asn(wan)):
        yield title, "bold_yellow"
        for row in rows:
            if kind == "exchange_groups":
                cells = exchange_row(row)[:3]
                members = [participant_name(p) + references(p) for p in row.get("participants", [])]
                yield "  " + " | ".join((*cells, ", ".join(members) or "-")), "normal"
            else:
                yield "  " + " | ".join(facility_row(row)) + references(row), "normal"
        if gap:
            yield f"  {gap}", "dim"
    for (name, url), number in sources.items():
        yield f"  [{number}] {name} · {url}", "dim"


def has_access_presence(kind, rows, asn):
    if kind == "exchange_groups":
        return any(p["asn"] == asn for row in rows for p in row.get("participants", []))
    return any(row["asn"] == asn for row in rows)
