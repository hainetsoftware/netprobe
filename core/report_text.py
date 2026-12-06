"""Translate known NetProbe-authored prose from current and saved reports."""
import re
from functools import lru_cache

from core.i18n import get_language, t
from core.messages import REPORT_PATTERNS

_FIELD = re.compile(r"\{(\d+)\}")


@lru_cache(maxsize=1)
def _patterns():
    patterns = []
    for source, translation in REPORT_PATTERNS.items():
        fields = _FIELD.split(source)
        pattern = "(.*?)".join(re.escape(fields[index]) for index in range(0, len(fields), 2))
        patterns.append((r"^" + pattern + r"$", translation))
    return patterns


def web_patterns():
    return _patterns() if get_language() == "en" else []


@lru_cache(maxsize=1)
def _compiled_patterns():
    return [(re.compile(pattern), translation) for pattern, translation in _patterns()]


def report_text(value):
    """Call on authored display fields. Unknown values retain their original text."""
    if not isinstance(value, str):
        return value
    value = str(value)
    translated = t(value)
    if translated != value or get_language() != "en":
        return translated
    for pattern, translation in _compiled_patterns():
        match = pattern.fullmatch(value)
        if match:
            return translation.format(*(report_text(part) for part in match.groups()))
    return value


# Access summaries in older saved reports contain compound measurement lines.
# Translate the label at the start of each field and preserve measured values.
_ACCESS_FIELDS = (
    "Generazione", "Canale", "Rumore", "Velocità TX", "Occupazione",
    "Velocità negoziata", "Mezzo", "Tecnologia", "banda", "picco",
)
_ACCESS_SECTIONS = ("Wi-Fi", "Ethernet", "Cellulare", "Gateway locale", "Primo salto operatore", "Internet", "Download", "Upload")


def access_line(line):
    heading, separator, details = line.partition(" · ")
    if not separator or heading not in _ACCESS_SECTIONS:
        return report_text(line)
    for label in _ACCESS_FIELDS:
        details = re.sub(r"(^|, )" + re.escape(label) + r" ", lambda m: m[1] + t(label) + " ", details)
    return t(heading) + separator + details
