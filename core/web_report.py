"""Build the same localized dashboard for HTTP responses and offline reports."""
import html
import json
import re
from pathlib import Path

from core.i18n import get_language, t
from core.messages import ENGLISH, ITALIAN
from core.report_text import web_patterns

STATIC_DIR = Path(__file__).resolve().parents[1] / "old" / "gui" / "web" / "static"


def _script_json(value):
    # A report value may contain literal HTML such as a router's server banner.
    return json.dumps(value, ensure_ascii=True).replace("<", r"\u003c")


def render_dashboard(report=None):
    """Render the checked-in dashboard template with the session's language."""
    source = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    language = get_language()
    source = source.replace('<html lang="it">', f'<html lang="{language}">', 1)

    # The static template has no inline script or style. Translate each text
    # node independently so decorations, controls, and element IDs stay intact.
    def localize_node(match):
        value = match[1]
        text = value.strip()
        if not text:
            return match[0]
        translated = t(html.unescape(text))
        return ">" + value.replace(text, html.escape(translated, quote=False), 1) + "<"

    source = re.sub(r">([^<>]+)<", localize_node, source)
    catalog = ITALIAN if language == "it" else ENGLISH
    settings = (
        f"window.NETPROBE_LOCALE = {_script_json(language)};\n"
        f"window.NETPROBE_I18N = {_script_json(catalog)};\n"
        f"window.NETPROBE_REPORT_PATTERNS = {_script_json(web_patterns())};"
    )
    scripts = f"<script>\n{settings}\n</script>"
    if report is None:
        scripts += '\n<script src="/static/app.js"></script>'
    else:
        css = (STATIC_DIR / "style.css").read_text(encoding="utf-8")
        js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
        source = source.replace('<link rel="stylesheet" href="/static/style.css">', f"<style>\n{css}\n</style>")
        scripts += f"\n<script>window.PRELOADED_NETPROBE_DATA = {_script_json(report)};</script>"
        scripts += f"\n<script>\n{js}\n</script>"
    return source.replace('<script src="/static/app.js"></script>', scripts, 1)
