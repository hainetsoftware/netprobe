"""Resolve the process language before NetProbe imports optional dependencies."""
import locale
import os
import re
import subprocess
import sys
from functools import lru_cache

from core.messages import ENGLISH, ITALIAN


def _primary(value):
    return re.split(r"[-_.@]", (value or "").strip().lower(), maxsplit=1)[0]


def _native_locale(platform):
    if platform == "win32":
        try:
            import ctypes

            kernel = ctypes.windll.kernel32
            buffer = ctypes.create_unicode_buffer(85)
            get_locale = getattr(kernel, "GetUserDefaultLocaleName", None)
            if get_locale and get_locale(buffer, len(buffer)):
                return buffer.value
            return {0x10: "it", 0x09: "en"}.get(kernel.GetUserDefaultUILanguage() & 0x3ff)
        except (AttributeError, OSError):
            return None
    if platform == "darwin":
        for key in ("AppleLanguages", "AppleLocale"):
            try:
                value = subprocess.check_output(
                    ["/usr/bin/defaults", "read", "-g", key],
                    stderr=subprocess.DEVNULL, timeout=0.5, text=True,
                )
            except (OSError, subprocess.SubprocessError, UnicodeError):
                continue
            match = re.search(r'[A-Za-z]{2,3}(?:[-_][A-Za-z0-9]+)*', value)
            if match:
                return match.group()
    return None


def resolve_language(environ=None, platform=None):
    environ = os.environ if environ is None else environ
    platform = sys.platform if platform is None else platform
    for name in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = environ.get(name, "").strip()
        if value:
            return "it" if _primary(value) == "it" else "en"

    # Prefer the message category. Python can coerce LC_CTYPE to C.UTF-8.
    category = getattr(locale, "LC_MESSAGES", locale.LC_CTYPE)
    try:
        language = _primary(locale.getlocale(category)[0])
    except (ValueError, locale.Error):
        language = ""
    if language and language not in {"c", "posix"}:
        return "it" if language in {"it", "italian"} else "en"
    return "it" if _primary(_native_locale(platform)) == "it" else "en"


@lru_cache(maxsize=1)
def _startup_language():
    return resolve_language()


_language_override = None


def get_language():
    return _language_override or _startup_language()


def set_language(language=None):
    """Override the language for tests, or restore automatic selection."""
    global _language_override
    if language not in (None, "en", "it"):
        raise ValueError(language)
    _language_override = language


def t(message, *args):
    """Translate a source message and apply its numbered format fields."""
    catalog = ITALIAN if get_language() == "it" else ENGLISH
    translated = catalog.get(str(message), message)
    return translated.format(*args) if args else translated
