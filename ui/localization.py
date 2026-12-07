"""Translate Textual's class-level binding descriptions per UI instance."""
from dataclasses import replace

from core.i18n import t

THEME_LABELS = {
    'midnight-slate': 'Midnight Slate',
    'monochrome-light': 'Monochrome Light',
    'oled-black': 'OLED Black',
    'nordic-frost': 'Nordic Frost',
    'daylight-paper': 'Daylight Paper',
    'obsidian-contrast': 'High-Contrast Dark',
}


def theme_label(theme):
    return t(THEME_LABELS[theme])


def localize_bindings(widget):
    bindings = widget._bindings
    # Textual gives each widget its own map but initially shares binding lists.
    bindings.key_to_bindings = {
        key: [replace(binding, description=t(binding.description)) for binding in group]
        for key, group in bindings.key_to_bindings.items()
    }
