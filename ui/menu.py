"""Management modal shared by the idle and results dashboard."""
import time
import sqlite3
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label

from core.i18n import t
from core.storage import THEMES
from ui.localization import localize_bindings, theme_label


class ManagementMenu(ModalScreen):
    BINDINGS = [Binding('q', 'close', 'Return'), Binding('escape', 'close', 'Return'),
                Binding('o', 'open_db', 'Open Database Directory'),
                Binding('O', 'open_db', show=False),
                *[Binding(str(n), f'choose({n})', show=False) for n in range(1, 6)]]
    DEFAULT_CSS = '''
    ManagementMenu { align: center middle; background: $background 80%; }
    ManagementMenu > VerticalScroll {
        width: 104; max-width: 96%; height: auto; max-height: 95%;
        border: solid $primary; background: $surface; padding: 1 1;
        scrollbar-size-vertical: 1; scrollbar-color: $primary;
    }
    ManagementMenu #management-title {
        color: $primary; text-style: bold;
    }
    ManagementMenu #management-status {
        width: 100%; margin: 1 0; padding: 0 1;
        background: $background; border: solid $panel;
    }
    ManagementMenu Button {
        width: 100%; height: 1; min-width: 0; margin: 0;
        border: none; border-top: none !important; border-bottom: none !important;
        border-left: heavy $surface !important;
        background: $surface; color: $text; text-style: none !important;
        text-align: left; content-align: left middle; padding: 0 1;
    }
    ManagementMenu Button:hover {
        background: $panel;
    }
    ManagementMenu Button:focus, ManagementMenu Button:focus:hover {
        border-left: heavy $warning !important; background: $panel; text-style: bold !important;
    }
    ManagementMenu #manage-4, ManagementMenu .message-warning { color: $warning; }
    ManagementMenu #manage-5, ManagementMenu .message-error { color: $error; }
    ManagementMenu .message-success { color: $success; }
    ManagementMenu #theme-choices {
        grid-size: 2; grid-rows: 1; grid-gutter: 0 1;
        height: auto; display: none; margin: 0 1;
    }
    ManagementMenu #theme-choices.visible { display: block; }
    ManagementMenu.wide #theme-choices { grid-size: 3; }
    ManagementMenu #theme-choices Button { color: $text-muted; }
    ManagementMenu #theme-choices Button.selected { color: $primary; text-style: bold !important; }
    ManagementMenu #management-message { width: 100%; }
    ManagementMenu #management-actions {
        height: 1; margin-top: 1; background: $background;
    }
    ManagementMenu #management-actions Button { width: 1fr; background: $background; }
    ManagementMenu #management-actions Button:focus { background: $panel; }
    ManagementMenu #management-actions #manage-close { width: 53%; text-align: right; }
    '''

    def __init__(self, storage):
        super().__init__()
        localize_bindings(self)
        self.storage = storage
        self.confirm_action = None

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Label(t('NetProbe MANAGEMENT & CACHE CONTROL'), id='management-title', markup=False)
            yield Label('', id='management-status', markup=False)
            for n, text in enumerate((t('Select UI Theme'), t('Clean Invalids (timed-out or corrupt runs)'),
                                      t('Export Anonymized Dataset (JSONL)'), t('Reset Telemetry Cache (keep config)'),
                                      t('Factory Reset (all data and settings)')), 1):
                yield Button(Text(f'[{n}] {text}'), id=f'manage-{n}')
                if n == 1:
                    yield self._theme_choices()
            yield Label('', id='management-message', markup=False)
            with Horizontal(id='management-actions'):
                yield Button(Text(t('[o] Open Database Folder')), id='manage-open-db')
                yield Button(Text(t('[q / Esc] Return to Diagnostics')), id='manage-close')

    def _theme_choices(self):
        return Grid(
            *(Button(self._theme_option(theme), id=f'select-{theme}') for theme in THEMES),
            id='theme-choices',
        )

    def _theme_option(self, theme):
        palette = self.app.get_theme(theme)
        indicator = '●' if self.app.theme == theme else '○'
        label = Text(f'{indicator} {theme_label(theme)} ')
        label.append('▪', style=f'{palette.primary} on {palette.background}')
        label.append('▪', style=f'{palette.background} on {palette.primary}')
        return label

    def on_resize(self, event):
        self.set_class(event.size.width >= 104, 'wide')

    def _refresh_theme_choices(self):
        for theme in THEMES:
            button = self.query_one(f'#select-{theme}', Button)
            button.label = self._theme_option(theme)
            button.set_class(self.app.theme == theme, 'selected')

    def on_mount(self):
        self.query_one('#manage-1', Button).focus()
        self._refresh_theme_choices()
        self.refresh_status()
        self.set_interval(1.0, self.refresh_status)

    def refresh_status(self):
        try:
            s = self.storage.status()
        except (OSError, sqlite3.Error) as error:
            self.query_one('#management-status', Label).update(t('Cache unavailable: {0}', error))
            return
        self.query_one('#management-status', Label).update(
            t('Database Path: {0}\nDatabase Size: {1} KB\nCached Runs: {2} total ({3} clean, {4} congested)\nActive Theme: {5}',
              s['path'], s['size_kb'], s['total'], s['clean'], s['congested'], theme_label(self.app.theme)))

    def _show_message(self, text, severity=''):
        message = self.query_one('#management-message', Label)
        message.set_classes(f'message-{severity}' if severity else '')
        message.update(text)

    def action_close(self):
        self.dismiss()

    def action_open_db(self):
        self.confirm_action = None
        try:
            opened = self.storage.open_storage_dir()
        except OSError as error:
            self._show_message(t('[FAIL] Management action failed: {0}', error), 'error')
            return
        if opened:
            self._show_message(t('[NetProbe] Cartella aperta nel file manager.'), 'success')
        else:
            self._show_message(t('[NetProbe] Impossibile aprire la cartella del database.'), 'error')

    def action_choose(self, choice):
        try:
            self._choose(choice)
        except (OSError, sqlite3.Error) as error:
            self._show_message(t('[FAIL] Management action failed: {0}', error), 'error')

    def _choose(self, choice):
        if choice in (4, 5) and self.confirm_action != choice:
            self.confirm_action = choice
            self._show_message(t('[WARN] Press the same action again to confirm deletion. Any other action cancels.'), 'warning')
            return
        self.confirm_action = None
        if choice == 1:
            self.query_one('#manage-1', Button).focus()
            self.query_one('#theme-choices').toggle_class('visible')
            self._show_message('')
        elif choice == 2:
            self._show_message(t('[OK] Removed {0} invalid runs.', self.storage.clean_invalids()), 'success')
        elif choice == 3:
            path = self.storage.db_path.parent / f'netprobe_dataset_{time.time_ns()}.jsonl'
            count = self.storage.export_anonymized(path)
            self._show_message(t('[OK] Exported {0} runs: {1}', count, path), 'success')
        elif choice == 4:
            self.storage.reset_telemetry()
            self._show_message(t('[OK] Telemetry cache cleared.'), 'success')
        elif choice == 5:
            self.storage.factory_reset()
            self.app.theme = self.storage.get_theme()
            self._refresh_theme_choices()
            self._show_message(t('[OK] All cached data and settings cleared.'), 'success')
        self.refresh_status()

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        identifier = event.button.id or ''
        if identifier == 'manage-close':
            self.dismiss()
        elif identifier == 'manage-open-db':
            self.action_open_db()
        elif identifier.startswith('select-'):
            self.confirm_action = None
            theme = identifier[len('select-'):]
            try:
                self.storage.set_theme(theme)
                self.app.theme = theme
                self._refresh_theme_choices()
                self._show_message('')
                self.refresh_status()
            except (OSError, sqlite3.Error) as error:
                self._show_message(t('[FAIL] Could not save theme: {0}', error), 'error')
        elif identifier.startswith('manage-'):
            self.action_choose(int(identifier.split('-')[1]))
