"""Management modal shared by the idle and results dashboard."""
from core.i18n import t
from ui.localization import localize_bindings

import time
import sqlite3
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label
from core.storage import THEMES


class ManagementMenu(ModalScreen):
    BINDINGS = [Binding('q', 'close', 'Return'), Binding('escape', 'close', 'Return'),
                Binding('o', 'open_db', 'Open Database Directory'),
                Binding('O', 'open_db', show=False),
                *[Binding(str(n), f'choose({n})', show=False) for n in range(1, 6)]]
    DEFAULT_CSS = '''
    ManagementMenu { align: center middle; }
    ManagementMenu > VerticalScroll {
        width: 80; max-width: 95%; height: auto; max-height: 95%;
        border: solid $primary; background: $surface; padding: 1 2;
    }
    ManagementMenu Button { width: 100%; margin-top: 1; }
    ManagementMenu #management-status { margin: 1 0; }
    ManagementMenu #theme-choices { height: auto; display: none; }
    ManagementMenu #theme-choices.visible { display: block; }
    '''

    def __init__(self, storage):
        super().__init__()
        localize_bindings(self)
        self.storage = storage
        self.confirm_action = None

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Label(t('NetProbe MANAGEMENT & CACHE CONTROL'), markup=False)
            yield Label('', id='management-status', markup=False)
            for n, text in enumerate((t('Select UI Theme'), t('Clean Invalids (timed-out or corrupt runs)'),
                                      t('Export Anonymized Dataset (JSONL)'), t('Reset Telemetry Cache (keep config)'),
                                      t('Factory Reset (all data and settings)')), 1):
                yield Button(f'[{n}] {text}', id=f'manage-{n}')
            with Vertical(id='theme-choices'):
                for theme in THEMES:
                    yield Button(theme, id=f'select-{theme}')
            yield Label('', id='management-message', markup=False)
            yield Button(t('[o] Open Database Directory in File Manager'), id='manage-open-db')
            yield Button(t('[q] Return to Diagnostics'), id='manage-close')

    def on_mount(self):
        self.refresh_status()
        self.set_interval(1.0, self.refresh_status)

    def refresh_status(self):
        try:
            s = self.storage.status()
        except (OSError, sqlite3.Error) as error:
            self.query_one('#management-status', Label).update(t('Cache unavailable: {0}', error))
            return
        self.query_one('#management-status', Label).update(
            t('Database Path: {0}\nDatabase Size: {1} KB\nCached Runs: {2} total ({3} clean, {4} congested)\nActive Theme: {5}', s['path'], s['size_kb'], s['total'], s['clean'], s['congested'], s['theme']))

    def action_close(self):
        self.dismiss()

    def action_open_db(self):
        self.confirm_action = None
        opened = self.storage.open_storage_dir()
        self.query_one('#management-message', Label).update(
            t('[NetProbe] Cartella aperta nel file manager.') if opened else
            t('[NetProbe] Impossibile aprire la cartella del database.'))

    def action_choose(self, choice):
        try:
            self._choose(choice)
        except (OSError, sqlite3.Error) as error:
            self.query_one('#management-message', Label).update(f'[FAIL] {error}')

    def _choose(self, choice):
        message = self.query_one('#management-message', Label)
        if choice in (4, 5) and self.confirm_action != choice:
            self.confirm_action = choice
            message.update(t('[WARN] Press the same action again to confirm deletion. Any other action cancels.'))
            return
        self.confirm_action = None
        if choice == 1:
            self.query_one('#theme-choices').toggle_class('visible')
        elif choice == 2:
            message.update(t('[OK] Removed {0} invalid runs.', self.storage.clean_invalids()))
        elif choice == 3:
            path = self.storage.db_path.parent / f'netprobe_dataset_{time.time_ns()}.jsonl'
            count = self.storage.export_anonymized(path)
            message.update(t('[OK] Exported {0} runs: {1}', count, path))
        elif choice == 4:
            self.storage.reset_telemetry()
            message.update(t('[OK] Telemetry cache cleared.'))
        elif choice == 5:
            self.storage.factory_reset()
            self.app.theme = self.storage.get_theme()
            message.update(t('[OK] All cached data and settings cleared.'))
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
                self.refresh_status()
            except (OSError, sqlite3.Error) as error:
                self.query_one('#management-message', Label).update(f'[FAIL] {error}')
        elif identifier.startswith('manage-'):
            self.action_choose(int(identifier.split('-')[1]))
