"""Exercise real key bindings, modal actions and persistence across app launches."""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from textual.widgets import Button, Footer, Label
from core.storage import StorageManager
from tui.app import NetProbeTUIApp
from ui.menu import ManagementMenu


from core.i18n import set_language


def setUpModule():
    set_language('en')


def tearDownModule():
    set_language()


class ManagementTests(unittest.IsolatedAsyncioTestCase):
    async def test_localized_menu_and_new_themes(self):
        examples = (
            ('en', (120, 40), 'Management', 'Select UI Theme', 'Daylight Paper',
             'High-Contrast Dark', 'Active Theme', 'Press the same action',
             'Removed 0 invalid runs', 'Management action failed', 'Could not save theme',
             '[q / Esc] Return to Diagnostics'),
            ('it', (80, 28), 'Gestione', 'Seleziona tema', 'Carta Chiara',
             'Contrasto Scuro', 'Tema attivo', 'Ripeti la stessa azione',
             'Scansioni non valide rimosse: 0', 'Operazione di gestione non riuscita',
             'Impossibile salvare il tema', '[q / Esc] Torna alla diagnostica'),
        )
        self.addCleanup(set_language, 'en')
        for language, size, footer_label, select, light, dark, active, warning, clean, error, save_error, close in examples:
            with self.subTest(language=language), tempfile.TemporaryDirectory() as directory:
                set_language(language)
                storage = StorageManager(Path(directory) / 'netprobe.db')
                app = NetProbeTUIApp(storage=storage)
                async with app.run_test(size=size) as pilot:
                    await pilot.press('M')
                    self.assertIsInstance(app.screen, ManagementMenu)
                    self.assertEqual(app.focused.id, 'manage-1')
                    await pilot.press('escape')
                    footer = app.query_one(Footer)
                    await pilot.click(next(key for key in footer.query('FooterKey')
                                           if key.description == footer_label))
                    menu = app.screen
                    self.assertIsInstance(menu, ManagementMenu)
                    self.assertEqual(app.focused.id, 'manage-1')
                    self.assertIn(f'[1] {select}', app.focused.render_line(0).text)
                    await pilot.press('enter', 'tab')
                    self.assertEqual(app.focused.id, 'select-midnight-slate')
                    self.assertIn('●', app.focused.render_line(0).text)
                    self.assertIn('[o]', menu.query_one('#manage-open-db', Button).render_line(0).text)
                    self.assertIn(close, menu.query_one('#manage-close', Button).render_line(0).text)

                    for theme, name in (('daylight-paper', light), ('obsidian-contrast', dark)):
                        previous_background = menu.styles.background
                        button = menu.query_one(f'#select-{theme}', Button)
                        self.assertIn(f'○ {name}', button.render_line(0).text)
                        button.focus()
                        await pilot.press('enter')
                        self.assertEqual(app.theme, theme)
                        self.assertEqual(storage.get_theme(), theme)
                        self.assertNotEqual(menu.styles.background, previous_background)
                        self.assertTrue(button.has_focus)
                        self.assertIn(f'● {name}', button.render_line(0).text)
                        status = str(menu.query_one('#management-status', Label).render())
                        self.assertIn(f'{active}: {name}', status)

                    message = menu.query_one('#management-message', Label)
                    await pilot.press('4')
                    self.assertIn(warning, str(message.render()))
                    await pilot.press('2')
                    self.assertIn(clean, str(message.render()))
                    self.assertIsNone(menu.confirm_action)
                    with patch.object(storage, 'clean_invalids', side_effect=sqlite3.OperationalError('SQLite test')):
                        await pilot.press('2')
                        self.assertIn(error, str(message.render()))
                    with patch.object(storage, 'set_theme', side_effect=OSError('write test')):
                        await pilot.click('#select-daylight-paper')
                        self.assertIn(save_error, str(message.render()))
                        self.assertEqual(app.theme, 'obsidian-contrast')
                    await pilot.press('q')
                    self.assertEqual(app.theme, 'obsidian-contrast')

                restarted = NetProbeTUIApp(storage=StorageManager(storage.db_path))
                async with restarted.run_test(size=size) as pilot:
                    self.assertEqual(restarted.theme, 'obsidian-contrast')
                    await pilot.press('t')
                    self.assertEqual(restarted.theme, 'midnight-slate')
                    storage.set_theme('nordic-frost')
                restarted = NetProbeTUIApp(storage=StorageManager(storage.db_path))
                async with restarted.run_test(size=size) as pilot:
                    await pilot.press('T')
                    self.assertEqual(restarted.theme, 'daylight-paper')
                restarted = NetProbeTUIApp(storage=StorageManager(storage.db_path))
                async with restarted.run_test(size=size):
                    self.assertEqual(restarted.theme, 'daylight-paper')

    async def test_open_db_lowercase_uppercase_and_button(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = StorageManager(Path(directory) / 'netprobe.db')
            app = NetProbeTUIApp(storage=storage)
            with patch.object(storage, 'open_storage_dir', return_value=True) as opener:
                async with app.run_test(size=(100, 60)) as pilot:
                    await pilot.press('m', 'o', 'O')
                    await pilot.click('#manage-open-db')
                    self.assertEqual(opener.call_count, 3)
                    self.assertIn('Directory opened in the file manager.',
                                  str(app.screen.query_one('#management-message', Label).render()))
                    opener.return_value = False
                    await pilot.press('o')
                    self.assertIn('Could not open',
                                  str(app.screen.query_one('#management-message', Label).render()))

    async def test_open_menu_refreshes_live_clean_and_congested_counts(self):
        from core.ingestion import ingest_report
        from tests.test_storage import latest_report
        with tempfile.TemporaryDirectory() as directory:
            storage = StorageManager(Path(directory) / 'netprobe.db')
            app = NetProbeTUIApp(storage=storage)
            async with app.run_test(size=(100, 60)) as pilot:
                await pilot.press('m')
                clean = latest_report()
                clean['performance']['speed']['valid'] = False
                ingest_report(clean, storage=storage)
                congested = latest_report()
                congested['performance']['bufferbloat']['download_delta_ms'] = 60
                ingest_report(congested, storage=storage)
                await pilot.pause(1.1)
                text = str(app.screen.query_one('#management-status', Label).render())
                self.assertIn('Cached Runs: 2 total (1 clean, 1 congested)', text)
                storage.reset_telemetry()
                await pilot.pause(1.1)
                self.assertIn('Cached Runs: 0 total (0 clean, 0 congested)',
                              str(app.screen.query_one('#management-status', Label).render()))

    async def test_m_theme_restart_and_factory_reset(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = StorageManager(Path(directory) / 'netprobe.db')
            app = NetProbeTUIApp(storage=storage)
            async with app.run_test(size=(100, 60)) as pilot:
                await pilot.press('ctrl+p')
                self.assertNotIsInstance(app.screen, ManagementMenu)
                await pilot.press('m')
                await pilot.pause()
                self.assertIsInstance(app.screen, ManagementMenu)
                self.assertIn('Cached Runs: 0', str(app.screen.query_one('#management-status', Label).render()))
                await pilot.press('1')
                await pilot.click('#select-oled-black')
                self.assertEqual(storage.get_theme(), 'oled-black')
                await pilot.press('q')
                self.assertEqual(app.theme, 'oled-black')
            app = NetProbeTUIApp(storage=StorageManager(storage.db_path))
            async with app.run_test(size=(100, 60)) as pilot:
                self.assertEqual(app.theme, 'oled-black')
                await pilot.press('M')
                await pilot.pause()
                self.assertIsInstance(app.screen, ManagementMenu)
                await pilot.press('5')
                self.assertEqual(storage.get_theme(), 'oled-black')
                await pilot.press('5')
                self.assertEqual(storage.get_theme(), 'midnight-slate')
                self.assertEqual(app.theme, 'midnight-slate')
                await pilot.press('q')
