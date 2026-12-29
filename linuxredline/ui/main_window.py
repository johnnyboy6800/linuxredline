"""Main application window: sidebar, stacked pages and global status."""

from __future__ import annotations

from PySide6.QtCore import QLibraryInfo, QTimer, QTranslator
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QApplication, QHBoxLayout, QMainWindow, QStackedWidget, QWidget

from .. import __version__
from ..config import Config
from ..core.db import Database
from ..core.i18n import set_language, t
from .pages.dashboard import DashboardPage
from .pages.evidence import EvidencePage
from .pages.file_integrity import FileIntegrityPage
from .pages.investigation import InvestigationPage
from .pages.live_monitor import LiveMonitorPage
from .pages.network_analysis import NetworkAnalysisPage
from .pages.persistence import PersistencePage
from .pages.process_explorer import ProcessExplorerPage
from .pages.reports import ReportsPage
from .pages.settings import SettingsPage
from .pages.yara_scan import YaraScannerPage
from .sidebar import NAV_ITEMS, Sidebar
from .widgets import Task, label, toast

PAGE_CLASSES = {
    "dashboard": DashboardPage,
    "monitor": LiveMonitorPage,
    "processes": ProcessExplorerPage,
    "network": NetworkAnalysisPage,
    "persistence": PersistencePage,
    "integrity": FileIntegrityPage,
    "yara": YaraScannerPage,
    "investigation": InvestigationPage,
    "evidence": EvidencePage,
    "reports": ReportsPage,
    "settings": SettingsPage,
}


_qt_translator: QTranslator | None = None


def install_qt_translator(language: str) -> None:
    """Translate the texts Qt draws itself (Yes/No/Cancel, file dialogs, context menus)."""
    global _qt_translator
    app = QApplication.instance()
    if _qt_translator is not None:
        app.removeTranslator(_qt_translator)
        _qt_translator = None
    if language == "en":
        return
    translator = QTranslator(app)
    folder = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
    if translator.load(f"qtbase_{language.replace('-', '_')}", folder):
        app.installTranslator(translator)
        _qt_translator = translator


class MainWindow(QMainWindow):
    def __init__(self, database: Database, config: Config) -> None:
        super().__init__()
        self.db = database
        self.config = config
        install_qt_translator(set_language(self.config.get("language")))
        self.setWindowTitle("LinuxRedline — Digital Forensics & Incident Response")
        self.resize(1440, 900)
        self.setMinimumSize(1100, 700)

        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self.sidebar = Sidebar()
        root.addWidget(self.sidebar)
        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        self.pages = {}
        for key, page_class in PAGE_CLASSES.items():
            page = page_class(database, config)
            page.data_changed.connect(self._update_badge)
            self.pages[key] = page
            self.stack.addWidget(page)
        self.current_key = ""
        self.sidebar.currentChanged.connect(self.show_page)
        self.pages["settings"].saved.connect(self._on_settings_saved)
        self.pages["settings"].language_changed.connect(self._on_language_changed)
        self.pages["dashboard"].open_requested.connect(self.show_page)

        self.statusBar().showMessage(t("LinuxRedline {version}  ·  Database: {path}",
                                      version=__version__, path=database.path))
        self._hint = label(t("F5/Ctrl+R refresh  ·  Ctrl+1…0 navigate  "), "small")
        self.statusBar().addPermanentWidget(self._hint)
        self._pending_language = ""
        self._language_poll = None
        for index, (key, _text) in enumerate(NAV_ITEMS[:10], start=1):
            QShortcut(QKeySequence(f"Ctrl+{index % 10}"), self, lambda k=key: self.show_page(k))
        QShortcut(QKeySequence("Ctrl+,"), self, lambda: self.show_page("settings"))
        QShortcut(QKeySequence("F5"), self, self._reload)
        QShortcut(QKeySequence("Ctrl+R"), self, self._reload)

        self._update_badge()
        self.show_page("dashboard")

    def show_page(self, key: str) -> None:
        if key not in self.pages:
            key = "dashboard"
        if self.current_key and self.current_key != key:
            self.pages[self.current_key].deactivate()
        self.current_key = key
        self.stack.setCurrentWidget(self.pages[key])
        self.sidebar.set_current(key)
        self._reload()

    def _reload(self) -> None:
        try:
            self.pages[self.current_key].activate()
        except Exception as exc:  # a page must never take down the whole application
            toast(self, t("Failed to update the page: {exc}", exc=exc), "error")

    def _on_language_changed(self, lang: str) -> None:
        if Task.active:
            self._pending_language = lang
            self.statusBar().showMessage(t("Waiting for running tasks before applying the new language..."))
            if self._language_poll is None:
                self._language_poll = QTimer(self)
                self._language_poll.timeout.connect(self._maybe_apply_language)
                self._language_poll.start(500)
            return
        self._apply_language(lang)

    def _maybe_apply_language(self) -> None:
        if not Task.active and self._pending_language:
            poll = self._language_poll
            if poll is None:
                return
            poll.stop()
            self._language_poll = None
            lang, self._pending_language = self._pending_language, ""
            self._apply_language(lang)

    def _apply_language(self, lang: str) -> None:
        install_qt_translator(set_language(lang))
        current = self.current_key
        monitor_state = self.pages["monitor"].session_state()
        generated = self.pages["reports"].generated
        self.pages["monitor"].shutdown()
        self.pages["dashboard"].timer.stop()
        for page in self.pages.values():
            page.deactivate()
        for page in list(self.pages.values()):
            self.stack.removeWidget(page)
            page.deleteLater()
        self.pages.clear()
        self.current_key = ""
        for key, page_class in PAGE_CLASSES.items():
            page = page_class(self.db, self.config)
            page.data_changed.connect(self._update_badge)
            self.pages[key] = page
            self.stack.addWidget(page)
        self.pages["settings"].saved.connect(self._on_settings_saved)
        self.pages["settings"].language_changed.connect(self._on_language_changed)
        self.pages["dashboard"].open_requested.connect(self.show_page)
        self._rebuild_sidebar()
        self._update_badge()
        self.pages["monitor"].restore_session(monitor_state)
        self.pages["reports"].restore_history(generated)
        self._hint.setText(t("F5/Ctrl+R refresh  ·  Ctrl+1…0 navigate  "))
        self.statusBar().showMessage(t("LinuxRedline {version}  ·  Database: {path}",
                                      version=__version__, path=self.db.path))
        self.show_page(current or "dashboard")

    def _rebuild_sidebar(self) -> None:
        old = self.sidebar
        sidebar = Sidebar()
        sidebar.currentChanged.connect(self.show_page)
        layout = self.centralWidget().layout()
        layout.removeWidget(old)
        layout.insertWidget(0, sidebar)
        old.deleteLater()
        self.sidebar = sidebar
        self.sidebar.set_current(self.current_key or "dashboard")

    def _update_badge(self) -> None:
        self.sidebar.set_badge("investigation", len(self.db.list_alerts(unassigned_only=True, limit=10000)))

    def _on_settings_saved(self) -> None:
        for page in self.pages.values():
            page.settings_changed()

    def closeEvent(self, event) -> None:  # noqa: N802
        self.pages["dashboard"].timer.stop()
        self.pages["monitor"].shutdown()
        for page in self.pages.values():
            page.deactivate()
        # Destroying a running QThread aborts the process, so let workers finish.
        if Task.active:
            self.statusBar().showMessage(t("Waiting for running tasks before closing..."))
            self.statusBar().repaint()
            for task in list(Task.active):
                task.wait()
            Task.active.clear()
        self.db.close()
        super().closeEvent(event)
