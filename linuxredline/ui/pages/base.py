"""Common page base class."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QScrollArea, QVBoxLayout, QWidget

from ...config import Config
from ...core.db import Database
from ...core.i18n import t
from ..widgets import label


class Page(QWidget):
    key = "page"
    title = "Page"
    subtitle = ""
    scrollable = False

    data_changed = Signal()  # alerts or cases changed; the sidebar badge listens

    def __init__(self, database: Database, config: Config, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db = database
        self.config = config
        self.setObjectName("page")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.title = t(type(self).title)
        self.subtitle = t(type(self).subtitle)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        header = QHBoxLayout()
        header.setContentsMargins(22, 16, 22, 12)
        titles = QVBoxLayout()
        titles.setSpacing(1)
        titles.addWidget(label(self.title, "pageTitle"))
        titles.addWidget(label(self.subtitle, "muted", wrap=True))
        header.addLayout(titles, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        header.addLayout(self.actions)
        outer.addLayout(header)

        body = QWidget()
        body.setObjectName("scrollBody")
        self.content = QVBoxLayout(body)
        self.content.setContentsMargins(22, 0, 22, 18)
        self.content.setSpacing(12)
        if self.scrollable:
            area = QScrollArea()
            area.setWidgetResizable(True)
            area.setWidget(body)
            outer.addWidget(area, 1)
        else:
            outer.addWidget(body, 1)

    def add_action(self, widget: QWidget) -> None:
        self.actions.addWidget(widget, 0, Qt.AlignmentFlag.AlignVCenter)

    def activate(self) -> None:
        """Called whenever the page becomes visible."""

    def deactivate(self) -> None:
        """Called when the analyst leaves the page."""

    def settings_changed(self) -> None:
        """Re-read values from the configuration."""
