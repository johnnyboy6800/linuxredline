"""Persistent left navigation with line icons."""

from __future__ import annotations

from PySide6.QtCore import QByteArray, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from .. import __version__
from ..core.i18n import t
from . import theme
from .widgets import label

_ICONS = {
    "dashboard": "M3 3h6v6H3zM11 3h6v6h-6zM3 11h6v6H3zM11 11h6v6h-6z",
    "monitor": "M2 10h4l2-6 4 12 2-6h4",
    "processes": "M6 6h8v8H6zM8 2v4M12 2v4M8 14v4M12 14v4M2 8h4M2 12h4M14 8h4M14 12h4",
    "network": "M10 3a2 2 0 1 0 0 4a2 2 0 0 0 0-4zM4 13a2 2 0 1 0 0 4a2 2 0 0 0 0-4zM16 13a2 2 0 1 0 0 4a2 2 0 0 0 0-4zM9 7l-4 6M11 7l4 6M6 15h8",
    "persistence": "M16 10a6 6 0 1 1-2-4.5M14 2v4h-4M10 7v3l2 2",
    "integrity": "M10 2l7 3v5c0 4-3 7-7 8c-4-1-7-4-7-8V5zM7 10l2 2l4-4",
    "yara": "M9 3a6 6 0 1 0 0 12a6 6 0 0 0 0-12zM13.5 13.5L18 18",
    "investigation": "M2 6h6l2-2h8v12H2zM2 9h16",
    "evidence": "M3 6h14v11H3zM2 3h16v3H2zM8 10h4",
    "reports": "M5 2h7l4 4v12H5zM12 2v4h4M8 10h5M8 13h5",
    "settings": "M3 6h9M16 6h1M14 4v4M3 14h1M8 14h9M6 12v4",
}

NAV_GROUPS = [
    ("", [("dashboard", "Overview"), ("monitor", "Live monitor")]),
    ("Analysis", [("processes", "Processes"), ("network", "Network"), ("persistence", "Persistence"),
                 ("integrity", "Integrity"), ("yara", "YARA Scanner")]),
    ("Case", [("investigation", "Investigations"), ("evidence", "Evidence"), ("reports", "Reports")]),
    ("", [("settings", "Settings")]),
]
NAV_ITEMS = [item for _, items in NAV_GROUPS for item in items]


def _pixmap(path: str, color: str, size: int = 18) -> QPixmap:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path d="{path}" fill="none" '
           f'stroke="{color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>')
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(QByteArray(svg.encode())).render(painter, QRectF(0, 0, size * 2, size * 2))
    painter.end()
    pixmap.setDevicePixelRatio(2)
    return pixmap


class Sidebar(QWidget):
    currentChanged = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("sidebar")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.setFixedWidth(214)
        self._buttons: dict[str, QPushButton] = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 16, 12, 12)
        layout.setSpacing(1)

        brand = QHBoxLayout()
        mark = label()
        mark.setPixmap(_pixmap("M3 16L17 4M3 10l6-6M11 16l6-6", theme.ACCENT, 22))
        brand.addWidget(mark)
        brand.addWidget(label("LinuxRedline", "brand"))
        brand.addStretch(1)
        layout.addLayout(brand)
        layout.addSpacing(8)

        shortcut = 0
        for group, items in NAV_GROUPS:
            if group:
                layout.addWidget(label(t(group), "navGroup"))
            for key, text in items:
                if key == "settings":
                    layout.addStretch(1)
                text = t(text)
                button = QPushButton(f"  {text}")
                button.setObjectName("nav")
                button.setCheckable(True)
                button.setAutoExclusive(True)
                button.setCursor(Qt.CursorShape.PointingHandCursor)
                icon = QIcon()
                icon.addPixmap(_pixmap(_ICONS[key], theme.MUTED), QIcon.Mode.Normal, QIcon.State.Off)
                icon.addPixmap(_pixmap(_ICONS[key], theme.ACCENT), QIcon.Mode.Normal, QIcon.State.On)
                button.setIcon(icon)
                button.setIconSize(QSize(18, 18))
                shortcut += 1
                button.setToolTip(f"{text}  (Ctrl+{shortcut % 10})" if shortcut <= 10 else f"{text}  (Ctrl+,)")
                button.clicked.connect(lambda _checked=False, k=key: self.currentChanged.emit(k))
                self._buttons[key] = button
                layout.addWidget(button)
        layout.addWidget(label(t("   v{version}  ·  read-only", version=__version__), "small"))

    def set_current(self, key: str) -> None:
        self._buttons[key].setChecked(True)

    def set_badge(self, key: str, count: int) -> None:
        text = t(dict(NAV_ITEMS)[key])
        self._buttons[key].setText(f"  {text}   {count}" if count else f"  {text}")
