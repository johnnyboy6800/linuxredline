"""Design tokens and the application stylesheet."""

from __future__ import annotations

import atexit
import shutil
import tempfile
from pathlib import Path

from PySide6.QtGui import QColor, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

BG = "#0c0f14"
SIDEBAR = "#090b0f"
SURFACE = "#131821"
RAISED = "#1a212c"
INPUT = "#0f131a"
BORDER = "#242d3a"
BORDER_STRONG = "#344052"
TEXT = "#e6ebf2"
MUTED = "#8b97a8"
ACCENT = "#e5484d"
ACCENT_SOFT = "#2a1519"
ORANGE = "#f0913a"
YELLOW = "#e2c044"
GREEN = "#3fbf7f"
BLUE = "#4c9aff"
PURPLE = "#a78bfa"

SEVERITY_COLORS = {"critical": ACCENT, "high": ORANGE, "medium": YELLOW, "low": BLUE, "info": GREEN}
SEVERITY_LABELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
SEVERITY_LABELS_PT = {"critical": "Crítica", "high": "Alta", "medium": "Média", "low": "Baixa", "info": "Info"}

_CHECK_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14">'
    '<path d="M3 7.5l2.8 2.8L11 4.5" fill="none" stroke="white" stroke-width="2"/></svg>'
)
_ARROW_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12">'
    '<path d="M{d}" fill="none" stroke="#8b97a8" stroke-width="1.6"/></svg>'
)


def _assets() -> dict[str, str]:
    """Qt stylesheets can only reference images by path."""
    folder = Path(tempfile.mkdtemp(prefix="linuxredline-ui-"))
    atexit.register(shutil.rmtree, folder, ignore_errors=True)
    images = {
        "check": _CHECK_SVG,
        "down": _ARROW_SVG.format(d="3 4.5l3 3 3-3"),
        "up": _ARROW_SVG.format(d="3 7.5l3-3 3 3"),
    }
    for name, svg in images.items():
        (folder / f"{name}.svg").write_text(svg, encoding="utf-8")
    return {name: (folder / f"{name}.svg").as_posix() for name in images}


def stylesheet() -> str:
    a = _assets()
    mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family()
    return f"""
* {{ outline: none; }}
QWidget {{ color: {TEXT}; font-size: 13px; }}
QMainWindow, QDialog, QMessageBox, QInputDialog {{ background: {BG}; }}
QWidget#page, QWidget#scrollBody, QStackedWidget {{ background: {BG}; }}
QLabel {{ background: transparent; }}
QWidget#sidebar {{ background: {SIDEBAR}; border-right: 1px solid {BORDER}; }}
QLabel#brand {{ font-size: 17px; font-weight: 800; letter-spacing: 0.5px; }}
QLabel#navGroup {{ color: #5d6879; font-size: 11px; font-weight: 700; padding: 12px 10px 3px 10px; }}
QPushButton#nav {{
    background: transparent; border: none; border-left: 2px solid transparent; border-radius: 6px;
    color: {MUTED}; text-align: left; padding: 7px 10px;
}}
QPushButton#nav:hover {{ background: {SURFACE}; color: {TEXT}; }}
QPushButton#nav:checked {{ background: {ACCENT_SOFT}; color: #ffffff; border-left: 2px solid {ACCENT}; font-weight: 600; }}
QLabel#pageTitle {{ font-size: 22px; font-weight: 700; }}
QLabel#sectionTitle {{ font-size: 14px; font-weight: 700; }}
QLabel#muted {{ color: {MUTED}; }}
QLabel#small {{ color: {MUTED}; font-size: 11px; }}
QLabel#statValue {{ font-size: 24px; font-weight: 700; }}
QLabel#detailTitle {{ font-size: 17px; font-weight: 700; }}
QLabel#mono, QPlainTextEdit[readOnly="true"] {{ font-family: "{mono}"; font-size: 12px; }}
QFrame#redline {{ background: {BORDER}; border: none; max-height: 1px; }}
QFrame#card {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 10px; }}
QPushButton {{
    background: {RAISED}; border: 1px solid {BORDER_STRONG}; border-radius: 6px; padding: 6px 13px;
}}
QPushButton:hover {{ background: #232c3a; border-color: #46556c; }}
QPushButton:pressed {{ background: {INPUT}; }}
QPushButton:focus {{ border-color: {BLUE}; }}
QPushButton:disabled {{ color: #566172; background: {SURFACE}; border-color: {BORDER}; }}
QPushButton#primary {{ background: #c4353b; border-color: {ACCENT}; color: white; font-weight: 600; }}
QPushButton#primary:hover {{ background: {ACCENT}; }}
QPushButton#primary:disabled {{ background: #3a2327; border-color: #4a2a30; color: #92737a; }}
QPushButton#danger {{ color: #ff9ea1; border-color: #5c2a30; background: transparent; }}
QPushButton#danger:hover {{ background: {ACCENT_SOFT}; }}
QPushButton#danger:disabled {{ color: #6b4a50; border-color: {BORDER}; }}
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit {{
    background: {INPUT}; border: 1px solid {BORDER_STRONG}; border-radius: 6px; padding: 5px 8px;
    selection-background-color: #7a2b33;
}}
QLineEdit, QComboBox, QSpinBox {{ min-height: 20px; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {{ border-color: {BLUE}; }}
QLineEdit:read-only {{ color: {MUTED}; }}
QComboBox {{ padding-right: 24px; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox::down-arrow {{ image: url({a["down"]}); }}
QComboBox QAbstractItemView {{ background: {RAISED}; border: 1px solid {BORDER_STRONG}; selection-background-color: #3a2228; }}
QSpinBox {{ padding-right: 24px; }}
QSpinBox::up-button, QSpinBox::down-button {{ subcontrol-origin: border; width: 20px; border: none; background: transparent; }}
QSpinBox::up-button {{ subcontrol-position: top right; }}
QSpinBox::down-button {{ subcontrol-position: bottom right; }}
QSpinBox::up-arrow {{ image: url({a["up"]}); }}
QSpinBox::down-arrow {{ image: url({a["down"]}); }}
QCheckBox {{ spacing: 7px; background: transparent; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid {BORDER_STRONG}; border-radius: 4px; background: {INPUT}; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; image: url({a["check"]}); }}
QTableWidget, QListWidget, QTreeWidget {{
    background: {INPUT}; alternate-background-color: #121720; border: 1px solid {BORDER};
    border-radius: 8px; selection-background-color: #38202a; selection-color: #ffffff; gridline-color: transparent;
}}
QTableWidget::item {{ padding: 0 8px; border: none; border-bottom: 1px solid #1a212b; }}
QTableWidget::item:selected {{ background: #38202a; }}
QListWidget::item {{ padding: 6px 8px; border-radius: 4px; }}
QListWidget::item:selected {{ background: #38202a; }}
QListWidget::item:hover {{ background: {RAISED}; }}
QHeaderView {{ background: transparent; border: none; }}
QHeaderView::section {{
    background: {SURFACE}; color: {MUTED}; border: none; border-bottom: 1px solid {BORDER};
    padding: 7px 8px; font-size: 12px; font-weight: 600;
}}
QTableCornerButton::section {{ background: {SURFACE}; border: none; }}
QTabWidget::pane {{ border: none; border-top: 1px solid {BORDER}; }}
QTabBar {{ background: transparent; }}
QTabBar::tab {{ background: transparent; color: {MUTED}; padding: 8px 14px; border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {TEXT}; border-bottom: 2px solid {ACCENT}; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollBar:vertical {{ background: transparent; width: 11px; margin: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 11px; margin: 0; }}
QScrollBar::handle {{ background: #2e394a; border-radius: 4px; margin: 2px; min-height: 30px; min-width: 30px; }}
QScrollBar::handle:hover {{ background: #46556c; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ background: none; width: 0; height: 0; }}
QSplitter::handle {{ background: transparent; }}
QSplitter::handle:horizontal {{ width: 10px; }}
QProgressBar {{ background: {INPUT}; border: 1px solid {BORDER}; border-radius: 6px; text-align: center; min-height: 18px; }}
QProgressBar::chunk {{ background: #a82f36; border-radius: 5px; }}
QMenu {{ background: {RAISED}; border: 1px solid {BORDER_STRONG}; padding: 5px; }}
QMenu::item {{ padding: 6px 18px; border-radius: 4px; }}
QMenu::item:selected {{ background: #3a2228; }}
QToolTip {{ background: {RAISED}; color: {TEXT}; border: 1px solid {BORDER_STRONG}; padding: 6px; }}
QStatusBar {{ background: {SIDEBAR}; color: {MUTED}; border-top: 1px solid {BORDER}; font-size: 11px; }}
QStatusBar::item {{ border: none; }}
QLabel#toast {{ background: {RAISED}; border: 1px solid {BORDER_STRONG}; border-left: 3px solid {GREEN}; border-radius: 8px; padding: 11px 16px; }}
QLabel#toast[kind="error"] {{ border-left-color: {ACCENT}; }}
QLabel#toast[kind="warning"] {{ border-left-color: {YELLOW}; }}
"""


def apply_stylesheet(app: QApplication) -> None:
    palette = QPalette()
    for role, color in (
        (QPalette.ColorRole.Window, BG), (QPalette.ColorRole.Base, INPUT),
        (QPalette.ColorRole.AlternateBase, SURFACE), (QPalette.ColorRole.Button, RAISED),
        (QPalette.ColorRole.Text, TEXT), (QPalette.ColorRole.WindowText, TEXT),
        (QPalette.ColorRole.ButtonText, TEXT), (QPalette.ColorRole.Highlight, "#7a2b33"),
        (QPalette.ColorRole.HighlightedText, "#ffffff"), (QPalette.ColorRole.PlaceholderText, "#5d6879"),
        (QPalette.ColorRole.Link, BLUE), (QPalette.ColorRole.ToolTipBase, RAISED),
        (QPalette.ColorRole.ToolTipText, TEXT),
    ):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(stylesheet())
