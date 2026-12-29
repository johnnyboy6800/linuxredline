"""Reusable widgets: cards, data tables, charts, detail panel and background tasks."""

from __future__ import annotations

import csv
import time
from datetime import datetime, timezone
from pathlib import Path
import threading
from typing import Any, Callable, Sequence

from PySide6.QtCore import QPointF, QRectF, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QHeaderView,
    QInputDialog, QLabel, QListWidget, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea,
    QSizePolicy, QStyle, QStyledItemDelegate, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from . import theme
from .theme import SEVERITY_COLORS, SEVERITY_LABELS
from ..core.i18n import t
from ..core.errors import OperationCancelled

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def format_bytes(value: int | float) -> str:
    value = float(value or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return ""


def local_time(value: str | None, fmt: str = "%d/%m/%Y %H:%M:%S") -> str:
    """The database stores UTC ISO timestamps; show them in the analyst's zone."""
    if not value:
        return "-"
    try:
        return datetime.fromisoformat(value).astimezone().strftime(fmt)
    except ValueError:
        return value


def utc_time(value: str | None, fmt: str = "%Y-%m-%d %H:%M:%S UTC") -> str:
    """Show a UTC timestamp explicitly, without converting to local time."""
    if not value:
        return "-"
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc).strftime(fmt)
    except ValueError:
        return value


def now_text() -> str:
    return time.strftime("%H:%M:%S")


# ---------------------------------------------------------------- basics
def label(text: str = "", name: str = "", *, wrap: bool = False, select: bool = False) -> QLabel:
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)  # collected data must never be rendered as markup
    if name:
        widget.setObjectName(name)
    widget.setWordWrap(wrap)
    if select:
        widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return widget


def button(text: str, on_click: Callable | None = None, kind: str = "", tip: str = "") -> QPushButton:
    widget = QPushButton(text)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    if kind:
        widget.setObjectName(kind)
    if tip:
        widget.setToolTip(tip)
    if on_click:
        widget.clicked.connect(lambda _checked=False: on_click())
    return widget


def row(*items, stretch: bool = False, spacing: int = 8) -> QHBoxLayout:
    layout = QHBoxLayout()
    layout.setSpacing(spacing)
    for item in items:
        if isinstance(item, tuple):
            layout.addWidget(item[0], item[1])
        else:
            layout.addWidget(item)
    if stretch:
        layout.addStretch(1)
    return layout


class Card(QFrame):
    def __init__(self, title: str = "", hint: str = "") -> None:
        super().__init__()
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(16, 13, 16, 15)
        self.body.setSpacing(10)
        if title:
            self.title = label(title, "sectionTitle")
            head = row(self.title, stretch=True)
            if hint:
                head.addWidget(label(hint, "small"))
            self.body.addLayout(head)


class StatCard(Card):
    def __init__(self, caption: str, color: str = theme.BORDER_STRONG) -> None:
        super().__init__()
        self.body.setSpacing(1)
        self.body.setContentsMargins(14, 11, 14, 12)
        self.color = color
        self.body.addWidget(label(caption, "muted"))
        self.value = label("—", "statValue")
        self.hint = label(" ", "small")
        self.body.addWidget(self.value)
        self.body.addWidget(self.hint)

    def set(self, value: object, hint: str = " ") -> None:
        self.value.setText(str(value))
        self.hint.setText(hint or " ")

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(self.color))
        painter.drawRoundedRect(QRectF(1, 14, 3, self.height() - 28), 1.5, 1.5)


# ---------------------------------------------------------------- tables
class _Item(QTableWidgetItem):
    """Sorts by the raw value (numbers, ranks) instead of the displayed text."""

    def __init__(self, text: str, sort_value: Any) -> None:
        super().__init__(text)
        self.sort_value = sort_value

    def __lt__(self, other) -> bool:
        try:
            return self.sort_value < other.sort_value
        except (TypeError, AttributeError):
            return self.text() < other.text()


class _PillDelegate(QStyledItemDelegate):
    def __init__(self, table: "DataTable", colors: dict[str, str]) -> None:
        super().__init__(table)
        self.colors = colors

    def paint(self, painter, option, index) -> None:
        text = index.data() or ""
        color = QColor(self.colors.get(text, theme.MUTED))
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor("#38202a"))
        if text:
            font = QFont(option.font)
            font.setPixelSize(11)
            font.setBold(True)
            painter.setFont(font)
            width = painter.fontMetrics().horizontalAdvance(text) + 18
            rect = QRectF(option.rect.left() + 8, option.rect.center().y() - 9, width, 19)
            fill = QColor(color)
            fill.setAlpha(38)
            painter.setBrush(fill)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(rect, 9, 9)
            painter.setPen(color.lighter(125))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()


class DataTable(QTableWidget):
    """Read-only table that keeps selection, sorting and scroll across refreshes.

    Rows are dicts: {"key", "cells": [...], "sort": [...], "data": obj, "tip": str}.
    """

    selected = Signal(object)  # data of the newly selected row, or None

    def __init__(self, columns: Sequence[str], widths: Sequence[int] = (), *, stretch: int = -1,
                 empty: str = "", pills: dict[int, dict[str, str]] | None = None,
                 sort: tuple[int, Qt.SortOrder] | None = None) -> None:
        super().__init__(0, len(columns))
        self.columns = list(columns)
        self.empty_text = empty or t("Nothing to show.")
        self._data: dict[str, Any] = {}
        self._current_key: str | None = None
        self.setHorizontalHeaderLabels(self.columns)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(31)
        header = self.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setHighlightSections(False)
        header.setMinimumSectionSize(50)
        for index, width in enumerate(widths):
            self.setColumnWidth(index, width)
        if stretch >= 0:
            header.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
        else:
            header.setStretchLastSection(True)
        for column, colors in (pills or {}).items():
            self.setItemDelegateForColumn(column, _PillDelegate(self, colors))
        if sort:
            header.setSortIndicator(*sort)
        else:
            header.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.setSortingEnabled(True)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)
        self.itemSelectionChanged.connect(self._emit_selection)

    def set_rows(self, rows: Sequence[dict]) -> None:
        keep = self._current_key
        scroll = (self.verticalScrollBar().value(), self.horizontalScrollBar().value())
        self.blockSignals(True)
        self.setSortingEnabled(False)
        self.clearSelection()
        self.setRowCount(len(rows))
        self._data = {}
        for r, spec in enumerate(rows):
            key = str(spec["key"])
            self._data[key] = spec.get("data")
            sorts = spec.get("sort") or []
            for c, value in enumerate(spec["cells"]):
                text = str(value)
                sort_value = sorts[c] if c < len(sorts) and sorts[c] is not None else text.casefold()
                item = _Item(text.replace("\n", " "), sort_value)
                item.setData(Qt.ItemDataRole.UserRole, key)
                item.setToolTip(spec.get("tip") or (text if len(text) > 30 else ""))
                self.setItem(r, c, item)
        self.setSortingEnabled(True)
        found = False
        if keep is not None:
            for r in range(self.rowCount()):
                if self.item(r, 0).data(Qt.ItemDataRole.UserRole) == keep:
                    self.setCurrentCell(r, 0)
                    found = True
                    break
        self.blockSignals(False)
        self.verticalScrollBar().setValue(scroll[0])
        self.horizontalScrollBar().setValue(scroll[1])
        if keep is not None and not found:
            self._current_key = None
            self.selected.emit(None)
        self.viewport().update()

    def current_key(self) -> str | None:
        return self._current_key

    def current_data(self) -> Any:
        return self._data.get(self._current_key) if self._current_key is not None else None

    def select_key(self, key: object) -> None:
        for r in range(self.rowCount()):
            if self.item(r, 0).data(Qt.ItemDataRole.UserRole) == str(key):
                self.selectRow(r)
                self.scrollToItem(self.item(r, 0))
                return

    def _emit_selection(self) -> None:
        items = self.selectedItems()
        key = items[0].data(Qt.ItemDataRole.UserRole) if items else None
        if key != self._current_key:
            self._current_key = key
            self.selected.emit(self.current_data())

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        if not self.rowCount():
            painter = QPainter(self.viewport())
            painter.setPen(QColor(theme.MUTED))
            painter.drawText(self.viewport().rect().adjusted(20, 0, -20, 0),
                             Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap, self.empty_text)

    def _menu(self, position) -> None:
        menu = QMenu(self)
        item = self.itemAt(position)
        if item is not None:
            r = item.row()
            menu.addAction(t("Copy cell"), lambda: QApplication.clipboard().setText(item.text()))
            menu.addAction(t("Copy row"), lambda: QApplication.clipboard().setText(
                "\t".join(self.item(r, c).text() for c in range(self.columnCount()))))
        if self.rowCount():
            menu.addAction(t("Export table as CSV…"), self.export_csv)
        if not menu.isEmpty():
            menu.exec(self.viewport().mapToGlobal(position))

    def export_csv(self) -> None:
        if not self.rowCount():
            toast(self, t("No rows to export."), "warning")
            return
        path, _ = QFileDialog.getSaveFileName(self, t("Export CSV"), str(Path.home() / "linuxredline.csv"), "CSV (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(self.columns)
                for r in range(self.rowCount()):
                    writer.writerow([self.item(r, c).text() for c in range(self.columnCount())])
        except OSError as exc:
            toast(self, t("Export failed: {exc}", exc=str(exc)), "error")
            return
        toast(self, t("Exported to {path}", path=path))


def severity_cells(severity: str) -> tuple[str, int]:
    return t(SEVERITY_LABELS.get(severity, severity)), SEVERITY_RANK.get(severity, -1)


SEVERITY_PILLS = {
    **{theme.SEVERITY_LABELS[key]: color for key, color in SEVERITY_COLORS.items()},
    **{theme.SEVERITY_LABELS_PT[key]: color for key, color in SEVERITY_COLORS.items()},
}


# ---------------------------------------------------------------- detail panel
class DetailPanel(QScrollArea):
    """Scrollable inspector built from titles, key/value blocks and sections."""

    def __init__(self, placeholder: str) -> None:
        super().__init__()
        self.setObjectName("detail")
        self.setWidgetResizable(True)
        self.setMinimumWidth(420)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.placeholder = placeholder
        self.clear()

    def clear(self, message: str | None = None) -> None:
        card = Card()
        self.body = card.body
        self.setWidget(card)
        text = label(message or self.placeholder, "muted", wrap=True)
        text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._placeholder = text
        self.body.addWidget(text, 1)

    def start(self, title: str, subtitle: str = "") -> None:
        card = Card()
        self.body = card.body
        self.body.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.setWidget(card)
        self.body.addWidget(self._wrapping(title, "detailTitle"))
        if subtitle:
            self.body.addWidget(self._wrapping(subtitle, "muted"))

    @staticmethod
    def _wrapping(text: str, name: str = "") -> "ValueLabel":
        widget = ValueLabel(text, name)
        widget.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        widget.setMinimumWidth(1)
        return widget

    def section(self, title: str) -> None:
        line = QFrame()
        line.setObjectName("redline")
        line.setFixedHeight(1)
        self.body.addSpacing(4)
        self.body.addWidget(line)
        self.body.addWidget(label(title, "sectionTitle"))

    def pairs(self, pairs: Sequence[tuple[str, object]]) -> None:
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(5)
        grid.setColumnStretch(1, 1)
        for index, (key, value) in enumerate(pairs):
            grid.addWidget(label(key, "muted"), index, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(self._wrapping(str(value)), index, 1)
        self.body.addLayout(grid)

    def text(self, text: str, name: str = "") -> QLabel:
        widget = self._wrapping(text, name)
        self.body.addWidget(widget)
        return widget

    def code(self, text: str, height: int = 130) -> QPlainTextEdit:
        box = QPlainTextEdit(text)
        box.setReadOnly(True)
        box.setFixedHeight(height)
        self.body.addWidget(box)
        return box

    def add(self, widget_or_layout) -> None:
        if isinstance(widget_or_layout, QWidget):
            self.body.addWidget(widget_or_layout)
        else:
            self.body.addLayout(widget_or_layout)

    def severity(self, severity: str) -> None:
        color = SEVERITY_COLORS.get(severity, theme.MUTED)
        chip = label(t(SEVERITY_LABELS.get(severity, severity)).upper())
        chip.setStyleSheet(f"color:{color}; border:1px solid {color}; border-radius:8px; padding:1px 8px; font-size:11px; font-weight:700;")
        chip.setFixedHeight(20)
        self.body.addLayout(row(chip, stretch=True))


def _breakable(text: str) -> str:
    """Let long paths and hashes wrap (zero-width breaks); copy buttons use raw values."""
    words = []
    for word in text.split(" "):
        if len(word) > 28:
            word = word.replace("/", "/\u200b")
            word = "\u200b".join(part for chunk in word.split("\u200b")
                                 for part in (chunk[i:i + 28] for i in range(0, len(chunk), 28)))
        words.append(word)
    return " ".join(words)


class ValueLabel(QLabel):
    """Wrapping text that never leaks its soft breaks into the clipboard."""

    def __init__(self, text: str, name: str = "") -> None:
        super().__init__()
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setObjectName(name)
        self.setWordWrap(True)
        self.set_value(text)

    def set_value(self, text: str) -> None:
        self.raw = text
        shown = _breakable(text)
        self.setText(shown)
        altered = shown != text
        self.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction if altered
                                     else Qt.TextInteractionFlag.TextSelectableByMouse)
        self.setToolTip(t("Click to copy") if altered else "")
        self.setCursor(Qt.CursorShape.PointingHandCursor if altered else Qt.CursorShape.IBeamCursor)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        super().mouseReleaseEvent(event)
        if self.toolTip() and event.button() == Qt.MouseButton.LeftButton:
            copy_text(self, self.raw)


def copy_text(widget: QWidget, text: str) -> None:
    QApplication.clipboard().setText(text)
    toast(widget, t("Copied to the clipboard."))


# ---------------------------------------------------------------- path list
class PathList(QWidget):
    changed = Signal()

    def __init__(self, paths: Sequence[str], *, directories_only: bool = False, height: int = 96) -> None:
        super().__init__()
        self.directories_only = directories_only
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.list = QListWidget()
        self.list.setFixedHeight(height)
        layout.addWidget(self.list, 1)
        side = QVBoxLayout()
        side.addWidget(button(t("Add…"), self._add))
        side.addWidget(button(t("Remove"), self._remove))
        side.addStretch(1)
        layout.addLayout(side)
        self.set_paths(paths)

    def paths(self) -> list[str]:
        return [self.list.item(i).text() for i in range(self.list.count())]

    def set_paths(self, paths: Sequence[str]) -> None:
        self.list.clear()
        self.list.addItems([str(p) for p in paths])

    def _add(self) -> None:
        text, ok = QInputDialog.getText(self, t("Add path"),
                                        t("Directory:") if self.directories_only else t("File or directory:"))
        if not ok or not text.strip():
            return
        path = Path(text.strip()).expanduser().absolute()
        if not (path.is_dir() if self.directories_only else path.exists()):
            toast(self, t("Invalid path: {path}", path=path), "warning")
            return
        if str(path) not in self.paths():
            self.list.addItem(str(path))
            self.changed.emit()

    def _remove(self) -> None:
        current = self.list.currentRow()
        if current < 0:
            toast(self, t("Select a path to remove."), "warning")
            return
        self.list.takeItem(current)
        self.changed.emit()


# ---------------------------------------------------------------- feedback
def toast(widget: QWidget, message: str, kind: str = "ok") -> None:
    window = widget.window()
    old = window.findChild(QLabel, "toast")
    if old is not None:
        old.setObjectName("")
        old.hide()
        old.deleteLater()
    note = label(message, "toast", wrap=True)
    note.setProperty("kind", kind)
    note.setParent(window)
    note.setFixedWidth(min(440, max(260, window.width() - 40)))
    note.adjustSize()
    note.setFixedHeight(note.heightForWidth(note.width()))
    note.move(window.width() - note.width() - 20, window.height() - note.height() - 40)
    note.show()
    note.raise_()
    QTimer.singleShot(6000 if kind == "error" else 3500, note, note.hide)


def confirm(parent: QWidget, title: str, message: str) -> bool:
    answer = QMessageBox.question(parent, title, message,
                                  QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                  QMessageBox.StandardButton.No)
    return answer == QMessageBox.StandardButton.Yes


class Task(QThread):
    """Run a function off the GUI thread; callbacks are delivered on the GUI thread."""

    active: set["Task"] = set()
    progress = Signal(str, int, int)
    cancelled = Signal()
    _completed = Signal(object, object)

    def __init__(self, function: Callable, on_done: Callable, on_error: Callable | None = None,
                 on_progress: Callable | None = None, on_cancelled: Callable | None = None,
                 cancel_event: threading.Event | None = None) -> None:
        super().__init__()
        self.function = function
        self.on_done = on_done
        self.on_error = on_error
        self.on_cancelled = on_cancelled
        self.cancel_event = cancel_event or threading.Event()
        self.with_progress = on_progress is not None
        if on_progress:
            self.progress.connect(on_progress)
        self.cancelled.connect(self._deliver_cancelled, Qt.ConnectionType.QueuedConnection)
        self._completed.connect(self._deliver, Qt.ConnectionType.QueuedConnection)

    def cancel(self) -> None:
        """Ask the worker to stop at its next checkpoint (cooperative)."""

        self.cancel_event.set()

    def run(self) -> None:
        try:
            result = self.function(self.progress.emit) if self.with_progress else self.function()
        except OperationCancelled:
            self.cancelled.emit()
        except Exception as exc:  # surfaced to the analyst, never swallowed
            self._completed.emit(None, exc)
        else:
            self._completed.emit(result, None)

    @Slot()
    def _deliver_cancelled(self) -> None:
        self.wait()
        Task.active.discard(self)
        if self.on_cancelled:
            self.on_cancelled()

    @Slot(object, object)
    def _deliver(self, result, error) -> None:
        self.wait()
        Task.active.discard(self)
        if error is None:
            self.on_done(result)
        elif self.on_error:
            self.on_error(error)

    @classmethod
    def launch(cls, *args, **kwargs) -> "Task":
        task = cls(*args, **kwargs)
        cls.active.add(task)
        task.start()
        return task


# ---------------------------------------------------------------- charts
class LineChart(QWidget):
    def __init__(self, color: str, unit: str = "", *, ceiling: float | None = None) -> None:
        super().__init__()
        self.color, self.unit, self.ceiling = color, unit, ceiling
        self.values: list[float] = []
        self.labels: list[str] = []
        self._hover = -1
        self.setMouseTracking(True)
        self.setMinimumHeight(130)

    def set_data(self, values: Sequence[float], labels: Sequence[str]) -> None:
        self.values, self.labels = [float(v) for v in values], list(labels)
        self.update()

    def _plot(self) -> QRectF:
        return QRectF(44, 8, max(1, self.width() - 52), max(1, self.height() - 30))

    def mouseMoveEvent(self, event) -> None:  # noqa: N802
        plot = self._plot()
        if len(self.values) > 1:
            ratio = (event.position().x() - plot.left()) / plot.width()
            self._hover = max(0, min(len(self.values) - 1, round(ratio * (len(self.values) - 1))))
            self.update()

    def leaveEvent(self, event) -> None:  # noqa: N802
        self._hover = -1
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        plot = self._plot()
        font = QFont(self.font())
        font.setPixelSize(11)
        painter.setFont(font)
        top = self.ceiling or max(1.0, max(self.values, default=0) * 1.2)
        for step in range(3):
            y = plot.bottom() - plot.height() * step / 2
            painter.setPen(QColor(theme.BORDER))
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(QColor(theme.MUTED))
            value = top * step / 2
            painter.drawText(QRectF(0, y - 8, plot.left() - 8, 16), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                             f"{value:.0f}" if top >= 4 else f"{value:.1f}")
        if len(self.values) < 2:
            painter.drawText(plot, Qt.AlignmentFlag.AlignCenter, t("Collecting samples…"))
            return
        points = [QPointF(plot.left() + plot.width() * i / (len(self.values) - 1),
                          plot.bottom() - min(v, top) / top * plot.height()) for i, v in enumerate(self.values)]
        line = QPainterPath(points[0])
        for point in points[1:]:
            line.lineTo(point)
        area = QPainterPath(line)
        area.lineTo(plot.right(), plot.bottom())
        area.lineTo(plot.left(), plot.bottom())
        fill = QLinearGradient(0, plot.top(), 0, plot.bottom())
        start, end = QColor(self.color), QColor(self.color)
        start.setAlpha(80)
        end.setAlpha(0)
        fill.setColorAt(0, start)
        fill.setColorAt(1, end)
        painter.fillPath(area, fill)
        painter.setPen(QPen(QColor(self.color), 1.8))
        painter.drawPath(line)
        painter.setPen(QColor(theme.MUTED))
        bottom = QRectF(plot.left(), plot.bottom() + 4, plot.width(), 16)
        if self._hover >= 0:
            point = points[self._hover]
            painter.setPen(QPen(QColor(theme.BORDER_STRONG), 1))
            painter.drawLine(QPointF(point.x(), plot.top()), QPointF(point.x(), plot.bottom()))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(self.color))
            painter.drawEllipse(point, 4, 4)
            painter.setPen(QColor(theme.TEXT))
            painter.drawText(bottom, Qt.AlignmentFlag.AlignCenter,
                             f"{self.labels[self._hover]}  ·  {self.values[self._hover]:.1f} {self.unit}")
        else:
            painter.drawText(bottom, Qt.AlignmentFlag.AlignLeft, self.labels[0])
            painter.drawText(bottom, Qt.AlignmentFlag.AlignRight, self.labels[-1])


class SeverityDonut(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setMinimumSize(310, 170)
        self.counts = dict.fromkeys(SEVERITY_COLORS, 0)

    def set_counts(self, counts: dict[str, int]) -> None:
        self.counts = {key: int(counts.get(key, 0)) for key in SEVERITY_COLORS}
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        size = min(150, self.height() - 16)
        ring = QRectF(10, (self.height() - size) / 2, size, size)
        total = sum(self.counts.values())
        painter.setPen(QPen(QColor(theme.BORDER), 13, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
        painter.drawArc(ring.adjusted(7, 7, -7, -7), 0, 360 * 16)
        start = 90 * 16
        for key, color in SEVERITY_COLORS.items():
            if total and self.counts[key]:
                span = -round(360 * 16 * self.counts[key] / total)
                painter.setPen(QPen(QColor(color), 13, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
                painter.drawArc(ring.adjusted(7, 7, -7, -7), start, span)
                start += span
        font = QFont(self.font())
        font.setPixelSize(28)
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(QColor(theme.TEXT))
        painter.drawText(ring.adjusted(0, -8, 0, -8), Qt.AlignmentFlag.AlignCenter, str(total))
        font.setPixelSize(11)
        font.setBold(False)
        painter.setFont(font)
        painter.setPen(QColor(theme.MUTED))
        painter.drawText(ring.adjusted(0, 34, 0, 34), Qt.AlignmentFlag.AlignCenter, t("alerts"))
        font.setPixelSize(12)
        painter.setFont(font)
        x = ring.right() + 24
        y = self.height() / 2 - 60
        for key, color in SEVERITY_COLORS.items():
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(color))
            painter.drawEllipse(QPointF(x + 4, y + 12), 4, 4)
            painter.setPen(QColor(theme.MUTED))
            painter.drawText(QRectF(x + 16, y, 70, 24), Qt.AlignmentFlag.AlignVCenter, t(SEVERITY_LABELS[key]))
            painter.setPen(QColor(theme.TEXT))
            painter.drawText(QRectF(x + 70, y, 40, 24), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, str(self.counts[key]))
            y += 24
