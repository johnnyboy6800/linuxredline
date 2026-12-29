"""HTML report generation with Jinja2 from live data and investigation records."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from .db import Database
from .hostinfo import collect as collect_host
from .i18n import catalog, t
from .processes import ProcessCollector
from .network import collect_connections


TEMPLATES = Path(__file__).resolve().parent.parent / "templates"


def _env(language: str = "en") -> Environment:
    translations = catalog(language)

    def tr(text: str, **kwargs: object) -> str:
        value = translations.get(text, text)
        return value.format(**kwargs) if kwargs else value

    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=select_autoescape(["html", "xml", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals["t"] = tr
    env.globals["lang"] = "pt-BR" if language.startswith("pt") else "en"
    return env


def _severity_counts(alerts: list) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for row in alerts:
        counts[row["severity"]] = counts.get(row["severity"], 0) + 1
    return counts


def report_context(database: Database, investigation_id: int) -> dict[str, Any]:
    investigation = database.get_investigation(investigation_id)
    if investigation is None:
        raise ValueError(t("Investigation not found."))
    notes = database.list_notes(investigation_id)
    alerts = database.list_alerts(investigation_id=investigation_id, limit=500)
    metrics = database.list_metrics(limit=180)
    host = collect_host()
    processes = ProcessCollector().collect()
    processes.sort(key=lambda item: item.cpu_percent, reverse=True)
    connections = collect_connections()
    external = [connection for connection in connections if connection.is_external]
    return {
        "generated_at": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S"),
        "tool_version": __version__,
        "investigation": investigation,
        "notes": notes,
        "alerts": alerts,
        "severity_counts": _severity_counts(alerts),
        "metrics": metrics,
        "host": host,
        "top_processes": processes[:25],
        "external_connections": external[:50],
        "connection_count": len(connections),
        "baseline_count": len(database.list_baselines()),
    }


def build_report(database: Database, investigation_id: int, language: str = "en") -> str:
    return _env(language).get_template("report.html.j2").render(
        **report_context(database, investigation_id)
    )


def write_report(database: Database, investigation_id: int, output_path: str | Path,
                 language: str = "en") -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(build_report(database, investigation_id, language), encoding="utf-8")
    return path