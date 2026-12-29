"""Application entry point."""

from __future__ import annotations

import argparse
import getpass
import json
import signal
import sys

from PySide6.QtCore import QLocale
from PySide6.QtWidgets import QApplication, QMessageBox

from . import __version__
from .config import Config
from .core.db import Database
from .core.evidence import verify_package
from .core.export import export_evidence_package
from .core.i18n import set_language, t
from .ui.main_window import MainWindow, install_qt_translator
from .ui.onboarding import OnboardingDialog
from .ui.theme import apply_stylesheet
from .core.logger import logger


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="linuxredline", description="Linux Digital Forensics & Incident Response")
    parser.add_argument("--config", help="Alternative path for config.json")
    parser.add_argument("--db", help="Alternative path for the SQLite database")
    parser.add_argument("--version", action="version", version=f"LinuxRedline {__version__}")
    commands = parser.add_subparsers(dest="command")
    verify = commands.add_parser("verify-evidence", help="Verifies a package manifest and records the verification")
    verify.add_argument("directory")
    verify.add_argument("--allow-unsigned", action="store_true",
                        help="Accept unsigned legacy packages, recording that they were not authenticated")
    export = commands.add_parser("export-evidence", help="Export a full evidence package as ZIP")
    export.add_argument("directory")
    export.add_argument("-o", "--output", help="ZIP path (default: <folder>.zip beside it)")
    export.add_argument("--allow-unsigned", action="store_true",
                        help="Allow exporting an unsigned legacy package")
    args = parser.parse_args(argv)

    config = Config(args.config) if args.config else Config()
    if not config.path.exists() and QLocale.system().name().startswith("pt"):
        config.set("language", "pt-BR")  # first run on a Portuguese system
    if args.db:
        config.override("db_path", args.db)
    analyst = (config.get("analyst") or "").strip() or getpass.getuser()

    # --- Fase 3: Validação de Ambiente ---
    from .core.env import validate_environment
    success, errors = validate_environment(config)
    if not success:
        print("Environment error:\n" + "\n".join(errors), file=sys.stderr)
        return 1
    # --------------------------------------

    if args.command in ("verify-evidence", "export-evidence"):

        config.ensure_directories()
        database = Database(config.get("db_path"))
        try:
            if args.command == "verify-evidence":
                row = database.find_evidence_package(args.directory)
                result = verify_package(args.directory, row["manifest_json"] if row else None,
                                    require_signature=not args.allow_unsigned)
                verification_id = database.add_verification(
                    evidence_id=row["id"] if row else None,
                    collection_id=result.get("collection_id"),
                    package_path=args.directory,
                    verified_by=analyst,
                    result=result,
                )
                result["history_id"] = verification_id
                result["recorded"] = True
                if result.get("ok") and not result.get("authenticated"):
                    print("warning: package intact by hash but unsigned (explicit legacy mode).", file=sys.stderr)
                print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
                return 0 if result["ok"] else 1

            result = export_evidence_package(
                args.directory, args.output, database, analyst, allow_unsigned=args.allow_unsigned
            )
            if result.get("ok") and not result.get("authenticated"):
                print("warning: package intact by hash but unsigned (explicit legacy mode).", file=sys.stderr)
            print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            return 0
        except (OSError, ValueError) as exc:
            logger.error(f"error: {exc}")
            return 1
        finally:
            database.close()

    config.ensure_directories()

    app = QApplication(sys.argv if argv is None else [sys.argv[0], *argv])
    app.setOrganizationName("LinuxRedline")
    app.setApplicationName("LinuxRedline")
    app.setStyle("Fusion")
    apply_stylesheet(app)
    install_qt_translator(set_language(config.get("language")))

    database = None
    try:
        database = Database(config.get("db_path"))
    except Exception as exc:
        QMessageBox.critical(None, "LinuxRedline", t("Could not open the database:") + f"\n{exc}")
        return 1

    def shutdown_handler(signum, frame):
        logger.info(f"Received shutdown signal ({signum})...")
        if database:
            database.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    try:
        window = MainWindow(database, config)
        window.show()
        if not config.get("onboarding_completed"):
            if not OnboardingDialog(config, window).exec():
                config.set("onboarding_completed", True)  # skipped: do not ask again
                try:
                    config.save()
                except OSError as exc:
                    logger.warning(f"Could not save the configuration: {exc}")
            window.pages["settings"].saved.emit()
        return app.exec()
    finally:
        if database:
            database.close()
        logger.info("Database closed.")


if __name__ == "__main__":
    raise SystemExit(main())