# LinuxRedline Project Roadmap

## Phase 1: Foundations (Logging & Configuration)
- [x] Initialize Logger system (`core/logger.py`)
- [x] Integrate Logger into `app.py`
- [x] Complete Configuration Management: Move all hardcoded settings to `config.py` (YAML/JSON/Env).
- [x] Ensure all modules use the `Config` class for parameters.

## Phase 2: Stability & Testing
- [x] Create `tests/` directory.
- [x] Implement Unit Tests for `core/threatintel.py`.
- [x] Implement Unit Tests for `core/network.py`.
- [x] Implement Unit Tests for `core/db.py`.
- [x] Implement Signal Handling for graceful shutdown (Ctrl+C, clean DB close).

## Phase 3: Validation & Environment
- [x] Add system-level dependency checks (e.g., `libpcap`, `python3-dev`).
- [x] Add environment validation (verify required permissions/paths).

## Phase 4: Documentation & UX
- [x] Expand `README.md` with Installation Guides for different distros.
- [x] Create a "Configuration Reference" section in documentation.
- [x] Add "Example Scenarios" for interpreting alerts.
- [x] Finalize UI theme and layout refinements (refresh shortcut, privileged-scan tooltip, severity note on the dashboard).
