"""Environment checks and privileged command helper."""
import os
import shutil
import subprocess
from pathlib import Path
from typing import List, Tuple
from .logger import logger
from linuxredline.config import Config

class EnvironmentError(Exception):
    """Raised when a required directory cannot be used."""


def check_root_privileges() -> bool:
    """Return True when running as root; some forensic data needs it."""
    is_root = os.getuid() == 0
    if not is_root:
        logger.warning("LinuxRedline is not running as root/sudo.")
    return is_root


def check_required_directories(config: Config) -> None:
    """Create the data directories and make sure they are writable."""
    paths = [Path(config.get("db_path")).parent]
    paths += [Path(config.get(key)) for key in ("evidence_dir", "report_dir", "investigation_dir")]
    for path in paths:
        try:
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            raise EnvironmentError(f"Could not access directory: {path} ({exc})") from exc
        if not os.access(path, os.W_OK | os.X_OK):
            raise EnvironmentError(f"Directory is not writable: {path}")


def check_system_dependencies() -> List[str]:
    """Return optional tools that are missing (used by the privileged network scan)."""
    missing = [tool for tool in ("ss", "pkexec") if shutil.which(tool) is None]
    for tool in missing:
        logger.warning(f"Optional tool not found: {tool}")
    return missing


def validate_environment(config: Config | None = None) -> Tuple[bool, List[str]]:
    """Run all checks. Only unusable directories block startup."""
    errors: List[str] = []
    try:
        check_required_directories(config or Config())
    except EnvironmentError as exc:
        errors.append(str(exc))
    check_system_dependencies()
    check_root_privileges()
    if errors:
        logger.error(f"Environment validation failed: {errors}")
        return False, errors
    return True, []


class PrivilegeManager:
    """Run commands that need elevation through pkexec."""
    
    @staticmethod
    def run_privileged(command: List[str]) -> subprocess.CompletedProcess:
        """
        Executa um comando usando pkexec.
        O comando deve ser uma lista de argumentos.
        """
        # pkexec <comando> <argumentos...>
        full_command = ["pkexec"] + command
        try:
            # Usamos capture_output=True para capturar o resultado
            # O pkexec abrirá a janela de senha do sistema.
            result = subprocess.run(
                full_command, 
                capture_output=True, 
                text=True, 
                check=True
            )
            return result
        except subprocess.CalledProcessError as e:
            logger.error(f"Privileged command failed: {e.stderr}")
            raise e
        except Exception as e:
            logger.error(f"Unexpected error calling pkexec: {e}")
            raise e
