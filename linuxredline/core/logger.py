import logging
import sys
from linuxredline.config import DATA_DIR, Config
config = Config()

def setup_logging():
    log_level_str = config.get("logging.level", "INFO").upper()
    log_file = config.get("logging.file", str(DATA_DIR / "linuxredline.log"))
    
    # Map string levels to logging constants
    log_level = getattr(logging, log_level_str, logging.INFO)

    # Create a standard logger
    logger = logging.getLogger("linuxredline")
    logger.setLevel(log_level)

    # Prevent logs from being duplicated if logger is already initialized
    if not logger.handlers:
        # Create a file handler
        try:  # never write into whatever directory the tool was started from
            DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            file_handler: logging.Handler = logging.FileHandler(log_file)
        except OSError:
            file_handler = logging.NullHandler()
        file_handler.setLevel(log_level)
        
        # Create a console handler
        console_handler = logging.StreamHandler(sys.stderr)
        console_handler.setLevel(log_level)

        # Create a custom formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)

        # Add handlers to the logger
        logger.addHandler(file_handler)
        logger.addHandler(console_handler)

    return logger

# Initialize the logger
logger = setup_logging()
