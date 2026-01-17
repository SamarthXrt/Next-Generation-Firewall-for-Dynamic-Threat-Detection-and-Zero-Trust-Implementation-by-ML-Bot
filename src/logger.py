"""
Centralized Logging Framework
"""

import logging
import os
import sys
from datetime import datetime
from logging.handlers import RotatingFileHandler

# Configure UTF-8 encoding for Windows console
if sys.platform == 'win32':
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

# Create logs directory
LOGS_DIR = os.path.join(os.path.dirname(__file__), "..", "logs")
os.makedirs(LOGS_DIR, exist_ok=True)

# Configure logging
def setup_logger(name: str, log_file: str = None, level=logging.INFO):
    """Setup logger with file and console handlers."""
    
    if log_file is None:
        log_file = os.path.join(LOGS_DIR, f"{name}.log")
    
    logger = logging.getLogger(name)
    logger.setLevel(level)
    
    # Avoid duplicate handlers
    if logger.handlers:
        return logger
    
    # File handler with rotation (UTF-8 encoding)
    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=10*1024*1024,  # 10MB
        backupCount=5,
        encoding='utf-8'  # Force UTF-8 for file logging
    )
    file_handler.setLevel(level)
    
    # Console handler (UTF-8 encoding)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.WARNING)
    
    # Formatter with safer arrow character
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)
    
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    return logger

# Pre-configured loggers
detection_logger = setup_logger('detection', os.path.join(LOGS_DIR, 'detection.log'))
firewall_logger = setup_logger('firewall', os.path.join(LOGS_DIR, 'firewall.log'))
error_logger = setup_logger('errors', os.path.join(LOGS_DIR, 'errors.log'), logging.ERROR)
