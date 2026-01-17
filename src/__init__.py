"""
NG-FIREWALL Source Package
Machine Learning-based Intrusion Detection System
"""

__version__ = "1.0.0"
__author__ = "Security Team"

# Core modules
from .config import *
from .logger import detection_logger, firewall_logger, error_logger
from .validators import validate_ip, is_safe_to_block
from .firewall_manager import *
from .attack_logger import AttackLogger
from .ml_engine import *

__all__ = [
    'detection_logger',
    'firewall_logger', 
    'error_logger',
    'validate_ip',
    'is_safe_to_block',
    'AttackLogger',
]
