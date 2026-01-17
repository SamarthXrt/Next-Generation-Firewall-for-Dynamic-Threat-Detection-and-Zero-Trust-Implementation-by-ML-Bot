"""
Alert Bot Package for Firewall ML IDS

Components:
- BotLauncher: Entry point launcher window
- AlertBot: Main alert processing engine
- DesktopNotifier: Windows toast + sound alerts
"""

from .alert_bot import AlertBot, get_alert_bot, Priority, AlertChannel, ThreatAlert
from .desktop_notifier import DesktopNotifier, get_desktop_notifier
from .launcher import BotLauncher, show_launcher

__all__ = [
    'BotLauncher', 'show_launcher',
    'AlertBot', 'get_alert_bot', 'Priority', 'AlertChannel', 'ThreatAlert',
    'DesktopNotifier', 'get_desktop_notifier'
]
