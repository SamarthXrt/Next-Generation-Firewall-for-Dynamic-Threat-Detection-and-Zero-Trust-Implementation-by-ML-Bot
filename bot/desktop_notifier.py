"""
Desktop Notification Module for Firewall ML IDS

Provides multiple notification methods without external dependencies:
- Windows Toast Notifications (win10toast)
- Sound Alerts (winsound)
- Alert Log File
"""

import os
import sys
import threading
from datetime import datetime
from typing import Dict, Optional

# Try to import Windows-specific modules
try:
    import winsound
    HAS_WINSOUND = True
except ImportError:
    HAS_WINSOUND = False

try:
    from win10toast import ToastNotifier
    HAS_TOAST = True
except ImportError:
    HAS_TOAST = False

from logger import detection_logger, error_logger


class DesktopNotifier:
    """
    Desktop notification system using native Windows features
    
    Features:
    - Windows Toast notifications
    - Sound alerts (beeps)
    - Alert log file
    """

    def __init__(self, config=None):
        self.config = config
        self.enabled = True
        
        # Toast notifier
        self.toaster = None
        if HAS_TOAST:
            try:
                self.toaster = ToastNotifier()
                detection_logger.info("Windows Toast notifications enabled")
            except Exception as e:
                detection_logger.warning(f"Toast notifications unavailable: {e}")
        
        # Alert log file
        self.alert_log_path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "data", "threat_alerts.log"
        )
        
        # Sound settings
        self.sound_enabled = HAS_WINSOUND
        
        # Rate limiting
        self.last_notification_time = 0
        self.min_interval = 5  # seconds between notifications
        
        detection_logger.info("Desktop notifier initialized")

    def notify(self, alert_data: Dict):
        """
        Send desktop notification for a threat
        
        Args:
            alert_data: Dictionary with threat information
        """
        if not self.enabled:
            return
            
        # Rate limiting
        import time
        now = time.time()
        if now - self.last_notification_time < self.min_interval:
            return
        self.last_notification_time = now
        
        # Extract alert info
        priority = alert_data.get('priority', 'MEDIUM')
        attack_type = alert_data.get('attack_type', 'UNKNOWN')
        src_ip = alert_data.get('src_ip', 'N/A')
        confidence = alert_data.get('confidence', 0)
        
        # Send notifications in background
        threading.Thread(
            target=self._send_notifications,
            args=(priority, attack_type, src_ip, confidence, alert_data),
            daemon=True
        ).start()

    def _send_notifications(self, priority: str, attack_type: str, 
                           src_ip: str, confidence: float, alert_data: Dict):
        """Send all notification types"""
        
        # 1. Play sound alert
        self._play_sound(priority)
        
        # 2. Show Windows toast
        self._show_toast(priority, attack_type, src_ip, confidence)
        
        # 3. Write to alert log
        self._write_alert_log(alert_data)

    def _play_sound(self, priority: str):
        """Play alert sound based on priority"""
        if not self.sound_enabled:
            return
            
        try:
            if priority == 'CRITICAL':
                # Urgent beeps
                for _ in range(3):
                    winsound.Beep(1000, 200)  # High pitch, short
                    winsound.Beep(800, 200)
            elif priority == 'HIGH':
                # Warning beeps
                winsound.Beep(800, 300)
                winsound.Beep(600, 300)
            else:
                # Single notification beep
                winsound.Beep(600, 200)
        except Exception as e:
            error_logger.debug(f"Sound alert failed: {e}")

    def _show_toast(self, priority: str, attack_type: str, 
                    src_ip: str, confidence: float):
        """Show Windows toast notification"""
        if not self.toaster:
            return
            
        try:
            # Build title and message
            emoji = {'CRITICAL': '🚨', 'HIGH': '⚠️', 'MEDIUM': '📢', 'LOW': 'ℹ️'}.get(priority, '📢')
            title = f"{emoji} {priority} Threat Detected"
            
            conf_str = f"{confidence:.0%}" if isinstance(confidence, float) else str(confidence)
            message = f"{attack_type} attack from {src_ip}\nConfidence: {conf_str}"
            
            # Show toast (non-blocking)
            self.toaster.show_toast(
                title=title,
                msg=message,
                duration=5,
                threaded=True
            )
        except Exception as e:
            error_logger.debug(f"Toast notification failed: {e}")

    def _write_alert_log(self, alert_data: Dict):
        """Write alert to dedicated log file"""
        try:
            # Ensure directory exists
            os.makedirs(os.path.dirname(self.alert_log_path), exist_ok=True)
            
            # Format alert
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            priority = alert_data.get('priority', 'MEDIUM')
            attack_type = alert_data.get('attack_type', 'UNKNOWN')
            src_ip = alert_data.get('src_ip', 'N/A')
            dst_ip = alert_data.get('dst_ip', 'N/A')
            confidence = alert_data.get('confidence', 0)
            
            conf_str = f"{confidence:.1%}" if isinstance(confidence, float) else str(confidence)
            
            # Enrichment data
            enrichment = alert_data.get('enrichment_data', {})
            country = enrichment.get('country', 'Unknown')
            
            log_line = (
                f"[{timestamp}] [{priority}] {attack_type} | "
                f"Source: {src_ip} ({country}) | Target: {dst_ip} | "
                f"Confidence: {conf_str}\n"
            )
            
            with open(self.alert_log_path, 'a', encoding='utf-8') as f:
                f.write(log_line)
                
        except Exception as e:
            error_logger.debug(f"Alert log write failed: {e}")

    def test_notification(self):
        """Send a test notification"""
        print("\n🔔 Testing Desktop Notifications...")
        print("=" * 50)
        
        test_alert = {
            'priority': 'HIGH',
            'attack_type': 'Test Alert',
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.1',
            'confidence': 0.85,
            'threat_level': 3,
            'enrichment_data': {'country': 'Test Country'}
        }
        
        print(f"Sound enabled: {self.sound_enabled}")
        print(f"Toast enabled: {self.toaster is not None}")
        print(f"Alert log: {self.alert_log_path}")
        
        # Send test
        self._send_notifications(
            'HIGH', 'Test Alert', '192.168.1.100', 0.85, test_alert
        )
        
        print("\n✅ Test notification sent!")
        print("You should have heard a beep and seen a Windows notification.")
        
        return True


# Singleton instance
_desktop_notifier_instance = None


def get_desktop_notifier(config=None) -> DesktopNotifier:
    """Get or create desktop notifier singleton"""
    global _desktop_notifier_instance
    if _desktop_notifier_instance is None:
        _desktop_notifier_instance = DesktopNotifier(config)
    return _desktop_notifier_instance
