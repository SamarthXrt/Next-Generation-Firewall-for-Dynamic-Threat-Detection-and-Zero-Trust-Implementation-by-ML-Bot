"""
Intelligent Alert Bot for Firewall ML IDS

Features:
- Real-time threat monitoring
- Smart alert prioritization
- Interactive desktop popups
- Multi-channel notifications
- Admin response handling
"""

import threading
import time
import queue
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass
from enum import Enum

# Import existing modules
from logger import detection_logger, error_logger
import firewall_manager


class Priority(Enum):
    """Alert priority levels"""
    CRITICAL = 0  # Immediate action required
    HIGH = 1      # Urgent attention
    MEDIUM = 2    # Review soon
    LOW = 3       # Informational
    INFO = 4      # Log only


class AlertChannel(Enum):
    """Notification channels"""
    POPUP = "popup"
    EMAIL = "email"
    TELEGRAM = "telegram"
    DISCORD = "discord"
    SMS = "sms"


@dataclass
class ThreatAlert:
    """Threat alert data structure"""
    timestamp: datetime
    attack_type: str
    src_ip: str
    dst_ip: str
    confidence: float
    threat_level: int
    priority: Priority
    packet_details: Dict
    historical_context: Dict
    enrichment_data: Optional[Dict] = None

    def to_dict(self) -> Dict:
        """Convert to dictionary for serialization"""
        return {
            'timestamp': self.timestamp.isoformat(),
            'attack_type': self.attack_type,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'confidence': self.confidence,
            'threat_level': self.threat_level,
            'priority': self.priority.name,
            'packet_details': self.packet_details,
            'historical_context': self.historical_context,
            'enrichment_data': self.enrichment_data or {}
        }


class AlertBot:
    """
    Main alert bot engine
    
    Responsibilities:
    1. Monitor detection pipeline
    2. Prioritize threats
    3. Dispatch notifications
    4. Handle admin responses
    5. Execute automated actions
    """

    def __init__(self, config, attack_logger):
        self.config = config
        self.attack_logger = attack_logger
        self.running = False

        # Alert queue for processing
        self.alert_queue = queue.Queue(maxsize=1000)

        # Processing thread
        self.processor_thread = None

        # Alert history (for deduplication)
        self.recent_alerts = []
        self.max_history = 100

        # Statistics
        self.stats = {
            'total_alerts': 0,
            'critical_alerts': 0,
            'high_alerts': 0,
            'blocked_ips': 0,
            'false_positives': 0
        }

        detection_logger.info("Alert Bot initialized")

    def start(self):
        """Start the alert bot"""
        if self.running:
            detection_logger.warning("Alert bot already running")
            return

        self.running = True
        self.processor_thread = threading.Thread(
            target=self._process_alerts, daemon=True
        )
        self.processor_thread.start()
        detection_logger.info("Alert Bot started")

    def stop(self):
        """Stop the alert bot"""
        self.running = False
        if self.processor_thread:
            self.processor_thread.join(timeout=5)
        detection_logger.info("Alert Bot stopped")

    def submit_threat(self, threat_data: Dict):
        """
        Submit a threat for processing
        Called by main.py detection pipeline
        """
        try:
            # Create alert object
            alert = ThreatAlert(
                timestamp=datetime.now(),
                attack_type=threat_data.get('attack_type', 'UNKNOWN'),
                src_ip=threat_data.get('src_ip', 'N/A'),
                dst_ip=threat_data.get('dst_ip', 'N/A'),
                confidence=threat_data.get('prediction_confidence', 0.0),
                threat_level=threat_data.get('threat_level', 0),
                priority=self._calculate_priority(threat_data),
                packet_details={
                    'protocol': threat_data.get('protocol', 'N/A'),
                    'sport': threat_data.get('sport', 'N/A'),
                    'dport': threat_data.get('dport', 'N/A'),
                    'packets_fwd': threat_data.get('tot_fwd_pkts', 0),
                    'packets_bwd': threat_data.get('tot_bwd_pkts', 0),
                    'bytes_fwd': threat_data.get('totlen_fwd_pkts', 0),
                    'bytes_bwd': threat_data.get('totlen_bwd_pkts', 0),
                    'flow_duration': threat_data.get('flow_duration', 0)
                },
                historical_context=self._get_historical_context(
                    threat_data.get('src_ip')
                )
            )

            # Add to queue
            self.alert_queue.put_nowait(alert)
            self.stats['total_alerts'] += 1

        except queue.Full:
            error_logger.error("Alert queue full! Dropping alert.")
        except Exception as e:
            error_logger.error(f"Error submitting threat: {e}", exc_info=True)

    def _process_alerts(self):
        """Main alert processing loop"""
        detection_logger.info("Alert processing loop started")

        while self.running:
            try:
                # Get alert from queue (with timeout)
                try:
                    alert = self.alert_queue.get(timeout=1.0)
                except queue.Empty:
                    continue

                # Skip if duplicate
                if self._is_duplicate(alert):
                    detection_logger.debug(
                        f"Skipping duplicate alert from {alert.src_ip}"
                    )
                    continue

                # Enrich with threat intelligence (if available)
                self._enrich_alert(alert)

                # Dispatch based on priority
                self._dispatch_alert(alert)

                # Add to history
                self._add_to_history(alert)

            except Exception as e:
                error_logger.error(f"Error processing alert: {e}", exc_info=True)

    def _calculate_priority(self, threat_data: Dict) -> Priority:
        """
        Calculate alert priority based on threat characteristics
        
        Scoring:
        - Confidence: 0-30 points
        - Threat level: 0-40 points
        - Attack type: 0-20 points
        - Repeat offender: 0-10 points
        """
        score = 0

        # Confidence weight
        conf = threat_data.get('prediction_confidence', 0.0)
        score += conf * 30

        # Threat level weight
        level = threat_data.get('threat_level', 0)
        score += min(level * 8, 40)

        # Attack type severity
        attack_type = threat_data.get('attack_type', '').lower()
        high_severity = ['dos', 'ddos', 'botnet', 'infiltration', 'exploit']
        medium_severity = ['portscan', 'bruteforce', 'brute force', 'ssh']
        
        if any(s in attack_type for s in high_severity):
            score += 20
        elif any(s in attack_type for s in medium_severity):
            score += 10

        # Convert score to priority
        if score >= 70:
            return Priority.CRITICAL
        elif score >= 50:
            return Priority.HIGH
        elif score >= 30:
            return Priority.MEDIUM
        elif score >= 15:
            return Priority.LOW
        else:
            return Priority.INFO

    def _get_historical_context(self, src_ip: str) -> Dict:
        """Get historical attack data for this IP"""
        try:
            if not self.attack_logger:
                return {'threat_level': 0, 'previous_attacks': 0}
            
            threat_level = self.attack_logger.get_ip_threat_level(src_ip) or 0
            attack_count = self.attack_logger.get_ip_attack_count(src_ip) or 0
            
            return {
                'threat_level': threat_level,
                'previous_attacks': attack_count,
                'is_repeat_offender': attack_count > 3
            }
        except Exception:
            return {'threat_level': 0, 'previous_attacks': 0}

    def _is_duplicate(self, alert: ThreatAlert) -> bool:
        """Check if this is a duplicate alert (within 60 seconds)"""
        cutoff = time.time() - 60  # 1 minute
        
        for recent in self.recent_alerts:
            if (recent['src_ip'] == alert.src_ip and
                recent['attack_type'] == alert.attack_type and
                recent['timestamp'] > cutoff):
                return True
        return False

    def _enrich_alert(self, alert: ThreatAlert):
        """Set default enrichment data"""
        alert.enrichment_data = {
            'country': 'Unknown',
            'isp': 'Unknown',
            'reputation_score': 0,
            'known_malicious': False
        }

    def _dispatch_alert(self, alert: ThreatAlert):
        """
        Dispatch alert to appropriate channels based on priority
        
        Routing:
        - CRITICAL: Desktop notification + Console + Log
        - HIGH: Desktop notification + Console
        - MEDIUM: Desktop notification
        - LOW: Log only
        - INFO: Log only
        """
        # Log all alerts
        self._log_alert(alert)

        if alert.priority == Priority.CRITICAL:
            self.stats['critical_alerts'] += 1
            self._send_desktop_notification(alert)
            self._print_console_alert(alert)
            
        elif alert.priority == Priority.HIGH:
            self.stats['high_alerts'] += 1
            self._send_desktop_notification(alert)
            self._print_console_alert(alert)
            
        elif alert.priority == Priority.MEDIUM:
            self._send_desktop_notification(alert)

    def _log_alert(self, alert: ThreatAlert):
        """Log alert to detection logger"""
        detection_logger.info(
            f"[ALERT] {alert.priority.name} | {alert.attack_type} | "
            f"{alert.src_ip} -> {alert.dst_ip} | "
            f"Conf: {alert.confidence:.2%} | Level: {alert.threat_level}"
        )

    def _print_console_alert(self, alert: ThreatAlert):
        """Print alert to console"""
        print(f"\n{'='*60}")
        print(f"🚨 {alert.priority.name} THREAT ALERT")
        print(f"{'='*60}")
        print(f"  Attack Type:  {alert.attack_type}")
        print(f"  Source IP:    {alert.src_ip}")
        print(f"  Target:       {alert.dst_ip}")
        print(f"  Confidence:   {alert.confidence:.1%}")
        print(f"  Threat Level: {alert.threat_level}")
        if alert.historical_context.get('previous_attacks', 0) > 0:
            print(f"  Previous:     {alert.historical_context['previous_attacks']} attacks")
        print(f"{'='*60}\n")

    def _send_desktop_notification(self, alert: ThreatAlert):
        """Send desktop notification (Windows toast + sound)"""
        try:
            from bot.desktop_notifier import get_desktop_notifier
            desktop_notifier = get_desktop_notifier(self.config)
            desktop_notifier.notify(alert.to_dict())
        except Exception as e:
            error_logger.debug(f"Desktop notification error: {e}")

    def _add_to_history(self, alert: ThreatAlert):
        """Add alert to recent history"""
        self.recent_alerts.append({
            'src_ip': alert.src_ip,
            'attack_type': alert.attack_type,
            'timestamp': time.time()
        })

        # Keep only recent alerts
        if len(self.recent_alerts) > self.max_history:
            self.recent_alerts = self.recent_alerts[-self.max_history:]

    def handle_admin_response(self, action: str, ip: str, **kwargs):
        """
        Handle admin response to an alert
        
        Actions:
        - block: Block the IP
        - whitelist: Add to whitelist
        - dismiss: Mark as false positive
        """
        detection_logger.info(f"Admin action: {action} for IP {ip}")

        try:
            if action == 'block':
                if firewall_manager.ensure_block_ip(ip):
                    self.stats['blocked_ips'] += 1
                    detection_logger.info(f"Admin blocked: {ip}")
                    return True
                    
            elif action == 'whitelist':
                # TODO: Implement whitelist
                detection_logger.info(f"Admin whitelisted: {ip}")
                return True
                
            elif action == 'dismiss':
                self.stats['false_positives'] += 1
                detection_logger.info(f"Alert dismissed as false positive")
                return True

        except Exception as e:
            error_logger.error(f"Error handling admin response: {e}")
        
        return False

    def get_stats(self) -> Dict:
        """Get bot statistics"""
        return {
            **self.stats,
            'queue_size': self.alert_queue.qsize(),
            'running': self.running
        }


# Singleton instance
_alert_bot_instance = None


def get_alert_bot(config=None, attack_logger=None) -> Optional[AlertBot]:
    """Get or create alert bot singleton"""
    global _alert_bot_instance
    
    if _alert_bot_instance is None and config and attack_logger:
        _alert_bot_instance = AlertBot(config, attack_logger)
    
    return _alert_bot_instance
