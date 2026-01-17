"""
Configuration file for Firewall ML System
"""

import os

# Project directories - relative to project root (not src/)
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(PROJECT_DIR, "data")

# Create data directory if it doesn't exist
if not os.path.exists(DATA_DIR):
    os.makedirs(DATA_DIR)

# Model files (stored in data directory)
MODEL_FILE = os.path.join(DATA_DIR, "firewall_model_pretrained.pkl")
DATABASE_FILE = os.path.join(DATA_DIR, "firewall_attack_log.db")
DEMO_CSV = os.path.join(DATA_DIR, "cic_ids_small.csv")

# Training data (stored in data directory)
TRAINING_DATA = os.path.join(DATA_DIR, "cicids2017_prepared.csv")

# Feature columns used by models (17 features for pretrained model)
FEATURE_COLUMNS = [
    "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts",
    "fwd_pkts_per_s", "bwd_pkts_per_s", "avg_fwd_pkt_size", "avg_bwd_pkt_size",
    "fwd_iat_mean", "fwd_iat_std", "bwd_iat_mean", "bwd_iat_std",
    "syn_count", "synack_count", "rst_count", "fin_count"
]

# Detection thresholds
UNKNOWN_ATTACK_THRESHOLD = -0.15  # IsolationForest anomaly score threshold (more negative = less sensitive)
MIN_PREDICTION_CONFIDENCE = 0.35  # Lowered for better detection (was 0.50)
MIN_ATTACK_CONFIDENCE = 0.00  # Minimum confidence for attack classification
DEBUG_DETECTION = True  # Enable debug logging

# Class-specific tightening (helps avoid false 'Brute Force')
BRUTE_FORCE_MIN_CONFIDENCE = 0.75  # Require strong confidence for Brute Force label
BRUTE_FORCE_MIN_FAILED_HANDSHAKE = 0.40  # Require notable handshake failure rate

# Class-specific tightening (helps avoid false 'DoS')
DOS_MIN_CONFIDENCE = 0.80  # Require strong confidence for DoS label
DOS_MIN_TRAFFIC_RATE = 50.0  # pkts/s threshold for forward or per-source rate
DOS_MIN_SYN_COUNT = 5  # alternatively, consider high SYN count as DoS indicator

# Flow analysis settings
FLOW_ANALYSIS_TIMEOUT = 10.0  # Analyze flows after 10 seconds of activity

# Port scan detection settings
PORTSCAN_WINDOW_SECONDS = 30  # Time window to count unique ports (increased for better tracking)
PORTSCAN_MIN_UNIQUE_PORTS = 3  # Minimum unique ports to classify as port scan (lowered for sensitivity)
PORTSCAN_MIN_RATE_PORTS_PER_S = 0.10  # Minimum unique destination ports per second (lowered)
PORTSCAN_REQUIRE_TCP = True  # Only flag port scan for TCP traffic
PORTSCAN_EXCLUDED_PORTS = [53, 5353, 1900]  # Ignore DNS/mDNS/SSDP when counting
PORTSCAN_MIN_UNIQUE_DSTS = 3  # Require scanning multiple destinations or many ports on one host
PORTSCAN_MIN_FANOUT_PER_S = 0.10  # Minimum unique destinations per second (lowered)

# Detection feature flags
ENABLE_SUPERVISED_DETECTION = True  # Enable known attack detection
ENABLE_ANOMALY_DETECTION = True  # Enable unknown attack detection

# Internal network alerting
ENABLE_INTERNAL_ALERTS = True  # Set to True to detect attacks from internal network (for testing)
TRUSTED_NETWORKS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
]

# Auto-block settings
AUTO_BLOCK_ENABLED = False  # Global auto-block toggle
MIN_THREAT_LEVEL_FOR_BLOCK = 3  # Minimum IP threat level to auto-block

# Capture/flow settings
# Set to a specific interface name (e.g., "Ethernet", "Wi-Fi") or leave None to let Scapy choose default
CAPTURE_INTERFACE = None
# Per-flow aggregation window (seconds) for periodic model inference
FLOW_WINDOW_SECONDS = 5

# GUI settings
GUI_TITLE = "Firewall ML IDS - Advanced Attack Detection System"
GUI_WIDTH = 1200
GUI_HEIGHT = 700
GUI_BG_COLOR = "#06283D"
GUI_TEXT_COLOR = "white"

# Logging settings
LOG_UNKNOWN_ATTACKS = True
LOG_KNOWN_ATTACKS = True
LOG_BENIGN_TRAFFIC = False  # Set to True to log all traffic

# Notification settings
NOTIFY_ON_BLOCK = False

# Threat level shorthand
HIGH_THREAT_LEVEL = MIN_THREAT_LEVEL_FOR_BLOCK

# ============================================================================
# PAYLOAD INSPECTION SETTINGS
# ============================================================================

# Threshold to trigger deep payload inspection (threat level >= this value)
PAYLOAD_INSPECTION_THRESHOLD = 20

# Enable/disable payload inspection
ENABLE_PAYLOAD_INSPECTION = True

# Payload model file
PAYLOAD_MODEL_FILE = os.path.join(DATA_DIR, "payload_model.pkl")

# Minimum confidence for payload-based attack detection
PAYLOAD_MIN_CONFIDENCE = 0.40

# Payload inspection data file (for training)
PAYLOAD_TRAINING_DATA = os.path.join(DATA_DIR, "Payload_data_CICIDS2017.csv")

# Firewall rule prefix (for identifying rules created by this app)
FIREWALL_RULE_PREFIX = "FWML_"

# ============================================================================
# ENHANCED PREDICTION SETTINGS
# ============================================================================

# Enable enhanced prediction logic with score fusion and uncertainty zones
USE_ENHANCED_PREDICTION = True

# Score fusion weights (must sum to 1.0)
FUSION_WEIGHT_SUPERVISED = 0.7  # Weight for supervised model confidence
FUSION_WEIGHT_ANOMALY = 0.3     # Weight for anomaly detection

# Dual confidence check - maximum benign confidence for attack classification
MAX_BENIGN_CONFIDENCE_FOR_ATTACK = 0.6

# Fusion score threshold for unknown attack classification
FUSION_SCORE_THRESHOLD = 0.5

# Handle suspicious traffic (don't block, but log for review)
LOG_SUSPICIOUS_TRAFFIC = True
BLOCK_SUSPICIOUS_TRAFFIC = False


# ============================================================================
# THREAT LEVEL CALCULATION
# ============================================================================

# Threat level is calculated as: historical_level + immediate_threat
# immediate_threat = prediction_confidence * THREAT_MULTIPLIER (if attack detected)
THREAT_MULTIPLIER = 30  # Multiplier for immediate threat calculation

# Minimum immediate threat to trigger payload inspection (bypasses historical requirement)
MIN_IMMEDIATE_THREAT_FOR_PAYLOAD = 15  # If confidence > 0.5, triggers payload inspection

# ============================================================================
# MODEL INTEGRITY SETTINGS
# ============================================================================

# Expected model feature counts (for integrity checking)
FLOW_MODEL_EXPECTED_FEATURES = 17
PAYLOAD_MODEL_EXPECTED_FEATURES = 1504

# Model version metadata
MODEL_VERSION = "2.0.0"

# ============================================================================
# RATE LIMITING
# ============================================================================

# Maximum log entries per second (to prevent log spam)
MAX_LOG_RATE = 10  # entries per second

# Maximum packets to process per second (0 = unlimited)
MAX_PACKET_RATE = 0

# ============================================================================
# PERFORMANCE SETTINGS
# ============================================================================

# Queue size for packet processing (to prevent drops)
PACKET_QUEUE_SIZE = 1000

# Batch size for flow analysis
FLOW_BATCH_SIZE = 100

# CSV export buffering (flush every N rows)
EXPORT_BUFFER_SIZE = 100


# ============================================================================
# ALERT BOT SETTINGS
# ============================================================================

# Enable/disable alert bot
ENABLE_ALERT_BOT = True

# Alert priority thresholds (score-based)
ALERT_CRITICAL_THRESHOLD = 70  # Score >= this = CRITICAL
ALERT_HIGH_THRESHOLD = 50      # Score >= this = HIGH
ALERT_MEDIUM_THRESHOLD = 30    # Score >= this = MEDIUM

# Notification channels
ENABLE_POPUP_ALERTS = True     # Desktop popup notifications
ENABLE_DESKTOP_ALERTS = True   # Windows toast + sound alerts

# Alert deduplication window (seconds)
ALERT_DEDUP_WINDOW = 60        # Ignore duplicate alerts within this window

# Critical servers (alerts for attacks on these get priority boost)
CRITICAL_SERVERS = []          # Add your critical server IPs here

# Telegram bot settings (optional)
TELEGRAM_BOT_TOKEN = ""        # Your Telegram bot token
TELEGRAM_CHAT_ID = ""          # Your Telegram chat ID

# Discord webhook (optional)
DISCORD_WEBHOOK_URL = ""       # Your Discord webhook URL
