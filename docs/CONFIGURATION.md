# Configuration Guide ⚙️

## Overview

All configuration settings are centralized in `config.py`. This guide explains each setting and how to tune them for your environment.

## Detection Thresholds

### Basic Thresholds

```python
# Minimum confidence for supervised model to classify as attack
MIN_PREDICTION_CONFIDENCE = 0.35

# Anomaly detection threshold (more negative = more anomalous)
UNKNOWN_ATTACK_THRESHOLD = -0.40

# Minimum attack confidence for classification
MIN_ATTACK_CONFIDENCE = 0.35
```

**Tuning Guide:**
- **Higher values** = Fewer false positives, may miss subtle attacks
- **Lower values** = More sensitive, may increase false positives

### Enhanced Prediction Settings

```python
# Enable advanced ML features
USE_ENHANCED_PREDICTION = True

# Score fusion weights
FUSION_WEIGHT_SUPERVISED = 0.7    # Supervised model weight
FUSION_WEIGHT_ANOMALY = 0.3       # Anomaly detection weight

# Dual confidence check
MAX_BENIGN_CONFIDENCE_FOR_ATTACK = 0.6
```

**Score Fusion Formula:**
```
fusion_score = (supervised_confidence * 0.7) + (normalized_anomaly * 0.3)
```

## Attack-Specific Profiles

Each attack type has customized detection parameters:

```python
ATTACK_PROFILES = {
    "DoS Hulk": {
        "min_confidence": 0.45,
        "threat_level": 8,
        "auto_block": True
    },
    "PortScan": {
        "min_confidence": 0.35,
        "threat_level": 5,
        "auto_block": False
    },
    "DDoS": {
        "min_confidence": 0.50,
        "threat_level": 9,
        "auto_block": True
    },
    # ... more attack types
}
```

### Attack Confidence Thresholds

| Attack Type | Min Confidence | Threat Level |
|-------------|----------------|--------------|
| DoS Hulk | 0.45 | 8 |
| DoS GoldenEye | 0.45 | 8 |
| DoS Slowloris | 0.40 | 7 |
| DDoS | 0.50 | 9 |
| PortScan | 0.35 | 5 |
| FTP-Patator | 0.45 | 7 |
| SSH-Patator | 0.45 | 7 |
| Web Attack - XSS | 0.50 | 8 |
| Web Attack - SQL Injection | 0.50 | 9 |
| Bot | 0.50 | 8 |
| Infiltration | 0.55 | 9 |
| Heartbleed | 0.60 | 10 |

## Port Scan Detection

```python
# Minimum unique ports to trigger port scan detection
PORTSCAN_MIN_UNIQUE_PORTS = 20

# Time window for port counting (seconds)
PORTSCAN_WINDOW_SECONDS = 30

# Minimum scan rate (ports per second)
PORTSCAN_MIN_RATE = 0.67  # 20 ports / 30 seconds
```

**Detection Logic:**
```python
if unique_ports >= 20 and time_window <= 30:
    classify_as_portscan()
```

## Auto-Blocking Settings

```python
# Global auto-block toggle
AUTO_BLOCK_ENABLED = False

# Minimum threat level to trigger auto-block (0-10)
MIN_THREAT_LEVEL_FOR_BLOCK = 7

# Block duration (seconds, 0 = permanent)
BLOCK_DURATION = 0

# Maximum IPs to block per minute (rate limiting)
MAX_BLOCKS_PER_MINUTE = 10
```

**Threat Level Scale:**
| Level | Severity | Action |
|-------|----------|--------|
| 0-3 | Low | Log only |
| 4-6 | Medium | Log + Alert |
| 7-9 | High | Log + Alert + Block |
| 10 | Critical | Immediate block |

## File Paths

```python
import os

# Project directory
PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))

# Data directory
DATA_DIR = os.path.join(PROJECT_DIR, "data")

# Model file
MODEL_FILE = os.path.join(DATA_DIR, "firewall_model_pretrained.pkl")

# Database file
DATABASE_FILE = os.path.join(DATA_DIR, "firewall_attack_log.db")

# Training data
TRAINING_DATA = os.path.join(DATA_DIR, "cicids2017_prepared.csv")

# Log directory
LOG_DIR = os.path.join(PROJECT_DIR, "logs")
```

## Logging Configuration

```python
# Log levels: DEBUG, INFO, WARNING, ERROR, CRITICAL
LOG_LEVEL = "INFO"

# Log file rotation
LOG_MAX_BYTES = 10 * 1024 * 1024  # 10MB
LOG_BACKUP_COUNT = 5

# Log benign traffic (can be verbose)
LOG_BENIGN_TRAFFIC = False

# Debug detection decisions
DEBUG_DETECTION = False
```

### Log File Locations

| Log File | Purpose |
|----------|---------|
| `logs/detection.log` | ML detection decisions |
| `logs/firewall.log` | Firewall rule changes |
| `logs/errors.log` | System errors |

## Network Settings

```python
# Network interface to monitor (None = auto-detect)
NETWORK_INTERFACE = None

# Packet capture filter (BPF syntax)
CAPTURE_FILTER = "ip"

# Flow timeout (seconds)
FLOW_TIMEOUT = 120

# Maximum flows to track
MAX_FLOWS = 10000
```

## GUI Settings

```python
# Window dimensions
WINDOW_WIDTH = 1200
WINDOW_HEIGHT = 800

# Refresh rate (milliseconds)
REFRESH_RATE = 1000

# Maximum rows in live monitor
MAX_DISPLAY_ROWS = 1000

# Color scheme
COLORS = {
    "benign": "#90EE90",      # Light green
    "attack": "#FF6B6B",      # Red
    "suspicious": "#FFD93D",  # Yellow
    "unknown": "#6C5CE7"      # Purple
}
```

## Environment-Specific Configurations

### Development

```python
# config_dev.py
DEBUG_DETECTION = True
LOG_LEVEL = "DEBUG"
LOG_BENIGN_TRAFFIC = True
AUTO_BLOCK_ENABLED = False
MIN_PREDICTION_CONFIDENCE = 0.30
```

### Production

```python
# config_prod.py
DEBUG_DETECTION = False
LOG_LEVEL = "INFO"
LOG_BENIGN_TRAFFIC = False
AUTO_BLOCK_ENABLED = True
MIN_PREDICTION_CONFIDENCE = 0.40
MIN_THREAT_LEVEL_FOR_BLOCK = 8
```

### High-Security

```python
# config_highsec.py
MIN_PREDICTION_CONFIDENCE = 0.25
UNKNOWN_ATTACK_THRESHOLD = -0.30
AUTO_BLOCK_ENABLED = True
MIN_THREAT_LEVEL_FOR_BLOCK = 5
PORTSCAN_MIN_UNIQUE_PORTS = 10
```

## Configuration Best Practices

### 1. Start Conservative
Begin with higher thresholds and lower sensitivity:
```python
MIN_PREDICTION_CONFIDENCE = 0.50
AUTO_BLOCK_ENABLED = False
```

### 2. Monitor and Adjust
Review logs and adjust based on false positive/negative rates:
```python
# If too many false positives:
MIN_PREDICTION_CONFIDENCE = 0.55

# If missing attacks:
MIN_PREDICTION_CONFIDENCE = 0.40
```

### 3. Enable Auto-Block Gradually
1. Start with logging only
2. Enable for high-confidence attacks
3. Gradually lower threshold

### 4. Use Attack-Specific Profiles
Different attacks need different thresholds:
```python
# Port scans are subtle - lower threshold
"PortScan": {"min_confidence": 0.35}

# Heartbleed is critical - higher threshold to avoid false positives
"Heartbleed": {"min_confidence": 0.60}
```

## Validation

### Check Configuration

```python
python -c "import config; print('Config OK')"
```

### Verify Paths

```python
python -c "
import config
import os
print(f'Data dir exists: {os.path.exists(config.DATA_DIR)}')
print(f'Model exists: {os.path.exists(config.MODEL_FILE)}')
print(f'DB exists: {os.path.exists(config.DATABASE_FILE)}')
"
```

### Test Detection Thresholds

```python
python test_predictions.py
```
