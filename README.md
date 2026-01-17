# NG-FIREWALL 🛡️

**Next-Generation Machine Learning-based Intrusion Detection System**

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://python.org)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-green.svg)]()
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Production%20Ready-brightgreen.svg)]()

## 🚀 Overview

NG-FIREWALL is an advanced, real-time network intrusion detection system that combines machine learning with intelligent rule-based detection. It monitors network traffic in real-time, detects 15 different types of attacks, and can automatically block malicious IPs across Windows, Linux, and macOS platforms.

### Key Features

- 🤖 **Advanced ML Detection**: Detects 15+ attack types with 86% F1-score
- 🔍 **Dual Detection Engine**: Supervised learning + anomaly detection
- 🌐 **Cross-Platform**: Windows (netsh), Linux (iptables), macOS (pfctl)
- 🔄 **Rollback Capability**: Undo firewall changes with full audit trail
- 📊 **Real-time Monitoring**: Live packet capture and analysis
- 🎯 **Smart Classification**: BENIGN, ATTACK, SUSPICIOUS, UNKNOWN categories
- 📈 **Flow-based Analysis**: Historical context for better detection
- 🔒 **Admin Security**: Privilege validation and secure operations
- 📝 **Comprehensive Logging**: Rotating logs with different severity levels
- 🧪 **Extensive Testing**: Integration, rollback, and accuracy tests

## 📋 Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [Architecture](#architecture)
- [Attack Detection](#attack-detection)
- [Configuration](#configuration)
- [Usage](#usage)
- [API Reference](#api-reference)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)

## 🔧 Installation

### Prerequisites

- **Python 3.8+**
- **Administrator/Root privileges** (required for firewall operations)
- **Windows 10/11**, **Linux**, or **macOS**

### Quick Install

```bash
# Clone the repository
git clone https://github.com/yourusername/ng-firewall.git
cd ng-firewall

# Install dependencies
pip install -r requirements.txt

# Run as administrator/root
sudo python main.py  # Linux/macOS
# or Run as Administrator on Windows
python main.py
```

### Package Installation

```bash
pip install -e .
```

## 🚀 Quick Start

### 1. Start the Application

```bash
python main.py
```

### 2. Begin Monitoring

1. Click **"Start Monitoring"** in the GUI
2. The system will begin capturing and analyzing network traffic
3. Attacks will be displayed in real-time

### 3. Test Detection

```bash
# Run integration tests
python test_integration.py

# Test ML predictions
python test_predictions.py
```

## 🏗️ Architecture

### System Components

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Network       │    │   NG-FIREWALL    │    │   Actions       │
│   Traffic       │───▶│   Detection      │───▶│   & Logging     │
│                 │    │   Engine         │    │                 │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

### Core Modules

| Module | Purpose |
|--------|---------|
| `main.py` | Core application with GUI and monitoring |
| `ml_engine.py` | Centralized ML predictions with 7 enhancements |
| `firewall_manager.py` | Admin checks, blocking, rollback |
| `validators.py` | IP/port/protocol validation |
| `attack_logger.py` | SQLite database operations |
| `logger.py` | Centralized rotating log files |
| `auto_block.py` | Cross-platform firewall blocking |
| `config.py` | All configuration settings |

## 🎯 Attack Detection

### Hybrid Detection System

NG-FIREWALL uses a two-tier detection approach:

1. **Flow-based Detection** (always active): Analyzes network flow statistics
2. **Payload Inspection** (triggered when threat ≥ 20): Deep packet inspection using ML

```
Packet → Flow Analysis → Threat Level Check
                              │
                              ├─ threat < 20 → Continue normal flow
                              │
                              └─ threat ≥ 20 → Trigger Payload Inspection
                                                    │
                                                    └─ Analyze 1500 payload bytes
```

### Supported Attack Types (15)

| Attack Type | Description | Threat Level |
|-------------|-------------|--------------|
| DoS Hulk | HTTP flood attack | High |
| DoS GoldenEye | HTTP DoS tool | High |
| DoS Slowloris | Slow HTTP attack | High |
| DoS slowhttptest | Slow HTTP POST | High |
| DDoS | Distributed DoS | Critical |
| PortScan | Port scanning | Medium |
| FTP-Patator | FTP brute force | High |
| SSH-Patator | SSH brute force | High |
| Web Attack - Brute Force | Web login attacks | High |
| Web Attack - XSS | Cross-site scripting | High |
| Web Attack - SQL Injection | SQL injection | Critical |
| Bot | Botnet traffic | High |
| Infiltration | Network infiltration | Critical |
| Heartbleed | SSL/TLS vulnerability | Critical |
| BENIGN | Normal traffic | None |

### Detection Methods

1. **Supervised Learning**: Random Forest classifier trained on CIC-IDS2017
2. **Anomaly Detection**: Isolation Forest for unknown attacks
3. **Behavioral Rules**: Port scan, connection flood detection
4. **Flow Analysis**: Historical IP behavior tracking

### 7 Enhanced Prediction Features

1. **Dual Confidence Check** - Validates both attack and benign confidence
2. **Dynamic Anomaly Thresholds** - Context-aware sensitivity
3. **SUSPICIOUS Classification** - Borderline cases for manual review
4. **Score Fusion** - 70% supervised + 30% anomaly weighted combination
5. **Explainability Logging** - Full reasoning for every decision
6. **Attack-Type Confidence Rules** - Strong validation before blocking
7. **Flow-based Decision Integration** - Historical IP behavior analysis

## ⚙️ Configuration

### Key Settings (`config.py`)

```python
# Detection thresholds
MIN_PREDICTION_CONFIDENCE = 0.35
UNKNOWN_ATTACK_THRESHOLD = -0.40

# Enhanced prediction
USE_ENHANCED_PREDICTION = True
FUSION_WEIGHT_SUPERVISED = 0.7
FUSION_WEIGHT_ANOMALY = 0.3

# Auto-blocking
AUTO_BLOCK_ENABLED = False
MIN_THREAT_LEVEL_FOR_BLOCK = 7
```

## 💻 Usage

### GUI Interface

- **Start/Stop Monitoring**: Control packet capture
- **Live Statistics**: Real-time counters
- **Attack History**: Database of detected threats
- **Auto-block Toggle**: Enable/disable automatic blocking

### Programmatic Usage

```python
from ml_engine import MLEngine
from validators import validate_ip
from firewall_manager import add_block_ip_rule

# Load ML engine
engine = MLEngine()
engine.load_model()

# Make prediction
result = engine.predict_with_flow_context(features, src_ip)

if result['is_attack']:
    print(f"Attack: {result['label']} ({result['confidence']:.2%})")
    if validate_ip(src_ip)[0]:
        add_block_ip_rule(src_ip)
```

## 🧪 Testing

```bash
# Integration tests
python test_integration.py

# ML prediction tests
python test_predictions.py

# Firewall rollback tests (requires admin)
python test_rollback.py
```

## 🔍 Troubleshooting

### Common Issues

| Issue | Solution |
|-------|----------|
| "No attacks detected" | Scan external IPs, not localhost |
| "Permission denied" | Run as Administrator/root |
| "Model not found" | Check `data/firewall_model_pretrained.pkl` |
| High false positives | Increase `MIN_PREDICTION_CONFIDENCE` |

### Debug Logging

```bash
# Check logs
type logs\detection.log    # Windows
cat logs/detection.log     # Linux/macOS
```

## 📊 Performance

- **Overall Accuracy**: 86%
- **F1-Score**: 0.86
- **Packet Processing**: ~1000 packets/second
- **Detection Latency**: <100ms per packet

## 🔒 Security Features

- ✅ Admin privilege validation (Windows/Linux/macOS)
- ✅ Input validation for IPs, ports, protocols
- ✅ Critical infrastructure protection
- ✅ Rollback capability for all firewall changes
- ✅ Comprehensive audit logging

## 📁 Project Structure

```
ng-firewall/
├── main.py                 # Core application
├── ml_engine.py            # ML prediction engine
├── firewall_manager.py     # Firewall operations
├── validators.py           # Input validation
├── attack_logger.py        # Database operations
├── logger.py               # Logging framework
├── auto_block.py           # Cross-platform blocking
├── config.py               # Configuration
├── requirements.txt        # Dependencies
├── setup.py                # Package setup
├── data/                   # Models, databases, datasets
│   ├── firewall_model_pretrained.pkl
│   ├── firewall_attack_log.db
│   └── *.csv
├── logs/                   # Log files
│   ├── detection.log
│   ├── firewall.log
│   └── errors.log
├── docs/                   # Documentation
│   ├── API_REFERENCE.md
│   ├── ARCHITECTURE.md
│   ├── CONFIGURATION.md
│   └── TROUBLESHOOTING.md
└── tests/                  # Test files
    ├── test_integration.py
    ├── test_predictions.py
    └── test_rollback.py
```

## 🤝 Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open Pull Request

## 📄 License

MIT License - see [LICENSE](LICENSE) for details.

---

**Made with ❤️ for network security**

*NG-FIREWALL - Protecting networks with intelligent machine learning*
