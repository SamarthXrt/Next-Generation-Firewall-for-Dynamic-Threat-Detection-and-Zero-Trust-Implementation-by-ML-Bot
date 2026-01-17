# System Architecture 🏗️

## Overview

NG-FIREWALL is designed as a modular, real-time intrusion detection system with advanced machine learning capabilities.

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           NG-FIREWALL SYSTEM                                │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐        │
│  │   Presentation  │    │    Business     │    │      Data       │        │
│  │     Layer       │    │     Logic       │    │     Layer       │        │
│  │                 │    │     Layer       │    │                 │        │
│  │  • GUI (Tkinter)│    │ • ML Engine     │    │ • SQLite DB     │        │
│  │  • CLI Interface│    │ • Detection     │    │ • Model Files   │        │
│  │  • Status Display│   │ • Validation    │    │ • Log Files     │        │
│  └─────────────────┘    └─────────────────┘    └─────────────────┘        │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐        │
│  │   Network       │    │   Firewall      │    │    Logging      │        │
│  │   Capture       │    │   Management    │    │   & Alerting    │        │
│  │                 │    │                 │    │                 │        │
│  │  • Scapy        │    │ • Windows       │    │ • Rotating Logs │        │
│  │  • Packet       │    │ • Linux         │    │ • Database      │        │
│  │  • Flow         │    │ • macOS         │    │ • Notifications │        │
│  └─────────────────┘    └─────────────────┘    └─────────────────┘        │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Core Components

### 1. Network Capture Layer

**Purpose**: Real-time packet capture and flow aggregation

**Components**:
- **Scapy AsyncSniffer**: Captures packets from network interface
- **Flow Aggregator**: Groups packets into bidirectional flows
- **Feature Extractor**: Computes 17 statistical features per flow

**Flow Key Structure**:
```python
flow_key = (src_ip, dst_ip, sport, dport, protocol)
```

### 2. ML Detection Engine

**Architecture**:
```
┌─────────────────────────────────────────────────────────────┐
│                    ML Engine                                │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────┐ │
│  │   Supervised    │  │    Anomaly      │  │  Behavioral │ │
│  │   Detection     │  │   Detection     │  │    Rules    │ │
│  │                 │  │                 │  │             │ │
│  │ • Random Forest │  │ • Isolation     │  │ • Port Scan │ │
│  │ • 15 Attack     │  │   Forest        │  │ • Conn Flood│ │
│  │   Types         │  │ • Dynamic       │  │ • Failed    │ │
│  │ • Confidence    │  │   Thresholds    │  │   Handshake │ │
│  └─────────────────┘  └─────────────────┘  └─────────────┘ │
├─────────────────────────────────────────────────────────────┤
│                    Decision Fusion                          │
│  • Score Fusion (70% Supervised + 30% Anomaly)             │
│  • Dual Confidence Check                                    │
│  • SUSPICIOUS Classification                                │
│  • Flow History Context                                     │
└─────────────────────────────────────────────────────────────┘
```

### 3. Validation & Security Layer

**Validation Pipeline**:
```
Input → Sanitization → Format Check → Safety Check → Business Rules → Action
```

**Safety Checks**:
- Loopback addresses (127.x.x.x)
- Multicast ranges (224.x.x.x - 239.x.x.x)
- Critical DNS servers (8.8.8.8, 1.1.1.1)
- Potential gateways (x.x.x.1, x.x.x.254)

### 4. Firewall Management Layer

**Platform Support**:

| Platform | Command | Rule Format |
|----------|---------|-------------|
| Windows | `netsh advfirewall` | `name="FWML_BlockIP_<ip>"` |
| Linux | `iptables` | `-A INPUT -s <ip> -j DROP` |
| macOS | `pfctl` | `-t blocklist -T add <ip>` |

**Features**:
- Rollback capability with JSON logging
- Prefix-based rule identification
- Batch operations
- Error recovery

### 5. Data Persistence Layer

**Database Schema**:
```sql
CREATE TABLE attacks (
    id INTEGER PRIMARY KEY,
    timestamp TEXT,
    attack_type TEXT,
    is_known BOOLEAN,
    src_ip TEXT,
    dst_ip TEXT,
    protocol INTEGER,
    prediction_confidence REAL,
    anomaly_score REAL,
    action_taken TEXT
);

CREATE TABLE ip_reputation (
    ip_address TEXT PRIMARY KEY,
    threat_level INTEGER,
    attack_count INTEGER,
    last_seen TEXT,
    is_blocked BOOLEAN
);
```

**File Organization**:
```
data/
├── firewall_model_pretrained.pkl
├── firewall_attack_log.db
└── cicids2017_prepared.csv

logs/
├── detection.log
├── firewall.log
└── errors.log
```

### 6. Logging & Monitoring Layer

| Logger | Purpose | Rotation |
|--------|---------|----------|
| Detection | ML decisions | 10MB, 5 files |
| Firewall | Rule changes | 10MB, 5 files |
| Errors | System errors | 10MB, 5 files |

## Data Flow

### Packet Processing Pipeline

```
Network Traffic → Packet Capture → Flow Aggregation → Feature Extraction
                                                              ↓
Action (Block/Log) ← Validation ← Detection Decision ← ML Prediction
```

### Detection Decision Flow

```
Features → Supervised Model → Anomaly Detection → Behavioral Rules
                    ↓                  ↓                  ↓
                    └──────────────────┴──────────────────┘
                                       ↓
                              Decision Fusion
                                       ↓
                    ┌──────────────────┼──────────────────┐
                    ↓                  ↓                  ↓
                 BENIGN           SUSPICIOUS           ATTACK
                    ↓                  ↓                  ↓
                  Log              Flag for           Block IP
                                   Review             + Log
```

## Feature Engineering

### 17 Network Flow Features

| # | Feature | Description |
|---|---------|-------------|
| 1 | Flow Duration | Total flow duration (ms) |
| 2 | Tot Fwd Pkts | Forward packet count |
| 3 | Tot Bwd Pkts | Backward packet count |
| 4 | TotLen Fwd Pkts | Total forward bytes |
| 5 | TotLen Bwd Pkts | Total backward bytes |
| 6 | Fwd Pkt Len Mean | Mean forward packet size |
| 7 | Bwd Pkt Len Mean | Mean backward packet size |
| 8 | Flow Byts/s | Bytes per second |
| 9 | Flow Pkts/s | Packets per second |
| 10 | Flow IAT Mean | Mean inter-arrival time |
| 11 | Fwd IAT Mean | Mean forward IAT |
| 12 | Bwd IAT Mean | Mean backward IAT |
| 13 | Fwd PSH Flags | Forward PSH flag count |
| 14 | SYN Flag Cnt | SYN flag count |
| 15 | ACK Flag Cnt | ACK flag count |
| 16 | Init Fwd Win Byts | Initial forward window |
| 17 | Init Bwd Win Byts | Initial backward window |

## Security Architecture

### Admin Privilege Validation

```python
# Windows
ctypes.windll.shell32.IsUserAnAdmin()

# Linux/macOS
os.geteuid() == 0
```

### Input Validation Pipeline

```
Raw Input → Type Check → Format Validation → Range Check → Safety Check → Accept/Reject
```

### Rollback Mechanism

```json
{
    "timestamp": "2025-12-03T10:15:30",
    "action": "block",
    "ip": "192.168.1.100",
    "rule_name": "FWML_BlockIP_192.168.1.100",
    "success": true
}
```

## Performance Characteristics

| Metric | Value |
|--------|-------|
| Packet Processing | ~1000 pps |
| Memory Baseline | ~200MB |
| Memory per 1000 flows | ~1MB |
| Detection Latency | <100ms |
| Model Load Time | ~2s |

## Scalability Considerations

### Current Limitations
- Single-threaded packet processing
- In-memory flow tracking
- Local SQLite database

### Future Enhancements
- Multi-threaded processing
- Distributed flow tracking
- PostgreSQL/TimescaleDB support
- Kubernetes deployment
