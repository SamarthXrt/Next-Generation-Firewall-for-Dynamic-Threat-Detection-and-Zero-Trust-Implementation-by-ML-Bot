# Attack Detection Guide 🎯

## Overview

NG-FIREWALL uses a multi-layered detection approach combining supervised machine learning, anomaly detection, and behavioral rules to identify 15+ attack types.

## Detection Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Detection Pipeline                       │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  Network Traffic → Feature Extraction → Detection Engine   │
│                                                             │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │ Supervised  │  │  Anomaly    │  │ Behavioral  │        │
│  │ Learning    │  │ Detection   │  │   Rules     │        │
│  │             │  │             │  │             │        │
│  │ 15 Attack   │  │ Unknown     │  │ Port Scan   │        │
│  │ Types       │  │ Attacks     │  │ Flood       │        │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘        │
│         │                │                │                │
│         └────────────────┼────────────────┘                │
│                          │                                 │
│                   Decision Fusion                          │
│                          │                                 │
│         ┌────────────────┼────────────────┐                │
│         ▼                ▼                ▼                │
│      BENIGN         SUSPICIOUS         ATTACK              │
└─────────────────────────────────────────────────────────────┘
```

## Supported Attack Types

### DoS Attacks (Denial of Service)

| Attack | Description | Detection Method |
|--------|-------------|------------------|
| **DoS Hulk** | HTTP flood using random URLs | High packet rate, HTTP patterns |
| **DoS GoldenEye** | HTTP DoS with keep-alive | Connection patterns, HTTP headers |
| **DoS Slowloris** | Slow HTTP headers | Long connections, partial headers |
| **DoS slowhttptest** | Slow HTTP POST | Slow data transmission |
| **DDoS** | Distributed DoS | Multiple sources, high volume |

**Key Features:**
- High `Flow Pkts/s` (packets per second)
- High `Flow Byts/s` (bytes per second)
- Abnormal `Flow Duration`
- High `SYN Flag Cnt`

### Brute Force Attacks

| Attack | Description | Detection Method |
|--------|-------------|------------------|
| **FTP-Patator** | FTP login brute force | Repeated FTP connections |
| **SSH-Patator** | SSH login brute force | Repeated SSH connections |
| **Web Attack - Brute Force** | Web login attacks | Repeated HTTP POST |

**Key Features:**
- Multiple connections to same port
- Short flow duration
- Repeated patterns
- High connection rate

### Web Attacks

| Attack | Description | Detection Method |
|--------|-------------|------------------|
| **Web Attack - XSS** | Cross-site scripting | Payload patterns |
| **Web Attack - SQL Injection** | SQL injection | Query patterns |

**Key Features:**
- HTTP traffic patterns
- Abnormal payload sizes
- Specific port (80, 443)

### Reconnaissance

| Attack | Description | Detection Method |
|--------|-------------|------------------|
| **PortScan** | Port scanning | Multiple ports, short connections |

**Key Features:**
- 20+ unique destination ports
- Within 30-second window
- Short flow duration
- High SYN, low SYN-ACK ratio

### Other Attacks

| Attack | Description | Detection Method |
|--------|-------------|------------------|
| **Bot** | Botnet traffic | C&C communication patterns |
| **Infiltration** | Network infiltration | Lateral movement |
| **Heartbleed** | SSL/TLS vulnerability | OpenSSL exploit patterns |

## Detection Methods

### 1. Supervised Learning (Random Forest)

**Training Data:** CIC-IDS2017 dataset with 15 attack types

**Model Characteristics:**
- 100 decision trees
- 17 network flow features
- 86% overall accuracy
- Attack-specific confidence thresholds

**Prediction Process:**
```python
# Get probability distribution
probabilities = model.predict_proba(features)

# Find highest attack probability
attack_confidence = max(probabilities[attack_classes])

# Apply attack-specific threshold
if attack_confidence >= ATTACK_THRESHOLDS[attack_type]:
    classify_as_attack()
```

### 2. Anomaly Detection (Isolation Forest)

**Purpose:** Detect unknown/zero-day attacks

**How It Works:**
- Learns normal traffic patterns
- Identifies deviations from normal
- Assigns anomaly scores (negative = more anomalous)

**Thresholds:**
```python
# Default threshold
UNKNOWN_ATTACK_THRESHOLD = -0.40

# Dynamic thresholds based on context
if supervised_says_benign:
    threshold = -0.35  # More sensitive
else:
    threshold = -0.50  # Less sensitive
```

### 3. Behavioral Rules

**Port Scan Detection:**
```python
if unique_ports >= 20 and time_window <= 30:
    if syn_count > 0 and syn_ack_ratio < 0.3:
        classify_as_portscan()
```

**Connection Flood Detection:**
```python
if connections_per_second >= 50:
    classify_as_flood()
```

**Failed Handshake Detection:**
```python
if syn_count > 10 and syn_ack_count / syn_count < 0.2:
    flag_as_suspicious()
```

## Enhanced Prediction Features

### 1. Dual Confidence Check

Validates both attack AND benign confidence:

```python
if attack_confidence >= threshold:
    if benign_confidence <= 0.6:  # Not too confident it's benign
        classify_as_attack()
    else:
        classify_as_suspicious()  # Conflicting signals
```

### 2. Dynamic Anomaly Thresholds

Adjusts sensitivity based on context:

```python
if supervised_label == "BENIGN":
    # More sensitive for benign predictions
    anomaly_threshold = -0.35
else:
    # Less sensitive for attack predictions
    anomaly_threshold = -0.50
```

### 3. SUSPICIOUS Classification

For borderline cases requiring manual review:

```python
if 0.30 <= confidence < 0.40:
    classify_as_suspicious()
elif attack_confidence > 0.4 and benign_confidence > 0.5:
    classify_as_suspicious()  # Conflicting signals
```

### 4. Score Fusion

Combines supervised and anomaly scores:

```python
# Normalize anomaly score to 0-1
normalized_anomaly = (anomaly_score + 1) / 2

# Weighted combination
fusion_score = (supervised_confidence * 0.7) + (normalized_anomaly * 0.3)

if fusion_score >= 0.5:
    classify_as_attack()
```

### 5. Flow-Based Context

Uses historical IP behavior:

```python
flow_history = get_flow_history(src_ip)

if flow_history['attack_ratio'] > 0.5:
    # IP has history of attacks
    lower_threshold()
    
if flow_history['suspicious_count'] > 3:
    # Multiple suspicious flows
    flag_for_review()
```

### 6. Attack-Type Confidence Rules

Different thresholds per attack type:

| Attack Type | Min Confidence | Rationale |
|-------------|----------------|-----------|
| PortScan | 0.35 | Subtle patterns |
| DoS Hulk | 0.45 | Clear patterns |
| Heartbleed | 0.60 | Avoid false positives |
| DDoS | 0.50 | High impact |

### 7. Explainability Logging

Every decision includes reasoning:

```python
result = {
    'label': 'DoS Hulk',
    'decision_reason': 'SUPERVISED: High confidence (0.856) attack detection. '
                       'Attack confidence (0.856) exceeds threshold (0.45). '
                       'Benign confidence (0.12) is low. '
                       'Anomaly score (-0.234) indicates unusual traffic.'
}
```

## Feature Engineering

### 17 Network Flow Features

| # | Feature | Description | Attack Relevance |
|---|---------|-------------|------------------|
| 1 | Flow Duration | Total duration (ms) | DoS: very short or very long |
| 2 | Tot Fwd Pkts | Forward packets | DoS: very high |
| 3 | Tot Bwd Pkts | Backward packets | Scan: very low |
| 4 | TotLen Fwd Pkts | Forward bytes | DoS: very high |
| 5 | TotLen Bwd Pkts | Backward bytes | Scan: very low |
| 6 | Fwd Pkt Len Mean | Mean fwd size | Varies by attack |
| 7 | Bwd Pkt Len Mean | Mean bwd size | Varies by attack |
| 8 | Flow Byts/s | Bytes/second | DoS: very high |
| 9 | Flow Pkts/s | Packets/second | DoS: very high |
| 10 | Flow IAT Mean | Inter-arrival time | Slowloris: very high |
| 11 | Fwd IAT Mean | Forward IAT | Pattern indicator |
| 12 | Bwd IAT Mean | Backward IAT | Pattern indicator |
| 13 | Fwd PSH Flags | PSH flag count | Data transfer pattern |
| 14 | SYN Flag Cnt | SYN flags | Scan: high |
| 15 | ACK Flag Cnt | ACK flags | Connection pattern |
| 16 | Init Fwd Win Byts | Initial window | OS fingerprinting |
| 17 | Init Bwd Win Byts | Initial window | OS fingerprinting |

## Tuning Detection

### Reduce False Positives

```python
# Increase confidence thresholds
MIN_PREDICTION_CONFIDENCE = 0.50
MIN_ATTACK_CONFIDENCE = 0.50

# Decrease anomaly sensitivity
UNKNOWN_ATTACK_THRESHOLD = -0.50

# Require stronger evidence
MAX_BENIGN_CONFIDENCE_FOR_ATTACK = 0.5
```

### Reduce False Negatives

```python
# Decrease confidence thresholds
MIN_PREDICTION_CONFIDENCE = 0.30
MIN_ATTACK_CONFIDENCE = 0.30

# Increase anomaly sensitivity
UNKNOWN_ATTACK_THRESHOLD = -0.30

# Accept weaker evidence
MAX_BENIGN_CONFIDENCE_FOR_ATTACK = 0.7
```

### Attack-Specific Tuning

```python
# More sensitive port scan detection
ATTACK_PROFILES["PortScan"]["min_confidence"] = 0.30
PORTSCAN_MIN_UNIQUE_PORTS = 15

# Less sensitive DoS detection (reduce false positives)
ATTACK_PROFILES["DoS Hulk"]["min_confidence"] = 0.55
```

## Testing Detection

### Generate Test Traffic

```bash
# From another machine
nmap -sS -T4 -p 1-1000 <firewall_ip>  # Port scan
hping3 -S --flood -p 80 <firewall_ip>  # SYN flood
```

### Verify Detection

```bash
# Check logs
tail -f logs/detection.log

# Run prediction tests
python test_predictions.py
```

### Expected Results

```
Port Scan: Detected within 30 seconds
DoS Attack: Detected within 5 seconds
Brute Force: Detected after 10+ attempts
Unknown Attack: Flagged by anomaly detection
```
