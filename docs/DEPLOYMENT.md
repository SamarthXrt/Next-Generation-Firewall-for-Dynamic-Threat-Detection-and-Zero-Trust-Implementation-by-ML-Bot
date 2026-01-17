# Deployment Guide 🚀

## Overview

This guide covers deploying NG-FIREWALL in various environments from development to production.

## Deployment Options

### 1. Standalone Deployment

Single machine deployment for small networks.

```bash
# Install
pip install -r requirements.txt

# Configure
cp config.py config_local.py
# Edit config_local.py

# Run
sudo python main.py
```

### 2. Service Deployment

Run as a system service for continuous monitoring.

#### Linux (systemd)

Create service file `/etc/systemd/system/ng-firewall.service`:

```ini
[Unit]
Description=NG-FIREWALL Intrusion Detection System
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/ng-firewall
ExecStart=/opt/ng-firewall/venv/bin/python main.py --headless
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable ng-firewall
sudo systemctl start ng-firewall
sudo systemctl status ng-firewall
```

#### Windows (Service)

Use NSSM (Non-Sucking Service Manager):

```cmd
# Download NSSM from nssm.cc
nssm install NGFirewall "C:\Python39\python.exe" "C:\ng-firewall\main.py"
nssm set NGFirewall AppDirectory "C:\ng-firewall"
nssm start NGFirewall
```

### 3. Docker Deployment

#### Dockerfile

```dockerfile
FROM python:3.9-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    iptables \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements first for caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Create data and logs directories
RUN mkdir -p data logs

# Expose any needed ports (if web interface added)
# EXPOSE 8080

# Run as root for firewall access
USER root

# Default command
CMD ["python", "main.py", "--headless"]
```

#### docker-compose.yml

```yaml
version: '3.8'

services:
  ng-firewall:
    build: .
    container_name: ng-firewall
    restart: unless-stopped
    network_mode: host
    cap_add:
      - NET_ADMIN
      - NET_RAW
    volumes:
      - ./data:/app/data
      - ./logs:/app/logs
      - ./config.py:/app/config.py:ro
    environment:
      - PYTHONUNBUFFERED=1
```

Build and run:
```bash
docker-compose up -d
docker-compose logs -f
```

## Production Configuration

### Recommended Settings

```python
# config_production.py

# Detection - balanced for production
MIN_PREDICTION_CONFIDENCE = 0.40
UNKNOWN_ATTACK_THRESHOLD = -0.45
USE_ENHANCED_PREDICTION = True

# Auto-blocking - enabled with safeguards
AUTO_BLOCK_ENABLED = True
MIN_THREAT_LEVEL_FOR_BLOCK = 8
MAX_BLOCKS_PER_MINUTE = 5

# Logging - production level
LOG_LEVEL = "INFO"
DEBUG_DETECTION = False
LOG_BENIGN_TRAFFIC = False

# Performance
MAX_FLOWS = 10000
FLOW_TIMEOUT = 120
```

### Security Hardening

1. **Restrict file permissions:**
```bash
chmod 700 /opt/ng-firewall
chmod 600 /opt/ng-firewall/config.py
chmod 600 /opt/ng-firewall/data/*
```

2. **Use dedicated user:**
```bash
# Create user (still needs root for firewall)
useradd -r -s /bin/false ngfirewall
```

3. **Enable audit logging:**
```python
LOG_LEVEL = "INFO"
LOG_ALL_FIREWALL_CHANGES = True
```

## High Availability Setup

### Active-Passive

```
┌─────────────────┐     ┌─────────────────┐
│   Primary       │     │   Secondary     │
│   NG-FIREWALL   │────▶│   NG-FIREWALL   │
│   (Active)      │     │   (Standby)     │
└─────────────────┘     └─────────────────┘
         │                       │
         └───────────┬───────────┘
                     │
              ┌──────▼──────┐
              │   Shared    │
              │   Database  │
              └─────────────┘
```

### Load Balanced

```
                    ┌─────────────────┐
                    │   Load          │
                    │   Balancer      │
                    └────────┬────────┘
                             │
         ┌───────────────────┼───────────────────┐
         │                   │                   │
┌────────▼────────┐ ┌────────▼────────┐ ┌────────▼────────┐
│   NG-FIREWALL   │ │   NG-FIREWALL   │ │   NG-FIREWALL   │
│   Instance 1    │ │   Instance 2    │ │   Instance 3    │
└─────────────────┘ └─────────────────┘ └─────────────────┘
         │                   │                   │
         └───────────────────┼───────────────────┘
                             │
                    ┌────────▼────────┐
                    │   Centralized   │
                    │   Database      │
                    └─────────────────┘
```

## Monitoring & Alerting

### Health Checks

```python
# health_check.py
import requests
import sys

def check_health():
    try:
        # Check if process is running
        # Check database connectivity
        # Check model loaded
        return True
    except Exception as e:
        print(f"Health check failed: {e}")
        return False

if __name__ == "__main__":
    sys.exit(0 if check_health() else 1)
```

### Prometheus Metrics

```python
# metrics.py
from prometheus_client import Counter, Gauge, start_http_server

# Metrics
attacks_detected = Counter('ngfw_attacks_total', 'Total attacks detected', ['type'])
ips_blocked = Counter('ngfw_ips_blocked_total', 'Total IPs blocked')
active_flows = Gauge('ngfw_active_flows', 'Number of active flows')
detection_latency = Gauge('ngfw_detection_latency_ms', 'Detection latency in ms')

# Start metrics server
start_http_server(9090)
```

### Log Aggregation

Send logs to centralized logging:

```python
# logging_config.py
import logging
from logging.handlers import SysLogHandler

# Syslog handler
syslog_handler = SysLogHandler(address=('logserver.example.com', 514))
syslog_handler.setLevel(logging.INFO)

# Add to logger
logger = logging.getLogger('detection')
logger.addHandler(syslog_handler)
```

## Backup & Recovery

### Backup Script

```bash
#!/bin/bash
# backup.sh

BACKUP_DIR="/backup/ng-firewall"
DATE=$(date +%Y%m%d_%H%M%S)

# Create backup directory
mkdir -p $BACKUP_DIR

# Backup database
cp data/firewall_attack_log.db $BACKUP_DIR/db_$DATE.db

# Backup model
cp data/firewall_model_pretrained.pkl $BACKUP_DIR/model_$DATE.pkl

# Backup config
cp config.py $BACKUP_DIR/config_$DATE.py

# Backup logs
tar -czf $BACKUP_DIR/logs_$DATE.tar.gz logs/

# Cleanup old backups (keep 7 days)
find $BACKUP_DIR -mtime +7 -delete

echo "Backup completed: $DATE"
```

### Recovery Procedure

1. Stop service
2. Restore files from backup
3. Verify integrity
4. Start service
5. Verify operation

```bash
# Stop service
sudo systemctl stop ng-firewall

# Restore
cp /backup/ng-firewall/db_latest.db data/firewall_attack_log.db
cp /backup/ng-firewall/model_latest.pkl data/firewall_model_pretrained.pkl

# Verify
python test_integration.py

# Start
sudo systemctl start ng-firewall
```

## Performance Tuning

### System Tuning

```bash
# Increase network buffer sizes
sysctl -w net.core.rmem_max=16777216
sysctl -w net.core.wmem_max=16777216

# Increase file descriptors
ulimit -n 65535
```

### Application Tuning

```python
# High-performance settings
MAX_FLOWS = 50000
FLOW_TIMEOUT = 60
LOG_BENIGN_TRAFFIC = False
DEBUG_DETECTION = False
```

## Maintenance

### Regular Tasks

| Task | Frequency | Command |
|------|-----------|---------|
| Log rotation | Daily | Automatic |
| Database cleanup | Weekly | `python cleanup_db.py` |
| Model retraining | Monthly | `python train.py` |
| Backup | Daily | `./backup.sh` |
| Health check | Continuous | Monitoring system |

### Update Procedure

```bash
# 1. Backup current installation
./backup.sh

# 2. Stop service
sudo systemctl stop ng-firewall

# 3. Update code
git pull origin main

# 4. Update dependencies
pip install -r requirements.txt

# 5. Run tests
python test_integration.py

# 6. Start service
sudo systemctl start ng-firewall

# 7. Verify
sudo systemctl status ng-firewall
```
