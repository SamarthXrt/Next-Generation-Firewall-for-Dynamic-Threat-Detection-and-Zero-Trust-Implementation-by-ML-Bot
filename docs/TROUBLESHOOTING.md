# Troubleshooting Guide 🔍

## Common Issues and Solutions

### 1. "No attacks detected"

**Symptoms:**
- Running scans but no attacks appear
- All traffic classified as BENIGN

**Causes & Solutions:**

| Cause | Solution |
|-------|----------|
| Scanning localhost | Scan external IPs, not 127.0.0.1 |
| Monitoring not started | Click "Start Monitoring" |
| Wrong network interface | Check interface selection |
| Thresholds too high | Lower `MIN_PREDICTION_CONFIDENCE` |

**Correct Testing:**
```bash
# ❌ Wrong - scanning yourself
nmap 127.0.0.1
nmap <your_own_ip>

# ✅ Correct - scan from another machine
nmap -sS -T4 -p 1-1000 <firewall_machine_ip>
```

### 2. "Permission denied" errors

**Symptoms:**
- Firewall rules not applied
- "Access denied" messages
- Blocking operations fail

**Solutions:**

**Windows:**
```
1. Right-click Command Prompt
2. Select "Run as Administrator"
3. Navigate to project directory
4. Run: python main.py
```

**Linux/macOS:**
```bash
sudo python main.py
```

**Verify Admin Status:**
```python
from firewall_manager import is_admin
print(f"Running as admin: {is_admin()}")
```

### 3. "Model file not found"

**Symptoms:**
- `FileNotFoundError: firewall_model_pretrained.pkl`
- ML predictions fail

**Solutions:**

1. **Check file location:**
```bash
# Windows
dir data\firewall_model_pretrained.pkl

# Linux/macOS
ls -la data/firewall_model_pretrained.pkl
```

2. **Verify config paths:**
```python
import config
print(f"Model path: {config.MODEL_FILE}")
```

3. **Retrain if missing:**
```bash
python train.py
```

### 4. High false positive rate

**Symptoms:**
- Normal traffic flagged as attacks
- Too many alerts

**Solutions:**

1. **Increase confidence thresholds:**
```python
# In config.py
MIN_PREDICTION_CONFIDENCE = 0.50  # Increase from 0.35
MIN_ATTACK_CONFIDENCE = 0.50
```

2. **Adjust anomaly sensitivity:**
```python
UNKNOWN_ATTACK_THRESHOLD = -0.50  # More negative = less sensitive
```

3. **Tune attack-specific thresholds:**
```python
# For specific attack types causing issues
ATTACK_PROFILES["PortScan"]["min_confidence"] = 0.45
```

### 5. High false negative rate

**Symptoms:**
- Known attacks not detected
- Scans pass through undetected

**Solutions:**

1. **Lower confidence thresholds:**
```python
MIN_PREDICTION_CONFIDENCE = 0.30
```

2. **Increase anomaly sensitivity:**
```python
UNKNOWN_ATTACK_THRESHOLD = -0.30
```

3. **Check model accuracy:**
```bash
python test_predictions.py
```

### 6. Database errors

**Symptoms:**
- "Database is locked"
- "Unable to open database"
- SQLite errors

**Solutions:**

1. **Check permissions:**
```bash
# Linux/macOS
chmod 666 data/firewall_attack_log.db
```

2. **Close other connections:**
- Ensure only one instance is running
- Close any database browsers

3. **Recreate database:**
```bash
# Backup first
mv data/firewall_attack_log.db data/firewall_attack_log.db.bak

# Restart application - new DB will be created
python main.py
```

### 7. Memory issues

**Symptoms:**
- High memory usage
- Application slows down
- Out of memory errors

**Solutions:**

1. **Limit flow tracking:**
```python
# In config.py
MAX_FLOWS = 5000  # Reduce from 10000
```

2. **Clear flow history:**
```python
from ml_engine import MLEngine
engine = MLEngine()
engine.clear_flow_history()
```

3. **Reduce log retention:**
```python
LOG_MAX_BYTES = 5 * 1024 * 1024  # 5MB instead of 10MB
LOG_BACKUP_COUNT = 3  # 3 files instead of 5
```

### 8. Network interface issues

**Symptoms:**
- "No packets captured"
- Interface not found
- Scapy errors

**Solutions:**

1. **List available interfaces:**
```python
from scapy.all import get_if_list
print(get_if_list())
```

2. **Specify interface manually:**
```python
# In config.py
NETWORK_INTERFACE = "eth0"  # or "Ethernet", "Wi-Fi", etc.
```

3. **Check interface permissions:**
```bash
# Linux - add user to network group
sudo usermod -aG pcap $USER
```

### 9. Rollback not working

**Symptoms:**
- Rollback command fails
- Rules not removed

**Solutions:**

1. **Check admin privileges:**
```python
from firewall_manager import require_admin
require_admin()
```

2. **Verify rollback log exists:**
```bash
# Windows
type data\firewall_changes.json

# Linux/macOS
cat data/firewall_changes.json
```

3. **Manual rule removal:**
```bash
# Windows
netsh advfirewall firewall show rule name=all | findstr "FWML"
netsh advfirewall firewall delete rule name="FWML_BlockIP_<ip>"

# Linux
sudo iptables -L -n --line-numbers
sudo iptables -D INPUT <line_number>
```

### 10. GUI not responding

**Symptoms:**
- Interface freezes
- Buttons don't respond
- Window not updating

**Solutions:**

1. **Reduce refresh rate:**
```python
REFRESH_RATE = 2000  # 2 seconds instead of 1
```

2. **Limit display rows:**
```python
MAX_DISPLAY_ROWS = 500  # Reduce from 1000
```

3. **Disable debug logging:**
```python
DEBUG_DETECTION = False
LOG_BENIGN_TRAFFIC = False
```

## Debug Mode

### Enable Debug Logging

```python
# In config.py
DEBUG_DETECTION = True
LOG_LEVEL = "DEBUG"
```

### Check Log Files

```bash
# Windows
type logs\detection.log
type logs\firewall.log
type logs\errors.log

# Linux/macOS
tail -f logs/detection.log
tail -f logs/firewall.log
tail -f logs/errors.log
```

### Verbose Prediction Output

```python
from ml_engine import MLEngine

engine = MLEngine()
engine.load_model()

# Get detailed prediction
result = engine.predict(features)
print(f"Label: {result['label']}")
print(f"Confidence: {result['confidence']}")
print(f"Anomaly Score: {result['anomaly_score']}")
print(f"Decision Reason: {result['decision_reason']}")
print(f"Probabilities: {result['probability_distribution']}")
```

## System Diagnostics

### Run Integration Tests

```bash
python test_integration.py
```

**Expected Output:**
```
🛡️  NG-FIREWALL INTEGRATION TESTS
================================================================================
✅ PASS: Database Location
✅ PASS: Database Write
✅ PASS: IP Validators
✅ PASS: Logging Framework
✅ PASS: Config Paths
================================================================================
Total: 5/5 tests passed
🎉 All tests passed!
```

### Check System Integrity

```bash
python system_integrity_check.py
```

### Verify Model Performance

```bash
python test_predictions.py
```

## Getting Help

### Collect Diagnostic Information

```bash
# System info
python -c "import sys; print(sys.version)"
python -c "import platform; print(platform.platform())"

# Package versions
pip list | findstr -i "scikit pandas numpy scapy"

# Config check
python -c "import config; print(vars(config))"
```

### Log Files to Include

When reporting issues, include:
1. `logs/errors.log`
2. `logs/detection.log` (last 100 lines)
3. System information
4. Steps to reproduce

### Common Error Messages

| Error | Meaning | Solution |
|-------|---------|----------|
| `ModuleNotFoundError` | Missing package | `pip install <package>` |
| `PermissionError` | Need admin rights | Run as Administrator |
| `FileNotFoundError` | Missing file | Check paths in config |
| `sqlite3.OperationalError` | Database issue | Check permissions |
| `OSError: [Errno 1]` | Network permission | Run with sudo |
