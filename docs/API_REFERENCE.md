# API Reference 📚

## MLEngine Class

### Overview
The `MLEngine` class is the core machine learning component that handles all prediction operations with advanced features.

### Constructor

```python
MLEngine(model_path: str = "firewall_model_pretrained.pkl")
```

### Methods

#### load_model()

```python
def load_model() -> bool
```

Loads the trained model from disk.

**Returns:** `bool` - True if successful

#### predict()

```python
def predict(features: np.ndarray, 
           min_confidence: float = 0.35,
           anomaly_threshold: float = -0.40, 
           use_enhanced_logic: bool = True) -> Dict
```

Makes prediction with enhanced logic including score fusion and explainability.

**Parameters:**
- `features`: Feature array (1, 17) - network flow features
- `min_confidence`: Minimum confidence threshold for attack classification
- `anomaly_threshold`: Threshold for anomaly detection
- `use_enhanced_logic`: Enable advanced prediction features

**Returns:**
```python
{
    'label': str,                    # Final classification
    'supervised_label': str,         # Raw ML model prediction
    'confidence': float,             # Prediction confidence (0-1)
    'benign_confidence': float,      # Confidence in benign classification
    'attack_confidence': float,      # Highest attack type confidence
    'anomaly_score': float,          # Anomaly score (negative = anomalous)
    'fusion_score': float,           # Combined supervised + anomaly score
    'is_attack': bool,               # Whether classified as attack
    'is_known': bool,                # Known attack type vs unknown
    'is_suspicious': bool,           # Flagged for manual review
    'decision_reason': str,          # Human-readable explanation
    'probability_distribution': dict # Full class probability distribution
}
```

#### predict_with_flow_context()

```python
def predict_with_flow_context(features: np.ndarray, 
                             src_ip: str,
                             min_confidence: float = 0.35,
                             anomaly_threshold: float = -0.40) -> Dict
```

Makes prediction with historical flow context for the source IP.

**Additional Returns:**
```python
{
    'flow_context': {
        'is_suspicious_pattern': bool,
        'attack_ratio': float,
        'attack_count': int,
        'suspicious_count': int,
        'avg_anomaly_score': float,
        'reason': str
    }
}
```

#### train_model()

```python
def train_model(data_path: str, 
               use_smote: bool = True, 
               test_size: float = 0.2) -> Dict
```

Trains a new model on the provided dataset.

**Returns:**
```python
{
    'success': bool,
    'accuracy': float,
    'precision': float,
    'recall': float,
    'f1_score': float,
    'attack_types': int,
    'training_samples': int
}
```

---

## Firewall Manager

### Core Functions

#### add_block_ip_rule()

```python
def add_block_ip_rule(ip: str) -> bool
```

Blocks an IP address using platform-specific firewall commands.

**Platform Commands:**
- Windows: `netsh advfirewall firewall add rule`
- Linux: `iptables -A INPUT -s <ip> -j DROP`
- macOS: `pfctl -t blocklist -T add <ip>`

#### remove_block_ip_rule()

```python
def remove_block_ip_rule(ip: str) -> bool
```

Removes a firewall block rule for an IP address.

#### rollback_last_changes()

```python
def rollback_last_changes(count: int = 10) -> Dict
```

Rolls back the last N firewall changes.

**Returns:**
```python
{
    'rolled_back': int,
    'failed': int,
    'error': str
}
```

#### list_app_rules()

```python
def list_app_rules() -> List[Dict[str, str]]
```

Lists all firewall rules created by this application.

### Utility Functions

#### is_admin()

```python
def is_admin() -> bool
```

Checks if running with administrator/root privileges.

#### require_admin()

```python
def require_admin() -> bool
```

Checks admin privileges and prints error if not admin.

---

## Validators

### IP Validation

#### validate_ip()

```python
def validate_ip(ip: str) -> Tuple[bool, Optional[str]]
```

Validates IP address format and checks for reserved ranges.

**Checks:**
- Format validation
- Loopback addresses (127.x.x.x)
- Multicast addresses (224.x.x.x - 239.x.x.x)
- Reserved addresses
- Unspecified addresses (0.0.0.0)

#### is_safe_to_block()

```python
def is_safe_to_block(ip: str) -> Tuple[bool, Optional[str]]
```

Performs safety checks before blocking an IP.

**Additional Checks:**
- Critical infrastructure IPs (8.8.8.8, 1.1.1.1)
- Potential gateway IPs (x.x.x.1, x.x.x.254)
- Private IP warnings

### Port/Protocol Validation

#### validate_port()

```python
def validate_port(port: int) -> Tuple[bool, Optional[str]]
```

Validates port number (0-65535).

#### validate_protocol()

```python
def validate_protocol(protocol: int) -> Tuple[bool, Optional[str]]
```

Validates protocol number (0-255).

#### validate_firewall_rule()

```python
def validate_firewall_rule(ip: str, 
                          port: Optional[int] = None, 
                          protocol: Optional[int] = None) -> Tuple[bool, Optional[str]]
```

Validates complete firewall rule parameters.

---

## Attack Logger

### Database Operations

#### log_attack()

```python
def log_attack(attack_data: Dict)
```

Logs an attack to the database.

**Required Fields:**
```python
{
    'attack_type': str,
    'is_known': bool,
    'src_ip': str,
    'dst_ip': str,
    'protocol': int,
    'prediction_confidence': float,
    'anomaly_score': float,
    'action_taken': str
}
```

#### get_attack_history()

```python
def get_attack_history(limit: int = 100) -> pd.DataFrame
```

Retrieves recent attack history as a pandas DataFrame.

#### get_ip_threat_level()

```python
def get_ip_threat_level(ip: str) -> int
```

Gets the current threat level for an IP address (0-10).

---

## Logger Module

### Functions

#### get_detection_logger()

```python
def get_detection_logger() -> logging.Logger
```

Returns logger for detection decisions.

#### get_firewall_logger()

```python
def get_firewall_logger() -> logging.Logger
```

Returns logger for firewall operations.

#### get_error_logger()

```python
def get_error_logger() -> logging.Logger
```

Returns logger for error messages.

### Log Format

```
2025-12-03 10:15:30 - detection - INFO - [SUPERVISED] DoS Hulk | Conf:0.856 | Anom:-0.234 | Threat:8 | BLOCK | 192.168.1.100 → 192.168.1.1
```

---

## Usage Examples

### Complete Detection Pipeline

```python
from ml_engine import MLEngine
from validators import validate_firewall_rule
from firewall_manager import add_block_ip_rule
from attack_logger import AttackLogger

# Initialize
engine = MLEngine()
engine.load_model()
logger = AttackLogger()

# Process packet
def process_attack(features, src_ip, dst_ip, protocol):
    result = engine.predict_with_flow_context(features, src_ip)
    
    if result['is_attack']:
        attack_data = {
            'attack_type': result['label'],
            'is_known': result['is_known'],
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': protocol,
            'prediction_confidence': result['confidence'],
            'anomaly_score': result['anomaly_score'],
            'action_taken': 'logged'
        }
        logger.log_attack(attack_data)
        
        if result['label'] != 'SUSPICIOUS':
            is_valid, error = validate_firewall_rule(src_ip)
            if is_valid:
                if add_block_ip_rule(src_ip):
                    attack_data['action_taken'] = 'blocked'
    
    return result
```

### Batch IP Processing

```python
from validators import validate_ip
from firewall_manager import add_block_ip_rule, rollback_last_changes

ips_to_block = ["192.168.1.100", "10.0.0.50", "172.16.1.200"]

blocked_count = 0
for ip in ips_to_block:
    is_valid, error = validate_ip(ip)
    if is_valid:
        if add_block_ip_rule(ip):
            blocked_count += 1
        else:
            rollback_last_changes(blocked_count)
            break

print(f"Blocked {blocked_count} IPs")
```
