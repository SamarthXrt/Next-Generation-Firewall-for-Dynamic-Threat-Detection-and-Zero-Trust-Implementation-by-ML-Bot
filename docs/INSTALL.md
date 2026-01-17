# Installation Guide 📦

## System Requirements

### Minimum Requirements
- **Python**: 3.8 or higher
- **RAM**: 4GB minimum, 8GB recommended
- **Disk**: 500MB for application + data
- **OS**: Windows 10/11, Linux (Ubuntu 18.04+), macOS 10.15+

### Required Privileges
- **Administrator/Root** access for firewall operations
- **Network capture** permissions for packet sniffing

## Quick Installation

### 1. Clone Repository

```bash
git clone https://github.com/yourusername/ng-firewall.git
cd ng-firewall
```

### 2. Create Virtual Environment (Recommended)

**Windows:**
```cmd
python -m venv venv
venv\Scripts\activate
```

**Linux/macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Verify Installation

```bash
python -c "import sklearn, pandas, numpy, scapy; print('All packages installed!')"
```

### 5. Run Application

**Windows (as Administrator):**
```cmd
python main.py
```

**Linux/macOS:**
```bash
sudo python main.py
```

## Detailed Installation

### Windows Installation

#### Prerequisites

1. **Install Python 3.8+**
   - Download from [python.org](https://www.python.org/downloads/)
   - Check "Add Python to PATH" during installation

2. **Install Npcap** (for packet capture)
   - Download from [npcap.com](https://npcap.com/)
   - Install with "WinPcap API-compatible Mode"

#### Installation Steps

```cmd
# Open Command Prompt as Administrator
cd C:\path\to\ng-firewall

# Create virtual environment
python -m venv venv
venv\Scripts\activate

# Upgrade pip
python -m pip install --upgrade pip

# Install dependencies
pip install -r requirements.txt

# Verify
python test_integration.py
```

### Linux Installation (Ubuntu/Debian)

#### Prerequisites

```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install Python and pip
sudo apt install python3 python3-pip python3-venv -y

# Install libpcap for packet capture
sudo apt install libpcap-dev -y

# Install tkinter for GUI
sudo apt install python3-tk -y
```

#### Installation Steps

```bash
# Clone repository
git clone https://github.com/yourusername/ng-firewall.git
cd ng-firewall

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Set permissions for packet capture
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)

# Verify
python test_integration.py
```

### macOS Installation

#### Prerequisites

```bash
# Install Homebrew (if not installed)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install Python
brew install python@3.9

# Install libpcap
brew install libpcap
```

#### Installation Steps

```bash
# Clone repository
git clone https://github.com/yourusername/ng-firewall.git
cd ng-firewall

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Verify
python test_integration.py
```

## Package Installation

Install as a Python package:

```bash
# Install in development mode
pip install -e .

# Or install normally
pip install .
```

After installation, run from anywhere:
```bash
ng-firewall
```

## Dependencies

### Core Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| pandas | >=1.3.0 | Data manipulation |
| numpy | >=1.20.0 | Numerical operations |
| scikit-learn | >=0.24.0 | Machine learning |
| joblib | >=1.0.0 | Model serialization |
| scapy | >=2.4.5 | Packet capture |

### Optional Dependencies

| Package | Purpose |
|---------|---------|
| imbalanced-learn | SMOTE for training |
| matplotlib | Visualization |
| seaborn | Statistical plots |

### requirements.txt

```
pandas>=1.3.0
numpy>=1.20.0
scikit-learn>=0.24.0
joblib>=1.0.0
scapy>=2.4.5
imbalanced-learn>=0.8.0
```

## Post-Installation Setup

### 1. Initialize Data Directory

```bash
# Create data directory if not exists
mkdir -p data logs
```

### 2. Download/Train Model

**Option A: Use pre-trained model**
- Ensure `data/firewall_model_pretrained.pkl` exists

**Option B: Train new model**
```bash
python train.py --csv data/cicids2017_prepared.csv
```

### 3. Configure Settings

Edit `config.py` for your environment:
```python
# Adjust thresholds
MIN_PREDICTION_CONFIDENCE = 0.35

# Set network interface
NETWORK_INTERFACE = "eth0"  # or "Ethernet", "Wi-Fi"

# Enable/disable auto-blocking
AUTO_BLOCK_ENABLED = False
```

### 4. Run Tests

```bash
# Integration tests
python test_integration.py

# Prediction tests
python test_predictions.py
```

## Troubleshooting Installation

### "ModuleNotFoundError: No module named 'sklearn'"

```bash
pip install scikit-learn
```

### "ImportError: No module named 'scapy'"

```bash
pip install scapy
```

### "Npcap not found" (Windows)

1. Download Npcap from [npcap.com](https://npcap.com/)
2. Install with "WinPcap API-compatible Mode" checked
3. Restart terminal

### "Permission denied" for packet capture (Linux)

```bash
# Option 1: Run as root
sudo python main.py

# Option 2: Set capabilities
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
```

### "tkinter not found"

**Ubuntu/Debian:**
```bash
sudo apt install python3-tk
```

**Fedora:**
```bash
sudo dnf install python3-tkinter
```

**macOS:**
```bash
brew install python-tk
```

## Upgrading

### Upgrade Dependencies

```bash
pip install --upgrade -r requirements.txt
```

### Upgrade Application

```bash
git pull origin main
pip install -e .
```

## Uninstallation

### Remove Package

```bash
pip uninstall ng-firewall
```

### Remove All Files

```bash
# Deactivate virtual environment
deactivate

# Remove directory
rm -rf ng-firewall/
```

### Clean Firewall Rules

```bash
# Windows
netsh advfirewall firewall show rule name=all | findstr "FWML"
# Delete each rule manually

# Linux
sudo iptables -L -n | grep "FWML"
# Delete each rule manually
```
