# NG-FIREWALL Documentation 📚

## Quick Links

| Document | Description |
|----------|-------------|
| [README](../README.md) | Project overview and quick start |
| [CHANGELOG](../CHANGELOG.md) | Version history and updates |
| [LICENSE](../LICENSE) | MIT License |

## Documentation Index

### Getting Started

| Document | Description |
|----------|-------------|
| [Installation Guide](INSTALL.md) | Step-by-step installation instructions |
| [Configuration Guide](CONFIGURATION.md) | All configuration options explained |
| [Troubleshooting](TROUBLESHOOTING.md) | Common issues and solutions |

### Technical Reference

| Document | Description |
|----------|-------------|
| [API Reference](API_REFERENCE.md) | Complete function and class documentation |
| [Architecture](ARCHITECTURE.md) | System design and components |
| [Attack Detection](ATTACK_DETECTION.md) | Detection methods and attack types |

### Operations

| Document | Description |
|----------|-------------|
| [Deployment Guide](DEPLOYMENT.md) | Production deployment instructions |

## Quick Reference

### Start the Application

```bash
# Windows (as Administrator)
python main.py

# Linux/macOS
sudo python main.py
```

### Run Tests

```bash
python test_integration.py
python test_predictions.py
```

### Key Configuration

```python
# config.py
MIN_PREDICTION_CONFIDENCE = 0.35
UNKNOWN_ATTACK_THRESHOLD = -0.40
AUTO_BLOCK_ENABLED = False
```

### Project Structure

```
ng-firewall/
├── main.py              # Core application
├── ml_engine.py         # ML predictions
├── firewall_manager.py  # Firewall operations
├── validators.py        # Input validation
├── config.py            # Configuration
├── data/                # Models, databases
├── logs/                # Log files
└── docs/                # Documentation
```

## Support

- **Issues**: GitHub Issues
- **Logs**: Check `logs/` directory
- **Tests**: Run `python test_integration.py`

---

*NG-FIREWALL - Protecting networks with intelligent machine learning*
