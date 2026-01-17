```
NG-FIREWALL Project Structure
============================

project/
├── src/                          # Main source code
│   ├── main.py                   # Main application entry point
│   ├── gui.py                    # GUI interface
│   ├── ml_engine.py              # ML model and prediction engine
│   ├── firewall_manager.py       # Firewall operations (block/unblock IPs)
│   ├── attack_logger.py          # Attack logging and database
│   ├── auto_block.py             # Automatic IP blocking logic
│   ├── signature_detector.py     # Signature-based attack detection
│   ├── payload_engine.py         # Deep packet inspection
│   ├── notifier.py               # Email and alert notifications
│   ├── traffic_simulator.py      # Network traffic simulation
│   ├── config.py                 # Configuration settings
│   ├── logger.py                 # Logging setup
│   ├── validators.py             # Input validation functions
│   └── __init__.py
│
├── bot/                          # Alert notification bot
│   ├── alert_bot.py              # Main alert bot engine
│   ├── desktop_notifier.py       # Windows/Desktop notifications
│   ├── launcher.py               # Bot launcher
│   └── channels/                 # Notification channels
│       └── telegram_bot.py       # Telegram integration (stub)
│
├── tests/                        # Test suite
│   ├── test_integration.py       # Integration tests
│   ├── test_predictions.py       # ML prediction tests
│   ├── test_attack_traffic.py    # Attack simulation tests
│   ├── test_model_predictions.py # Model accuracy tests
│   ├── test_signature_detector.py
│   ├── test_unit.py
│   ├── test_validators.py
│   ├── test_rollback.py
│   ├── test_notifications.py
│   ├── test_payload_system.py
│   ├── quick_realtime_test.py    # Quick demo test
│   └── __init__.py
│
├── utils/                        # Training and enhancement utilities
│   ├── train.py                  # Train main ML model
│   ├── train_payload_model.py    # Train payload detection model
│   ├── retrain_flow_model.py     # Retrain flow-based model
│   ├── add_metrics_to_model.py   # Add metrics to existing model
│   ├── enhance_existing_model.py # Enhance model performance
│   ├── update_real_metrics.py    # Update metrics
│   ├── balanc_model.py           # Balance training data
│   └── __init__.py
│
├── tools/                        # Diagnostic and setup tools
│   ├── advanced_attack_simulator.py  # Advanced attack demo
│   ├── prepare_cicids_data.py        # CICIDS2017 data prep
│   ├── prepare_payload_csv.py        # Prepare payload data
│   ├── generate_real_attack.py       # Generate real attacks
│   ├── generate_test_traffic.py      # Generate test traffic
│   ├── check_all_csvs.py             # Validate CSV files
│   ├── check_cicids_columns.py       # Check CICIDS columns
│   ├── check_csv_columns.py          # Check CSV structure
│   ├── check_detection_parameters.py # Check parameters
│   ├── check_features.py             # Validate features
│   ├── check_model_actual.py         # Check model output
│   ├── verify_17_features.py         # Verify feature count
│   ├── diagnose_detection.py         # Diagnostic tool
│   ├── dignose_model.py              # Model diagnostics
│   ├── cleanup_legacy_files.py       # Cleanup old files
│   ├── migrate_to_data_folder.py     # Data migration
│   ├── validate_fixes.py             # Validate fixes
│   ├── validatio.py                  # Validation utilities
│   ├── system_integrity_check.py     # System checks
│   ├── examiner_demo.py              # Demo for examiners
│   └── __init__.py
│
├── data/                         # Datasets and models
│   ├── cicids2017_prepared.csv       # Prepared CICIDS2017 data
│   ├── payload_balanced.csv          # Balanced payload data
│   └── [trained models, pickled files]
│
├── docs/                         # Documentation
│   ├── INDEX.md                  # Documentation index
│   ├── INSTALL.md                # Installation guide
│   ├── CONFIGURATION.md          # Configuration reference
│   ├── ARCHITECTURE.md           # System architecture
│   ├── API_REFERENCE.md          # API documentation
│   ├── ATTACK_DETECTION.md       # Attack detection methods
│   ├── DEPLOYMENT.md             # Deployment guide
│   └── TROUBLESHOOTING.md        # Troubleshooting guide
│
├── logs/                         # Application logs (generated)
│   ├── detection.log
│   ├── firewall.log
│   └── error.log
│
├── MachineLearningCVE/           # PCAP files for training
│   └── [various attack PCAP files]
│
├── run.py                        # Main launcher script
├── README.md                     # Main documentation
├── requirements.txt              # Python dependencies
├── setup.py                      # Package setup
├── config.py                     # Global configuration (legacy - use src/config.py)
├── .gitignore                    # Git ignore rules
└── __pycache__/                  # Python cache (auto-generated)


KEY MODULES:
============

CORE DETECTION:
- ml_engine.py        - ML model predictions
- signature_detector.py - Rule-based detection
- payload_engine.py   - Deep packet inspection

SECURITY OPERATIONS:
- firewall_manager.py - IP blocking/unblocking
- auto_block.py       - Automatic blocking
- attack_logger.py    - Event logging

ALERTING:
- notifier.py         - Email alerts
- bot/alert_bot.py    - Alert prioritization

USER INTERFACE:
- gui.py              - GUI application
- main.py             - CLI/main app

QUICK START:
===========
1. python run.py          # Start GUI
2. python tests/quick_realtime_test.py  # Run demo
3. Tools → advanced_attack_simulator.py # Generate attacks
```
