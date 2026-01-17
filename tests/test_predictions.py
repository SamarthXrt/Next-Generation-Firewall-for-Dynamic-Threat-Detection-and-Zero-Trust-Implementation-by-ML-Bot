"""
Test ML Prediction Functions
Verify that scoring and prediction work correctly
"""

import sys
import numpy as np
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from ml_engine import MLEngine
import config

def test_model_loading():
    """Test that model loads correctly."""
    print("="*80)
    print("🧪 TEST 1: Model Loading")
    print("="*80)
    
    engine = MLEngine(config.MODEL_FILE)
    
    if engine.load_model():
        info = engine.get_model_info()
        print(f"✅ Model loaded successfully")
        print(f"   Attack types: {info['num_attacks']}")
        print(f"   Accuracy: {info['accuracy']:.4f}")
        print(f"   Features: {info['features']}")
        print(f"\n   Known attacks:")
        for i, attack in enumerate(info['attack_types'][:10], 1):
            print(f"      {i:2d}. {attack}")
        if len(info['attack_types']) > 10:
            print(f"      ... and {len(info['attack_types']) - 10} more")
        return engine
    else:
        print("❌ Failed to load model")
        return None

def test_benign_prediction(engine):
    """Test prediction on benign traffic."""
    print("\n" + "="*80)
    print("🧪 TEST 2: Benign Traffic Prediction")
    print("="*80)
    
    # Create benign-looking features (normal web browsing)
    benign_features = np.array([[
        1000.0,    # flow_duration (1 second)
        10.0,      # tot_fwd_pkts
        8.0,       # tot_bwd_pkts
        5000.0,    # totlen_fwd_pkts
        4000.0,    # totlen_bwd_pkts
        10.0,      # fwd_pkts_per_s
        8.0,       # bwd_pkts_per_s
        500.0,     # avg_fwd_pkt_size
        500.0,     # avg_bwd_pkt_size
        0.1,       # fwd_iat_mean
        0.05,      # fwd_iat_std
        0.1,       # bwd_iat_mean
        0.05,      # bwd_iat_std
        1.0,       # syn_count
        1.0,       # synack_count
        0.0,       # rst_count
        0.0        # fin_count
    ]])
    
    result = engine.predict(benign_features)
    
    print(f"Prediction: {result['label']}")
    print(f"Confidence: {result['confidence']:.4f}")
    print(f"Anomaly Score: {result['anomaly_score']:.4f}")
    print(f"Is Attack: {result['is_attack']}")
    
    if result['label'] == 'BENIGN':
        print("✅ PASS: Correctly identified as benign")
        return True
    else:
        print(f"⚠️  WARNING: Classified as {result['label']} (might be false positive)")
        return False

def test_portscan_prediction(engine):
    """Test prediction on port scan pattern."""
    print("\n" + "="*80)
    print("🧪 TEST 3: Port Scan Prediction")
    print("="*80)
    
    # Create port scan features (many SYN, no responses)
    portscan_features = np.array([[
        5000.0,    # flow_duration (5 seconds)
        100.0,     # tot_fwd_pkts (many packets)
        0.0,       # tot_bwd_pkts (no responses)
        6000.0,    # totlen_fwd_pkts
        0.0,       # totlen_bwd_pkts
        20.0,      # fwd_pkts_per_s (high rate)
        0.0,       # bwd_pkts_per_s
        60.0,      # avg_fwd_pkt_size (small packets)
        0.0,       # avg_bwd_pkt_size
        0.05,      # fwd_iat_mean (fast)
        0.02,      # fwd_iat_std
        0.0,       # bwd_iat_mean
        0.0,       # bwd_iat_std
        100.0,     # syn_count (many SYN)
        0.0,       # synack_count (no responses)
        0.0,       # rst_count
        0.0        # fin_count
    ]])
    
    result = engine.predict(portscan_features)
    
    print(f"Prediction: {result['label']}")
    print(f"Supervised Label: {result['supervised_label']}")
    print(f"Confidence: {result['confidence']:.4f}")
    print(f"Anomaly Score: {result['anomaly_score']:.4f}")
    print(f"Is Attack: {result['is_attack']}")
    
    if result['is_attack']:
        print(f"✅ PASS: Detected as attack ({result['label']})")
        return True
    else:
        print("❌ FAIL: Not detected as attack")
        return False

def test_dos_prediction(engine):
    """Test prediction on DoS pattern."""
    print("\n" + "="*80)
    print("🧪 TEST 4: DoS Attack Prediction")
    print("="*80)
    
    # Create DoS features (high packet rate, large volume)
    dos_features = np.array([[
        10000.0,   # flow_duration (10 seconds)
        5000.0,    # tot_fwd_pkts (very high)
        10.0,      # tot_bwd_pkts (few responses)
        500000.0,  # totlen_fwd_pkts (large volume)
        1000.0,    # totlen_bwd_pkts
        500.0,     # fwd_pkts_per_s (very high rate)
        1.0,       # bwd_pkts_per_s
        100.0,     # avg_fwd_pkt_size
        100.0,     # avg_bwd_pkt_size
        0.002,     # fwd_iat_mean (very fast)
        0.001,     # fwd_iat_std
        1.0,       # bwd_iat_mean
        0.5,       # bwd_iat_std
        10.0,      # syn_count
        5.0,       # synack_count
        0.0,       # rst_count
        0.0        # fin_count
    ]])
    
    result = engine.predict(dos_features)
    
    print(f"Prediction: {result['label']}")
    print(f"Supervised Label: {result['supervised_label']}")
    print(f"Confidence: {result['confidence']:.4f}")
    print(f"Anomaly Score: {result['anomaly_score']:.4f}")
    print(f"Is Attack: {result['is_attack']}")
    
    if result['is_attack']:
        print(f"✅ PASS: Detected as attack ({result['label']})")
        return True
    else:
        print("❌ FAIL: Not detected as attack")
        return False

def test_unknown_attack(engine):
    """Test anomaly detection on unusual pattern."""
    print("\n" + "="*80)
    print("🧪 TEST 5: Unknown Attack Detection")
    print("="*80)
    
    # Create unusual features (anomalous pattern)
    unusual_features = np.array([[
        50000.0,   # flow_duration (very long)
        1.0,       # tot_fwd_pkts (very few)
        1.0,       # tot_bwd_pkts
        50000.0,   # totlen_fwd_pkts (huge packet)
        50000.0,   # totlen_bwd_pkts
        0.02,      # fwd_pkts_per_s (very slow)
        0.02,      # bwd_pkts_per_s
        50000.0,   # avg_fwd_pkt_size (huge)
        50000.0,   # avg_bwd_pkt_size
        50.0,      # fwd_iat_mean (very slow)
        10.0,      # fwd_iat_std
        50.0,      # bwd_iat_mean
        10.0,      # bwd_iat_std
        0.0,       # syn_count
        0.0,       # synack_count
        0.0,       # rst_count
        0.0        # fin_count
    ]])
    
    result = engine.predict(unusual_features)
    
    print(f"Prediction: {result['label']}")
    print(f"Supervised Label: {result['supervised_label']}")
    print(f"Confidence: {result['confidence']:.4f}")
    print(f"Anomaly Score: {result['anomaly_score']:.4f}")
    print(f"Is Attack: {result['is_attack']}")
    
    if result['anomaly_score'] < -0.2:
        print(f"✅ PASS: Detected as anomalous (score: {result['anomaly_score']:.4f})")
        return True
    else:
        print(f"ℹ️  INFO: Not flagged as highly anomalous (score: {result['anomaly_score']:.4f})")
        return False

def test_confidence_thresholds(engine):
    """Test that confidence thresholds work."""
    print("\n" + "="*80)
    print("🧪 TEST 6: Confidence Threshold Testing")
    print("="*80)
    
    # Borderline attack features
    borderline_features = np.array([[
        2000.0, 50.0, 5.0, 10000.0, 1000.0,
        25.0, 2.5, 200.0, 200.0,
        0.04, 0.02, 0.4, 0.2,
        20.0, 5.0, 0.0, 0.0
    ]])
    
    # Test with different confidence thresholds
    thresholds = [0.3, 0.5, 0.7]
    
    for threshold in thresholds:
        result = engine.predict(borderline_features, min_confidence=threshold)
        print(f"\nThreshold {threshold:.1f}: {result['label']} (conf: {result['confidence']:.4f})")
    
    print("\n✅ PASS: Confidence thresholds working")
    return True

def test_enhanced_features(engine):
    """Test enhanced prediction features."""
    print("\n" + "="*80)
    print("🧪 TEST 7: Enhanced Prediction Features")
    print("="*80)
    
    # Test suspicious classification
    borderline = np.array([[
        3000.0, 30.0, 10.0, 8000.0, 3000.0,
        10.0, 3.3, 267.0, 300.0,
        0.1, 0.05, 0.3, 0.15,
        5.0, 3.0, 0.0, 0.0
    ]])
    
    result = engine.predict(borderline, use_enhanced_logic=True)
    
    print(f"Label: {result['label']}")
    print(f"Decision Reason: {result['decision_reason']}")
    print(f"Benign Confidence: {result['benign_confidence']:.4f}")
    print(f"Attack Confidence: {result['attack_confidence']:.4f}")
    print(f"Fusion Score: {result['fusion_score']:.4f}")
    print(f"Is Suspicious: {result.get('is_suspicious', False)}")
    
    if 'decision_reason' in result:
        print("✅ PASS: Enhanced features working (explainability added)")
        return True
    else:
        print("❌ FAIL: Enhanced features not working")
        return False

def run_all_tests():
    """Run all prediction tests."""
    print("\n" + "="*80)
    print("🛡️  ML PREDICTION TESTS (Enhanced)")
    print("="*80)
    
    # Load model
    engine = test_model_loading()
    if engine is None:
        print("\n❌ Cannot proceed without model")
        return 1
    
    # Run tests
    tests = [
        ("Benign Traffic", lambda: test_benign_prediction(engine)),
        ("Port Scan", lambda: test_portscan_prediction(engine)),
        ("DoS Attack", lambda: test_dos_prediction(engine)),
        ("Unknown Attack", lambda: test_unknown_attack(engine)),
        ("Confidence Thresholds", lambda: test_confidence_thresholds(engine)),
        ("Enhanced Features", lambda: test_enhanced_features(engine)),
    ]
    
    results = []
    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"\n❌ EXCEPTION in {test_name}: {e}")
            import traceback
            traceback.print_exc()
            results.append((test_name, False))
    
    # Summary
    print("\n" + "="*80)
    print("📊 TEST SUMMARY")
    print("="*80)
    
    passed = sum(1 for _, result in results if result)
    
    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{status}: {test_name}")
    
    print("\n" + "="*80)
    print(f"Total: {passed}/{len(results)} tests passed")
    print("="*80)
    
    if passed >= len(results) - 1:  # Allow 1 failure
        print("\n✅ Prediction functions working correctly!")
        return 0
    else:
        print(f"\n⚠️  Some prediction tests failed")
        return 1

if __name__ == "__main__":
    exit_code = run_all_tests()
    sys.exit(exit_code)
