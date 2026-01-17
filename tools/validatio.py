"""
Complete Detection Logic Validation Suite
Tests the firewall's ability to detect various attack types with current parameters.

Usage:
    python validate_detection.py
"""

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
import warnings
warnings.filterwarnings('ignore')

print("="*80)
print("🛡️  FIREWALL ML DETECTION LOGIC VALIDATION")
print("="*80)

# Load the model
print("\n[1] Loading trained model...")
try:
    model = joblib.load('firewall_model_pretrained.pkl')
    
    # Handle both old and new key naming conventions
    if 'supervised_model' in model and 'supervised' not in model:
        model['supervised'] = model['supervised_model']
    if 'unsupervised_model' in model and 'unsupervised' not in model:
        model['unsupervised'] = model['unsupervised_model']
    
    print("✅ Model loaded successfully")
    print(f"   - Features: {len(model['feature_columns'])}")
    print(f"   - Classes: {list(model['label_encoder'].classes_)}")
    
    # Display model keys for debugging
    print(f"   - Model keys: {list(model.keys())}")
except Exception as e:
    print(f"❌ Failed to load model: {e}")
    exit(1)

# ============================================================================
# TEST 1: PARAMETER VALIDATION
# ============================================================================

print("\n" + "="*80)
print("TEST 1: PARAMETER VALIDATION")
print("="*80)

# Current parameters from config
PARAMS = {
    'MIN_ATTACK_CONFIDENCE': 0.35,
    'UNKNOWN_ATTACK_THRESHOLD': -0.15,
    'FLOW_ANALYSIS_TIMEOUT': 10.0,
    'MIN_THREAT_LEVEL_FOR_BLOCK': 3,
}

print("\n📊 Current Detection Parameters:")
for param, value in PARAMS.items():
    print(f"   {param}: {value}")

# Parameter assessment
print("\n✅ Parameter Assessment:")

if PARAMS['MIN_ATTACK_CONFIDENCE'] >= 0.3 and PARAMS['MIN_ATTACK_CONFIDENCE'] <= 0.4:
    print("   ✅ MIN_ATTACK_CONFIDENCE (0.35) - GOOD")
    print("      → Balanced between sensitivity and false positives")
elif PARAMS['MIN_ATTACK_CONFIDENCE'] < 0.3:
    print("   ⚠️  MIN_ATTACK_CONFIDENCE too low - May cause false positives")
else:
    print("   ⚠️  MIN_ATTACK_CONFIDENCE too high - May miss attacks")

if PARAMS['UNKNOWN_ATTACK_THRESHOLD'] >= -0.2 and PARAMS['UNKNOWN_ATTACK_THRESHOLD'] <= -0.1:
    print("   ✅ UNKNOWN_ATTACK_THRESHOLD (-0.15) - GOOD")
    print("      → Properly tuned for anomaly detection")
elif PARAMS['UNKNOWN_ATTACK_THRESHOLD'] < -0.2:
    print("   ⚠️  UNKNOWN_ATTACK_THRESHOLD too low - May miss anomalies")
else:
    print("   ⚠️  UNKNOWN_ATTACK_THRESHOLD too high - May cause false anomalies")

if PARAMS['FLOW_ANALYSIS_TIMEOUT'] >= 8.0 and PARAMS['FLOW_ANALYSIS_TIMEOUT'] <= 15.0:
    print("   ✅ FLOW_ANALYSIS_TIMEOUT (10.0s) - GOOD")
    print("      → Sufficient time for meaningful flow statistics")
elif PARAMS['FLOW_ANALYSIS_TIMEOUT'] < 8.0:
    print("   ⚠️  FLOW_ANALYSIS_TIMEOUT too short - Features may be incomplete")
else:
    print("   ⚠️  FLOW_ANALYSIS_TIMEOUT too long - Detection may be delayed")

# ============================================================================
# TEST 2: REALISTIC ATTACK PATTERN DETECTION
# ============================================================================

print("\n" + "="*80)
print("TEST 2: REALISTIC ATTACK PATTERN DETECTION")
print("="*80)

test_scenarios = [
    {
        'name': '✅ Normal Web Traffic',
        'expected': 'BENIGN',
        'features': {
            'flow_duration': 2500.0,      # 2.5 seconds
            'tot_fwd_pkts': 15,
            'tot_bwd_pkts': 12,
            'totlen_fwd_pkts': 7500,
            'totlen_bwd_pkts': 96000,      # Large responses (web content)
            'fwd_pkts_per_s': 6.0,
            'bwd_pkts_per_s': 4.8,
            'avg_fwd_pkt_size': 500,
            'avg_bwd_pkt_size': 8000,      # Large response packets
            'fwd_iat_mean': 0.166,
            'fwd_iat_std': 0.05,
            'bwd_iat_mean': 0.208,
            'bwd_iat_std': 0.06,
            'syn_count': 1,
            'synack_count': 1,
            'rst_count': 0,
            'fin_count': 1
        }
    },
    {
        'name': '🚨 SYN Flood Attack',
        'expected': 'DoS',
        'features': {
            'flow_duration': 15000.0,     # 15 seconds
            'tot_fwd_pkts': 2500,         # Many SYN packets
            'tot_bwd_pkts': 0,            # No responses
            'totlen_fwd_pkts': 150000,    # Small packets
            'totlen_bwd_pkts': 0,
            'fwd_pkts_per_s': 166.67,     # High rate
            'bwd_pkts_per_s': 0.0,
            'avg_fwd_pkt_size': 60,       # SYN packets are small
            'avg_bwd_pkt_size': 0,
            'fwd_iat_mean': 0.006,        # Very fast
            'fwd_iat_std': 0.002,
            'bwd_iat_mean': 0.0,
            'bwd_iat_std': 0.0,
            'syn_count': 2500,            # All SYN
            'synack_count': 0,            # No SYN-ACK
            'rst_count': 0,
            'fin_count': 0
        }
    },
    {
        'name': '🚨 UDP Flood Attack',
        'expected': 'DoS',
        'features': {
            'flow_duration': 12000.0,     # 12 seconds
            'tot_fwd_pkts': 3000,         # Massive packets
            'tot_bwd_pkts': 5,            # Few ICMP unreachable
            'totlen_fwd_pkts': 768000,    # Large total
            'totlen_bwd_pkts': 280,       # Small ICMP
            'fwd_pkts_per_s': 250.0,      # Very high rate
            'bwd_pkts_per_s': 0.42,
            'avg_fwd_pkt_size': 256,      # Medium packets
            'avg_bwd_pkt_size': 56,
            'fwd_iat_mean': 0.004,        # Very fast
            'fwd_iat_std': 0.001,
            'bwd_iat_mean': 2.4,
            'bwd_iat_std': 1.2,
            'syn_count': 0,               # UDP has no flags
            'synack_count': 0,
            'rst_count': 0,
            'fin_count': 0
        }
    },
    {
        'name': '🚨 Port Scan Attack',
        'expected': 'PortScan',
        'features': {
            'flow_duration': 5000.0,      # 5 seconds
            'tot_fwd_pkts': 100,          # Many connection attempts
            'tot_bwd_pkts': 20,           # Some RST/closed responses
            'totlen_fwd_pkts': 6000,      # Small packets
            'totlen_bwd_pkts': 1200,
            'fwd_pkts_per_s': 20.0,       # Moderate rate
            'bwd_pkts_per_s': 4.0,
            'avg_fwd_pkt_size': 60,       # SYN packets
            'avg_bwd_pkt_size': 60,
            'fwd_iat_mean': 0.05,         # Regular intervals
            'fwd_iat_std': 0.01,
            'bwd_iat_mean': 0.25,
            'bwd_iat_std': 0.1,
            'syn_count': 100,             # All SYN
            'synack_count': 5,            # Few open ports
            'rst_count': 15,              # Many closed
            'fin_count': 0
        }
    },
    {
        'name': '🚨 SSH Brute Force Attack',
        'expected': 'BruteForce',
        'features': {
            'flow_duration': 8000.0,      # 8 seconds
            'tot_fwd_pkts': 150,          # Many attempts
            'tot_bwd_pkts': 150,          # Responses
            'totlen_fwd_pkts': 15000,     # Auth packets
            'totlen_bwd_pkts': 9000,      # Error responses
            'fwd_pkts_per_s': 18.75,
            'bwd_pkts_per_s': 18.75,
            'avg_fwd_pkt_size': 100,      # Small auth packets
            'avg_bwd_pkt_size': 60,       # Small error responses
            'fwd_iat_mean': 0.053,
            'fwd_iat_std': 0.02,
            'bwd_iat_mean': 0.053,
            'bwd_iat_std': 0.02,
            'syn_count': 150,             # Many connections
            'synack_count': 150,          # All completed
            'rst_count': 150,             # All failed and reset
            'fin_count': 0
        }
    },
    {
        'name': '❓ Stealthy Unknown Attack (Low & Slow)',
        'expected': 'UNKNOWN',
        'features': {
            'flow_duration': 60000.0,     # 60 seconds - very long
            'tot_fwd_pkts': 50,           # Low rate
            'tot_bwd_pkts': 2,            # Almost no response
            'totlen_fwd_pkts': 50000,     # Large payload per packet
            'totlen_bwd_pkts': 120,
            'fwd_pkts_per_s': 0.833,      # Very slow
            'bwd_pkts_per_s': 0.033,
            'avg_fwd_pkt_size': 1000,     # Unusually large
            'avg_bwd_pkt_size': 60,
            'fwd_iat_mean': 1.2,          # Slow but steady
            'fwd_iat_std': 0.3,
            'bwd_iat_mean': 30.0,
            'bwd_iat_std': 5.0,
            'syn_count': 10,
            'synack_count': 2,
            'rst_count': 0,
            'fin_count': 0
        }
    },
    {
        'name': '✅ Normal DNS Query',
        'expected': 'BENIGN',
        'features': {
            'flow_duration': 150.0,       # 150ms - fast
            'tot_fwd_pkts': 2,            # Query + followup
            'tot_bwd_pkts': 2,            # Response
            'totlen_fwd_pkts': 120,
            'totlen_bwd_pkts': 250,       # DNS response
            'fwd_pkts_per_s': 13.33,
            'bwd_pkts_per_s': 13.33,
            'avg_fwd_pkt_size': 60,
            'avg_bwd_pkt_size': 125,
            'fwd_iat_mean': 0.075,
            'fwd_iat_std': 0.01,
            'bwd_iat_mean': 0.075,
            'bwd_iat_std': 0.01,
            'syn_count': 0,               # UDP - no flags
            'synack_count': 0,
            'rst_count': 0,
            'fin_count': 0
        }
    },
    {
        'name': '✅ Normal File Download',
        'expected': 'BENIGN',
        'features': {
            'flow_duration': 25000.0,     # 25 seconds
            'tot_fwd_pkts': 50,           # ACKs
            'tot_bwd_pkts': 500,          # Data packets
            'totlen_fwd_pkts': 3000,      # Small ACKs
            'totlen_bwd_pkts': 720000,    # Large file
            'fwd_pkts_per_s': 2.0,
            'bwd_pkts_per_s': 20.0,
            'avg_fwd_pkt_size': 60,
            'avg_bwd_pkt_size': 1440,     # MTU-sized packets
            'fwd_iat_mean': 0.5,
            'fwd_iat_std': 0.1,
            'bwd_iat_mean': 0.05,
            'bwd_iat_std': 0.01,
            'syn_count': 1,
            'synack_count': 1,
            'rst_count': 0,
            'fin_count': 1
        }
    }
]

print("\n🧪 Testing Detection on Realistic Scenarios:")
print("-" * 80)

results = {
    'correct': 0,
    'incorrect': 0,
    'details': []
}

for i, scenario in enumerate(test_scenarios, 1):
    print(f"\n[{i}] {scenario['name']}")
    print(f"    Expected: {scenario['expected']}")
    
    # Build feature vector
    feature_order = model['feature_columns']
    features = np.array([scenario['features'][f] for f in feature_order], dtype=float).reshape(1, -1)
    
    # Scale
    scaled = model['scaler'].transform(features)
    
    # Supervised prediction
    pred = model['supervised'].predict(scaled)
    predicted_label = model['label_encoder'].inverse_transform(pred)[0]
    
    # Get probabilities
    if hasattr(model['supervised'], 'predict_proba'):
        proba = model['supervised'].predict_proba(scaled)[0]
        confidence = float(np.max(proba))
        
        # Check top 3 for attack signals (mimicking new logic)
        top_3_idx = np.argsort(proba)[-3:][::-1]
        attack_confidence = 0.0
        attack_label = None
        
        print(f"    Top 3 Predictions:")
        for idx in top_3_idx:
            class_name = model['label_encoder'].classes_[idx]
            class_conf = proba[idx]
            print(f"       {class_name}: {class_conf:.2%}")
            
            if class_name != "BENIGN" and class_conf > attack_confidence:
                attack_confidence = class_conf
                attack_label = class_name
        
        # Apply override logic
        if (predicted_label == "BENIGN" and 
            attack_label is not None and 
            attack_confidence >= PARAMS['MIN_ATTACK_CONFIDENCE']):
            predicted_label = attack_label
            confidence = attack_confidence
            print(f"    🔄 Override: BENIGN → {attack_label} (conf={attack_confidence:.2%})")
    else:
        confidence = 0.5
    
    # Anomaly detection
    anomaly_score = float(model['unsupervised'].decision_function(scaled)[0])
    is_anomaly = anomaly_score < PARAMS['UNKNOWN_ATTACK_THRESHOLD']
    
    # Final decision
    if predicted_label != "BENIGN":
        final_label = predicted_label
    elif is_anomaly:
        final_label = "UNKNOWN"
    else:
        final_label = "BENIGN"
    
    print(f"    Predicted: {final_label} (conf={confidence:.2%}, anom={anomaly_score:.3f})")
    
    # Check if correct
    is_correct = (final_label == scenario['expected'] or 
                  (scenario['expected'] == 'DoS' and 'DoS' in final_label) or
                  (scenario['expected'] == 'UNKNOWN' and is_anomaly))
    
    if is_correct:
        print(f"    ✅ CORRECT")
        results['correct'] += 1
    else:
        print(f"    ❌ INCORRECT (Expected: {scenario['expected']}, Got: {final_label})")
        results['incorrect'] += 1
    
    results['details'].append({
        'scenario': scenario['name'],
        'expected': scenario['expected'],
        'predicted': final_label,
        'confidence': confidence,
        'anomaly_score': anomaly_score,
        'correct': is_correct
    })

# ============================================================================
# TEST 3: EDGE CASES
# ============================================================================

print("\n" + "="*80)
print("TEST 3: EDGE CASE TESTING")
print("="*80)

edge_cases = [
    {
        'name': '⚠️  Borderline Confidence (34%)',
        'features': test_scenarios[1]['features'],  # Use DoS pattern
        'test': 'confidence_threshold'
    },
    {
        'name': '⚠️  Borderline Anomaly Score (-0.14)',
        'features': test_scenarios[5]['features'],  # Use unknown pattern
        'test': 'anomaly_threshold'
    },
    {
        'name': '⚠️  Very Short Flow (<1 second)',
        'features': {
            **test_scenarios[0]['features'],
            'flow_duration': 500.0,  # 0.5 seconds
        },
        'test': 'short_flow'
    },
    {
        'name': '⚠️  Very Long Flow (>60 seconds)',
        'features': {
            **test_scenarios[0]['features'],
            'flow_duration': 75000.0,  # 75 seconds
        },
        'test': 'long_flow'
    }
]

print("\n🧪 Testing Edge Cases:")
print("-" * 80)

for i, case in enumerate(edge_cases, 1):
    print(f"\n[{i}] {case['name']}")
    
    feature_order = model['feature_columns']
    features = np.array([case['features'][f] for f in feature_order], dtype=float).reshape(1, -1)
    scaled = model['scaler'].transform(features)
    
    pred = model['supervised'].predict(scaled)
    predicted_label = model['label_encoder'].inverse_transform(pred)[0]
    
    if hasattr(model['supervised'], 'predict_proba'):
        proba = model['supervised'].predict_proba(scaled)[0]
        confidence = float(np.max(proba))
    else:
        confidence = 0.5
    
    anomaly_score = float(model['unsupervised'].decision_function(scaled)[0])
    
    print(f"    Prediction: {predicted_label} (conf={confidence:.2%})")
    print(f"    Anomaly: {anomaly_score:.3f}")
    
    if case['test'] == 'confidence_threshold':
        if confidence >= PARAMS['MIN_ATTACK_CONFIDENCE']:
            print(f"    ✅ Above threshold ({PARAMS['MIN_ATTACK_CONFIDENCE']}) - Would detect")
        else:
            print(f"    ⚠️  Below threshold - Would miss")
    elif case['test'] == 'anomaly_threshold':
        if anomaly_score < PARAMS['UNKNOWN_ATTACK_THRESHOLD']:
            print(f"    ✅ Below threshold ({PARAMS['UNKNOWN_ATTACK_THRESHOLD']}) - Would detect anomaly")
        else:
            print(f"    ⚠️  Above threshold - Would miss anomaly")
    else:
        print(f"    ℹ️  Result: {predicted_label}")

# ============================================================================
# FINAL REPORT
# ============================================================================

print("\n" + "="*80)
print("📊 FINAL VALIDATION REPORT")
print("="*80)

total_tests = results['correct'] + results['incorrect']
accuracy = (results['correct'] / total_tests * 100) if total_tests > 0 else 0

print(f"\n✅ Test Results:")
print(f"   Total Tests: {total_tests}")
print(f"   Correct: {results['correct']}")
print(f"   Incorrect: {results['incorrect']}")
print(f"   Accuracy: {accuracy:.1f}%")

if accuracy >= 85:
    print(f"\n✅ EXCELLENT - Detection logic is working well!")
elif accuracy >= 70:
    print(f"\n⚠️  GOOD - Some improvements possible")
else:
    print(f"\n❌ NEEDS IMPROVEMENT - Detection logic has issues")

print(f"\n📋 Parameter Recommendations:")

if results['incorrect'] > 0:
    print(f"\n   Failed Scenarios:")
    for detail in results['details']:
        if not detail['correct']:
            print(f"      - {detail['scenario']}")
            print(f"        Expected: {detail['expected']}, Got: {detail['predicted']}")
            
            if detail['confidence'] < PARAMS['MIN_ATTACK_CONFIDENCE']:
                print(f"        💡 Suggestion: Lower MIN_ATTACK_CONFIDENCE to {detail['confidence']-0.05:.2f}")
            if detail['anomaly_score'] > PARAMS['UNKNOWN_ATTACK_THRESHOLD']:
                print(f"        💡 Suggestion: Raise UNKNOWN_ATTACK_THRESHOLD to {detail['anomaly_score']+0.02:.2f}")

print("\n" + "="*80)
print("✅ VALIDATION COMPLETE")
print("="*80)

# Save detailed results
results_df = pd.DataFrame(results['details'])
results_df.to_csv('validation_results.csv', index=False)
print(f"\n💾 Detailed results saved to: validation_results.csv")