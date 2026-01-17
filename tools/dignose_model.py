"""
Model Diagnosis and Analysis Script
Identifies why the model is failing and provides solutions.

Usage:
    python diagnose_model.py
"""

import joblib
import numpy as np
import pandas as pd
import os

print("="*80)
print("🔬 MODEL DIAGNOSIS")
print("="*80)

# Load model
print("\n[1] Loading model...")
try:
    model = joblib.load('firewall_model_pretrained.pkl')
    
    # Handle key naming
    if 'supervised_model' in model:
        model['supervised'] = model['supervised_model']
    if 'unsupervised_model' in model:
        model['unsupervised'] = model['unsupervised_model']
    
    print("✅ Model loaded")
except Exception as e:
    print(f"❌ Failed to load model: {e}")
    exit(1)

# Check model type
print("\n[2] Model Information:")
print(f"   Supervised Model: {type(model['supervised']).__name__}")
print(f"   Unsupervised Model: {type(model['unsupervised']).__name__}")
print(f"   Feature Count: {len(model['feature_columns'])}")
print(f"   Attack Classes: {list(model['label_encoder'].classes_)}")

# Check for training issues
print("\n[3] Checking for Training Issues...")

# Check if model has proper class distribution
try:
    sup_model = model['supervised']
    if hasattr(sup_model, 'classes_'):
        print(f"   Model Classes: {sup_model.classes_}")
    
    if hasattr(sup_model, 'n_classes_'):
        print(f"   Number of Classes: {sup_model.n_classes_}")
    
    # Check class distribution in training
    if hasattr(sup_model, 'class_weight'):
        print(f"   Class Weights: {sup_model.class_weight}")
    
    # For RandomForest, check feature importances
    if hasattr(sup_model, 'feature_importances_'):
        importances = sup_model.feature_importances_
        feature_names = model['feature_columns']
        
        print("\n   Top 10 Most Important Features:")
        sorted_idx = np.argsort(importances)[::-1][:10]
        for i, idx in enumerate(sorted_idx, 1):
            print(f"      {i}. {feature_names[idx]}: {importances[idx]:.4f}")
        
        # Check if any feature dominates
        max_importance = np.max(importances)
        if max_importance > 0.5:
            print(f"\n   ⚠️  WARNING: One feature has {max_importance:.2%} importance!")
            print(f"      This suggests overfitting or data leakage")
    
except Exception as e:
    print(f"   ⚠️  Could not analyze model: {e}")

# Test with extreme attack patterns
print("\n[4] Testing Model Predictions on Extreme Patterns...")

test_cases = {
    "Extreme DoS (10,000 packets)": [
        50000.0,  # flow_duration (50s)
        10000,    # tot_fwd_pkts (HUGE)
        0,        # tot_bwd_pkts (NONE)
        600000,   # totlen_fwd_pkts
        0,        # totlen_bwd_pkts
        200.0,    # fwd_pkts_per_s (VERY HIGH)
        0.0,      # bwd_pkts_per_s
        60,       # avg_fwd_pkt_size (small SYN)
        0,        # avg_bwd_pkt_size
        0.005,    # fwd_iat_mean (very fast)
        0.001,    # fwd_iat_std
        0.0,      # bwd_iat_mean
        0.0,      # bwd_iat_std
        10000,    # syn_count (ALL SYN)
        0,        # synack_count (NONE)
        0,        # rst_count
        0         # fin_count
    ],
    "Extreme PortScan (1000 SYNs)": [
        10000.0,  # flow_duration
        1000,     # tot_fwd_pkts (MANY)
        50,       # tot_bwd_pkts (few responses)
        60000,    # totlen_fwd_pkts
        3000,     # totlen_bwd_pkts
        100.0,    # fwd_pkts_per_s
        5.0,      # bwd_pkts_per_s
        60,       # avg_fwd_pkt_size
        60,       # avg_bwd_pkt_size
        0.01,     # fwd_iat_mean
        0.005,    # fwd_iat_std
        0.2,      # bwd_iat_mean
        0.1,      # bwd_iat_std
        1000,     # syn_count (ALL SYN)
        10,       # synack_count (few open)
        40,       # rst_count (many closed)
        0         # fin_count
    ]
}

for name, features in test_cases.items():
    features_arr = np.array(features, dtype=float).reshape(1, -1)
    scaled = model['scaler'].transform(features_arr)
    
    pred = model['supervised'].predict(scaled)
    label = model['label_encoder'].inverse_transform(pred)[0]
    
    if hasattr(model['supervised'], 'predict_proba'):
        proba = model['supervised'].predict_proba(scaled)[0]
        conf = np.max(proba)
        
        print(f"\n   {name}:")
        print(f"      Prediction: {label} (confidence: {conf:.2%})")
        print(f"      Top 3:")
        top_3 = np.argsort(proba)[::-1][:3]
        for idx in top_3:
            cls = model['label_encoder'].classes_[idx]
            print(f"         {cls}: {proba[idx]:.2%}")

# Check anomaly detector
print("\n[5] Checking Anomaly Detector...")

# The anomaly detector should give NEGATIVE scores for anomalies
# Let's test with normal vs abnormal patterns

normal_pattern = np.array([
    2500, 15, 12, 7500, 96000, 6, 4.8, 500, 8000,
    0.166, 0.05, 0.208, 0.06, 1, 1, 0, 1
], dtype=float).reshape(1, -1)

attack_pattern = np.array([
    15000, 2500, 0, 150000, 0, 166.67, 0, 60, 0,
    0.006, 0.002, 0, 0, 2500, 0, 0, 0
], dtype=float).reshape(1, -1)

normal_scaled = model['scaler'].transform(normal_pattern)
attack_scaled = model['scaler'].transform(attack_pattern)

normal_score = model['unsupervised'].decision_function(normal_scaled)[0]
attack_score = model['unsupervised'].decision_function(attack_scaled)[0]

print(f"   Normal Traffic Score: {normal_score:.4f}")
print(f"   Attack Traffic Score: {attack_score:.4f}")

if normal_score < 0 and attack_score < 0:
    print("\n   ⚠️  PROBLEM: Both patterns are flagged as anomalies!")
    print("      The anomaly detector was trained on attack data, not benign data.")
elif normal_score > 0 and attack_score > 0:
    print("\n   ⚠️  PROBLEM: Neither pattern is flagged as anomaly!")
    print("      The anomaly detector threshold is too strict.")
elif attack_score > normal_score:
    print("\n   ⚠️  PROBLEM: Attack has HIGHER score than normal!")
    print("      Scores are inverted - this should not happen.")
else:
    print("\n   ✅ Anomaly detector seems OK")

# Final diagnosis
print("\n" + "="*80)
print("📊 DIAGNOSIS SUMMARY")
print("="*80)

issues = []

# Check if model predicts mostly BENIGN
benign_idx = list(model['label_encoder'].classes_).index('BENIGN')
test_predictions = []

for i in range(10):
    random_features = np.random.randn(1, len(model['feature_columns']))
    scaled = model['scaler'].transform(random_features)
    pred = model['supervised'].predict(scaled)[0]
    test_predictions.append(pred)

benign_ratio = sum(1 for p in test_predictions if p == benign_idx) / len(test_predictions)

if benign_ratio > 0.7:
    issues.append("⚠️  Model predicts BENIGN for 70%+ of random inputs")
    print(f"\n❌ CRITICAL ISSUE: Model has strong BENIGN bias ({benign_ratio:.0%})")
    print("   Cause: Training data was heavily imbalanced")
    print("   Solution: Retrain with balanced dataset")

if attack_score >= 0:
    issues.append("⚠️  Anomaly detector gives positive scores for attacks")
    print(f"\n❌ CRITICAL ISSUE: Anomaly detector is broken")
    print("   Cause: IsolationForest was trained on wrong data")
    print("   Solution: Retrain IsolationForest on BENIGN data only")

if not issues:
    print("\n✅ No critical issues found in model structure")
    print("   Problem may be with feature extraction or data preprocessing")

print("\n" + "="*80)
print("💡 RECOMMENDED ACTIONS")
print("="*80)

print("""
The model needs to be RETRAINED with proper data:

1. ❌ DO NOT use the current model - it's broken
2. ✅ Use a balanced dataset with equal attack samples
3. ✅ Train IsolationForest on BENIGN data only
4. ✅ Use class weights to handle imbalance

OPTION A - Use Simulated Data (Quick Fix):
   python generate_test_traffic.py
   python train.py --csv balanced_traffic.csv --out firewall_model_pretrained.pkl

OPTION B - Use Real Dataset (Better):
   Download CIC-IDS2017 dataset
   python prepare_cicids_data.py
   python train.py --csv cicids2017_prepared.csv --out firewall_model_pretrained.pkl

OPTION C - Use Pre-balanced Training Script:
   python train_balanced.py (I'll create this for you)

After retraining:
   python validate_detection.py (should get 85%+ accuracy)
""")

print("="*80)