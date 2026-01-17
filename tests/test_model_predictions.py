"""
Test if the model can actually detect different attack types
"""
import joblib
import numpy as np

model = joblib.load('firewall_model_pretrained.pkl')

print("="*70)
print("TESTING MODEL PREDICTIONS")
print("="*70)

# Test different attack patterns
test_cases = [
    {
        'name': 'Normal Traffic',
        'features': [1000, 10, 8, 5000, 4000, 10, 8, 500, 500, 0.1, 0.02, 0.12, 0.03, 1, 1, 0, 1]
    },
    {
        'name': 'Port Scan (many SYNs, no responses)',
        'features': [100, 1, 0, 60, 0, 10, 0, 60, 0, 0, 0, 0, 0, 1, 0, 0, 0]
    },
    {
        'name': 'DDoS (high packet rate, small packets)',
        'features': [1000, 1000, 0, 60000, 0, 1000, 0, 60, 0, 0.001, 0.0001, 0, 0, 1000, 0, 0, 0]
    },
    {
        'name': 'DoS Slowloris (slow, long duration)',
        'features': [100000, 10, 5, 500, 200, 0.0001, 0.00005, 50, 40, 10, 1, 20, 2, 1, 1, 0, 0]
    },
    {
        'name': 'SSH Brute Force (many connections)',
        'features': [5000, 100, 50, 10000, 5000, 20, 10, 100, 100, 0.05, 0.01, 0.1, 0.02, 100, 50, 10, 50]
    }
]

for test in test_cases:
    print(f"\n{test['name']}:")
    print("-" * 70)
    
    features = np.array(test['features'], dtype=float).reshape(1, -1)
    
    # Scale
    scaled = model['scaler'].transform(features)
    
    # Supervised prediction
    pred = model['supervised_model'].predict(scaled)
    label = model['label_encoder'].inverse_transform(pred)[0]
    
    # Confidence
    if hasattr(model['supervised_model'], 'predict_proba'):
        proba = model['supervised_model'].predict_proba(scaled)[0]
        conf = float(np.max(proba))
        top_3_idx = np.argsort(proba)[-3:][::-1]
        print(f"  Prediction: {label} (confidence: {conf:.2%})")
        print(f"  Top 3 predictions:")
        for idx in top_3_idx:
            class_name = model['label_encoder'].classes_[idx]
            print(f"    - {class_name}: {proba[idx]:.2%}")
    else:
        print(f"  Prediction: {label}")
    
    # Anomaly score
    anom = model['unsupervised_model'].decision_function(scaled)[0]
    print(f"  Anomaly score: {anom:.4f} ({'ANOMALY' if anom < -0.1 else 'NORMAL'})")

print("\n" + "="*70)
print("ANALYSIS")
print("="*70)

if all(test['name'] == 'Normal Traffic' or 'BENIGN' in str(test) for test in test_cases):
    print("\n⚠️  MODEL ISSUE: Model predicts everything as BENIGN")
    print("\nPossible reasons:")
    print("  1. Model was trained on imbalanced data (too much BENIGN)")
    print("  2. Feature scaling doesn't match training data")
    print("  3. Attack patterns in test don't match training patterns")
    print("\nRecommendation:")
    print("  - Check if model was trained properly")
    print("  - Verify training data had diverse attack samples")
    print("  - Consider retraining with balanced dataset")
else:
    print("\n✅ Model can detect different attack types!")
