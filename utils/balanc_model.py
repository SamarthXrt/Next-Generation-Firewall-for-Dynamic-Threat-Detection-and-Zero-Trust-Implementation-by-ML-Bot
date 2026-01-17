"""
Balanced Model Training Script
Trains a properly balanced model that can detect attacks.

This script:
1. Generates balanced synthetic data if no dataset exists
2. Trains RandomForest with class balancing
3. Trains IsolationForest ONLY on benign data (critical!)
4. Validates the model before saving

Usage:
    python train_balanced.py
    
Or with your own data:
    python train_balanced.py --csv your_data.csv
"""

import argparse
import os
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.utils.class_weight import compute_class_weight
import warnings
warnings.filterwarnings('ignore')

def generate_balanced_data():
    """Generate balanced synthetic data for training."""
    print("\n📊 Generating balanced synthetic training data...")
    
    from traffic_simulator import generate_traffic
    
    # Generate balanced dataset
    generate_traffic(
        output_file='training_balanced.csv',
        benign=2000,      # 2000 benign samples
        dos=500,          # 500 DoS samples
        bruteforce=500,   # 500 BruteForce samples
        portscan=500,     # 500 PortScan samples
        unknown=0,        # Don't include unknown in training
        seed=42
    )
    
    print("✅ Generated training_balanced.csv")
    return 'training_balanced.csv'

def train_model(csv_path, output_path='firewall_model_pretrained.pkl'):
    """Train a balanced model."""
    
    print("="*80)
    print("🎯 BALANCED MODEL TRAINING")
    print("="*80)
    
    # Feature columns (17 features)
    feature_columns = [
        "flow_duration",
        "tot_fwd_pkts",
        "tot_bwd_pkts",
        "totlen_fwd_pkts",
        "totlen_bwd_pkts",
        "fwd_pkts_per_s",
        "bwd_pkts_per_s",
        "avg_fwd_pkt_size",
        "avg_bwd_pkt_size",
        "fwd_iat_mean",
        "fwd_iat_std",
        "bwd_iat_mean",
        "bwd_iat_std",
        "syn_count",
        "synack_count",
        "rst_count",
        "fin_count"
    ]
    
    # Load data
    print(f"\n[1] Loading data from: {csv_path}")
    df = pd.read_csv(csv_path)
    print(f"   Loaded {len(df)} samples")
    
    # Check if we have required columns
    if 'label' not in df.columns:
        print("❌ Error: 'label' column not found!")
        return False
    
    # Add missing features with default values
    for col in feature_columns:
        if col not in df.columns:
            print(f"   ⚠️  Missing feature '{col}', filling with 0")
            df[col] = 0
    
    # Extract features and labels
    X = df[feature_columns].values
    y = df['label'].values
    
    # Clean data
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    
    # Encode labels
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    
    print(f"\n[2] Dataset Statistics:")
    print(f"   Total samples: {len(X)}")
    print(f"   Features: {len(feature_columns)}")
    print(f"   Classes: {list(label_encoder.classes_)}")
    
    print(f"\n   Label Distribution:")
    unique, counts = np.unique(y_encoded, return_counts=True)
    for label_idx, count in zip(unique, counts):
        label_name = label_encoder.inverse_transform([label_idx])[0]
        percentage = (count / len(y)) * 100
        print(f"      {label_name}: {count} ({percentage:.1f}%)")
    
    # Check for severe imbalance
    max_count = np.max(counts)
    min_count = np.min(counts)
    imbalance_ratio = max_count / min_count
    
    if imbalance_ratio > 10:
        print(f"\n   ⚠️  WARNING: Severe class imbalance (ratio: {imbalance_ratio:.1f}:1)")
        print(f"      This will be handled with class weights")
    
    # Split data
    print(f"\n[3] Splitting data (80% train, 20% test)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
    )
    
    print(f"   Training samples: {len(X_train)}")
    print(f"   Test samples: {len(X_test)}")
    
    # Scale features
    print(f"\n[4] Scaling features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Compute class weights to handle imbalance
    print(f"\n[5] Computing class weights...")
    class_weights = compute_class_weight(
        class_weight='balanced',
        classes=np.unique(y_train),
        y=y_train
    )
    class_weight_dict = {i: w for i, w in enumerate(class_weights)}
    
    print(f"   Class Weights:")
    for class_idx, weight in class_weight_dict.items():
        class_name = label_encoder.inverse_transform([class_idx])[0]
        print(f"      {class_name}: {weight:.2f}")
    
    # Train supervised model (RandomForest)
    print(f"\n[6] Training Supervised Model (RandomForest)...")
    print(f"   This may take a few minutes...")
    
    supervised_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        class_weight='balanced',  # CRITICAL: Handle imbalance
        n_jobs=-1,
        random_state=42,
        verbose=0
    )
    
    supervised_model.fit(X_train_scaled, y_train)
    print("   ✅ Training complete")
    
    # Evaluate supervised model
    print(f"\n[7] Evaluating Supervised Model...")
    y_pred = supervised_model.predict(X_test_scaled)
    accuracy = accuracy_score(y_test, y_pred)
    
    print(f"\n   Overall Accuracy: {accuracy:.2%}")
    
    print(f"\n   Classification Report:")
    print(classification_report(
        y_test, y_pred,
        target_names=label_encoder.classes_,
        zero_division=0
    ))
    
    print(f"\n   Confusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print("   " + " ".join(f"{c:>10}" for c in label_encoder.classes_))
    for i, row in enumerate(cm):
        print(f"   {label_encoder.classes_[i]:>10} " + " ".join(f"{v:>10}" for v in row))
    
    # Check if model is acceptable
    if accuracy < 0.70:
        print(f"\n   ❌ WARNING: Accuracy ({accuracy:.2%}) is too low!")
        print(f"      Model may not work properly. Consider:")
        print(f"      1. Getting more/better training data")
        print(f"      2. Adjusting RandomForest parameters")
        print(f"      3. Feature engineering")
    
    # Train unsupervised model (IsolationForest) - ONLY ON BENIGN DATA
    print(f"\n[8] Training Unsupervised Model (IsolationForest)...")
    
    # Get ONLY benign samples for training anomaly detector
    benign_label = label_encoder.transform(['BENIGN'])[0]
    benign_mask = (y_train == benign_label)
    X_train_benign = X_train_scaled[benign_mask]
    
    print(f"   Training on {len(X_train_benign)} BENIGN samples only")
    print(f"   (Anomaly detector learns what 'normal' looks like)")
    
    unsupervised_model = IsolationForest(
        n_estimators=200,
        contamination=0.1,  # Expect 10% anomalies in production
        max_samples='auto',
        random_state=42,
        n_jobs=-1,
        verbose=0
    )
    
    unsupervised_model.fit(X_train_benign)
    print("   ✅ Training complete")
    
    # Test anomaly detector
    print(f"\n[9] Testing Anomaly Detector...")
    
    # Test on benign samples (should have positive scores)
    benign_test_mask = (y_test == benign_label)
    X_test_benign = X_test_scaled[benign_test_mask]
    benign_scores = unsupervised_model.decision_function(X_test_benign)
    
    # Test on attack samples (should have negative scores)
    X_test_attacks = X_test_scaled[~benign_test_mask]
    attack_scores = unsupervised_model.decision_function(X_test_attacks)
    
    benign_avg = np.mean(benign_scores)
    attack_avg = np.mean(attack_scores)
    
    print(f"   Average score for BENIGN: {benign_avg:.4f} (should be positive)")
    print(f"   Average score for ATTACKS: {attack_avg:.4f} (should be negative)")
    
    if benign_avg > 0 and attack_avg < 0:
        print(f"   ✅ Anomaly detector working correctly!")
    elif benign_avg < 0 and attack_avg < 0:
        print(f"   ⚠️  Warning: Both scores are negative")
    elif benign_avg > 0 and attack_avg > 0:
        print(f"   ⚠️  Warning: Both scores are positive")
    else:
        print(f"   ❌ Anomaly detector has inverted scores!")
    
    # Recommend threshold
    threshold = np.percentile(benign_scores, 5)  # 5th percentile of benign
    print(f"   Recommended threshold: {threshold:.4f}")
    print(f"   (Use this as UNKNOWN_ATTACK_THRESHOLD in config.py)")
    
    # Save model package
    print(f"\n[10] Saving model...")
    
    model_package = {
        'supervised': supervised_model,
        'supervised_model': supervised_model,  # Backward compatibility
        'unsupervised': unsupervised_model,
        'unsupervised_model': unsupervised_model,  # Backward compatibility
        'label_encoder': label_encoder,
        'scaler': scaler,
        'feature_columns': feature_columns,
        'metrics': {
            'accuracy': float(accuracy),
            'benign_anomaly_avg': float(benign_avg),
            'attack_anomaly_avg': float(attack_avg),
            'recommended_threshold': float(threshold)
        }
    }
    
    joblib.dump(model_package, output_path)
    print(f"   ✅ Model saved to: {output_path}")
    
    # Final summary
    print("\n" + "="*80)
    print("✅ TRAINING COMPLETE")
    print("="*80)
    
    print(f"""
📊 Model Performance:
   Supervised Accuracy: {accuracy:.2%}
   Classes: {', '.join(label_encoder.classes_)}
   Features: {len(feature_columns)}

🎯 Recommended Config Settings:
   MIN_ATTACK_CONFIDENCE = 0.35
   UNKNOWN_ATTACK_THRESHOLD = {threshold:.2f}
   FLOW_ANALYSIS_TIMEOUT = 10.0

📋 Next Steps:
   1. Update config.py with recommended threshold
   2. Run validation: python validate_detection.py
   3. Test firewall: python main.py
   4. Generate attacks: python attack_traffic.py --target YOUR_IP

⚠️  Note: If accuracy is below 80%, consider getting better training data.
""")
    
    return True

def main():
    parser = argparse.ArgumentParser(description='Train balanced firewall model')
    parser.add_argument('--csv', help='Path to training CSV (optional)')
    parser.add_argument('--out', default='firewall_model_pretrained.pkl', 
                       help='Output model filename')
    args = parser.parse_args()
    
    # Use provided CSV or generate synthetic data
    if args.csv and os.path.exists(args.csv):
        csv_path = args.csv
        print(f"Using provided dataset: {csv_path}")
    else:
        print("No dataset provided, generating synthetic balanced data...")
        csv_path = generate_balanced_data()
    
    # Train model
    success = train_model(csv_path, args.out)
    
    if success:
        print("\n🎉 SUCCESS! Model is ready to use.")
    else:
        print("\n❌ Training failed. Check the errors above.")

if __name__ == '__main__':
    main()