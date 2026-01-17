"""
Enhanced Training Script for Firewall ML System
Trains both supervised (RandomForest for known attacks) and unsupervised (IsolationForest for unknown attacks) models.

Usage:
    python train.py --csv path/to/cic_ids.csv --out firewall_model_pretrained.pkl

This script:
 - Trains RandomForest classifier for known attack types
 - Trains IsolationForest for unknown/anomaly detection
 - Saves both models along with label encoder and feature columns
"""

import argparse
import os
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

def load_and_preprocess(path, feature_columns):
    """Load and preprocess the dataset."""
    print(f"Loading dataset from {path}...")
    df = pd.read_csv(path)
    
    # Ensure required columns exist
    if 'label' not in df.columns:
        raise ValueError("Dataset must contain 'label' column")
    
    # Select and clean features
    missing_cols = set(feature_columns) - set(df.columns)
    if missing_cols:
        raise ValueError(f"Missing required columns: {missing_cols}")
    
    df = df[feature_columns + ['label']].copy()
    df = df.fillna(0)
    
    # Encode protocol if present
    if 'protocol' in feature_columns:
        if df['protocol'].dtype == object:
            # Use label encoder for protocol
            protocol_encoder = LabelEncoder()
            df['protocol'] = protocol_encoder.fit_transform(df['protocol'].astype(str))
        else:
            protocol_encoder = None
    
    X = df[feature_columns].values
    y = df['label'].astype(str)
    
    # Encode labels
    label_encoder = LabelEncoder()
    y_enc = label_encoder.fit_transform(y)
    
    return X, y_enc, label_encoder, protocol_encoder if 'protocol' in feature_columns else None

def train_supervised_model(X_train, y_train, X_test, y_test):
    """Train RandomForest classifier for known attacks."""
    print("\n" + "="*60)
    print("Training Supervised Model (RandomForest) for Known Attacks")
    print("="*60)
    
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        n_jobs=-1,
        random_state=42,
        verbose=1
    )
    
    print("Fitting model...")
    model.fit(X_train, y_train)
    
    print("Evaluating on test set...")
    y_pred = model.predict(X_test)
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))
    
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    
    return model

def train_unsupervised_model(X_train, contamination=0.1):
    """Train IsolationForest for unknown attack detection."""
    print("\n" + "="*60)
    print("Training Unsupervised Model (IsolationForest) for Unknown Attacks")
    print("="*60)
    
    # Use only benign traffic for training anomaly detector
    # (In real scenario, you'd have labeled benign data)
    print(f"Training on {len(X_train)} samples with contamination={contamination}")
    
    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,  # Expected proportion of anomalies
        max_samples='auto',
        random_state=42,
        n_jobs=-1,
        verbose=1
    )
    
    print("Fitting IsolationForest...")
    model.fit(X_train)
    
    print("Model trained successfully!")
    return model

def main():
    parser = argparse.ArgumentParser(
        description='Train supervised and unsupervised models for firewall ML system'
    )
    parser.add_argument('--csv', required=True, help='Path to CIC-IDS CSV file')
    parser.add_argument('--out', default='firewall_model_pretrained.pkl', 
                       help='Output model filename')
    parser.add_argument('--test-size', type=float, default=0.2,
                       help='Test set size (default: 0.2)')
    parser.add_argument('--contamination', type=float, default=0.1,
                       help='Expected anomaly proportion for IsolationForest (default: 0.1)')
    args = parser.parse_args()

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

    print("="*60)
    print("Firewall ML Training Script")
    print("="*60)
    
    # Load and preprocess
    X, y_enc, label_encoder, protocol_encoder = load_and_preprocess(args.csv, feature_columns)
    
    print(f"\nDataset loaded: {len(X)} samples, {len(feature_columns)} features")
    print(f"Unique labels: {len(label_encoder.classes_)}")
    print(f"Label distribution:")
    unique, counts = np.unique(y_enc, return_counts=True)
    for label, count in zip(label_encoder.inverse_transform(unique), counts):
        print(f"  {label}: {count}")
    
    # Split data for supervised learning
    X_train_sup, X_test_sup, y_train_sup, y_test_sup = train_test_split(
        X, y_enc, test_size=args.test_size, random_state=42, stratify=y_enc
    )
    
    # Train supervised model
    supervised_model = train_supervised_model(X_train_sup, y_train_sup, X_test_sup, y_test_sup)
    
    # For unsupervised model, use only benign traffic if available
    # Otherwise, use all training data
    benign_mask = (y_train_sup == label_encoder.transform(['BENIGN'])[0] 
                   if 'BENIGN' in label_encoder.classes_ else np.ones(len(y_train_sup), dtype=bool))
    X_train_unsup = X_train_sup[benign_mask] if benign_mask.sum() > 0 else X_train_sup
    
    # Train unsupervised model
    unsupervised_model = train_unsupervised_model(X_train_unsup, contamination=args.contamination)
    
    # Create feature scaler for consistency
    scaler = StandardScaler()
    scaler.fit(X_train_sup)
    
    # Save models with version metadata
    from datetime import datetime
    model_package = {
        'supervised_model': supervised_model,
        'unsupervised_model': unsupervised_model,
        'label_encoder': label_encoder,
        'protocol_encoder': protocol_encoder,
        'feature_columns': feature_columns,
        'scaler': scaler,
        # Version metadata for integrity checking
        'model_version': '2.0.0',
        'model_type': 'flow_based',
        'training_date': datetime.now().isoformat(),
        'num_features': len(feature_columns),
        'attack_types': list(label_encoder.classes_),
        'training_samples': len(X_train_sup),
        'test_samples': len(X_test_sup),
    }
    
    # Save to data folder in project root (not utils folder)
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    output_path = os.path.join(project_root, "data", args.out)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    joblib.dump(model_package, output_path)
    
    print("\n" + "="*60)
    print(f"Models saved successfully to: {output_path}")
    print("="*60)
    print("\nModel package contains:")
    print("  - supervised_model: RandomForest for known attack classification")
    print("  - unsupervised_model: IsolationForest for unknown attack detection")
    print("  - label_encoder: Maps attack type labels to numbers")
    print("  - protocol_encoder: Maps protocol names to numbers")
    print("  - feature_columns: List of feature column names")
    print("  - scaler: StandardScaler for feature normalization")
    print("="*60)

if __name__ == '__main__':
    main()
