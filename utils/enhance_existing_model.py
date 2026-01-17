"""
Enhance Existing Model Script
Takes an existing trained model and adds the unsupervised (unknown attack detection) component.

This is useful if you have an existing model trained with the old format and want to add
unknown attack detection without retraining the supervised model.

Usage:
    python enhance_existing_model.py --model firewall_model_pretrained.pkl --csv cic_ids_small.csv
"""

import argparse
import os
import joblib
import pickle
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler, LabelEncoder

def load_existing_model(model_path):
    """Load existing model (supports both old and new formats)."""
    try:
        model_data = joblib.load(model_path)
        
        # Check format
        if isinstance(model_data, dict):
            print("Model is already in new format with both supervised and unsupervised models.")
            print("No enhancement needed!")
            return model_data
        else:
            # Old format: tuple (model, label_encoder, feature_columns)
            print("Detected old format model (supervised only).")
            return {
                'supervised_model': model_data[0],
                'unsupervised_model': None,
                'label_encoder': model_data[1],
                'protocol_encoder': None,
                'feature_columns': model_data[2],
                'scaler': None
            }
    except:
        try:
            with open(model_path, "rb") as f:
                model_data = pickle.load(f)
                print("Detected old format model (pickle, supervised only).")
                return {
                    'supervised_model': model_data[0],
                    'unsupervised_model': None,
                    'label_encoder': model_data[1],
                    'protocol_encoder': None,
                    'feature_columns': model_data[2],
                    'scaler': None
                }
        except Exception as e:
            print(f"Error loading model: {e}")
            return None

def train_unsupervised_component(csv_path, feature_columns, label_encoder, contamination=0.1):
    """Train IsolationForest using benign traffic from dataset."""
    print(f"\nLoading dataset from {csv_path}...")
    df = pd.read_csv(csv_path)
    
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
    protocol_encoder = None
    if 'protocol' in feature_columns:
        if df['protocol'].dtype == object:
            protocol_encoder = LabelEncoder()
            df['protocol'] = protocol_encoder.fit_transform(df['protocol'].astype(str))
    
    X = df[feature_columns].values
    y = df['label'].astype(str)
    
    # Extract benign traffic for training anomaly detector
    if 'BENIGN' in y.values:
        benign_mask = (y == 'BENIGN')
        X_benign = X[benign_mask]
        print(f"Found {len(X_benign)} benign samples for training anomaly detector.")
    else:
        # If no BENIGN label, use all data but expect higher contamination
        X_benign = X
        print("Warning: No BENIGN label found. Using all data for anomaly detection.")
        contamination = min(0.3, contamination * 2)  # Increase contamination threshold
    
    # Create and train IsolationForest
    print(f"Training IsolationForest with contamination={contamination}...")
    unsupervised_model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        max_samples='auto',
        random_state=42,
        n_jobs=-1,
        verbose=1
    )
    
    unsupervised_model.fit(X_benign)
    print("IsolationForest trained successfully!")
    
    # Create scaler
    scaler = StandardScaler()
    scaler.fit(X_benign)
    
    return unsupervised_model, protocol_encoder, scaler

def main():
    parser = argparse.ArgumentParser(
        description='Enhance existing model with unsupervised detection component'
    )
    parser.add_argument(
        '--model', '-m',
        default='firewall_model_pretrained.pkl',
        help='Path to existing model file (default: firewall_model_pretrained.pkl)'
    )
    parser.add_argument(
        '--csv', '-c',
        required=True,
        help='Path to CSV dataset (for training unsupervised component)'
    )
    parser.add_argument(
        '--output', '-o',
        default=None,
        help='Output model filename (default: overwrites input model)'
    )
    parser.add_argument(
        '--contamination',
        type=float,
        default=0.1,
        help='Expected anomaly proportion for IsolationForest (default: 0.1)'
    )
    
    args = parser.parse_args()
    
    # Determine output path
    if args.output:
        output_path = args.output
    else:
        output_path = args.model
        # Create backup
        backup_path = args.model + '.backup'
        import shutil
        if os.path.exists(args.model):
            shutil.copy2(args.model, backup_path)
            print(f"Created backup: {backup_path}")
    
    print("="*60)
    print("Model Enhancement Script")
    print("="*60)
    
    # Load existing model
    print(f"\nLoading existing model from: {args.model}")
    model_package = load_existing_model(args.model)
    
    if model_package is None:
        print("Failed to load model. Exiting.")
        return
    
    if model_package.get('unsupervised_model') is not None:
        print("Model already has unsupervised component. Exiting.")
        return
    
    # Get feature columns and label encoder
    feature_columns = model_package.get('feature_columns', [
        "flow_duration",
        "tot_fwd_pkts",
        "tot_bwd_pkts",
        "totlen_fwd_pkts",
        "totlen_bwd_pkts",
        "protocol"
    ])
    label_encoder = model_package.get('label_encoder')
    
    # Train unsupervised component
    unsupervised_model, protocol_encoder, scaler = train_unsupervised_component(
        args.csv,
        feature_columns,
        label_encoder,
        contamination=args.contamination
    )
    
    # Update model package
    model_package['unsupervised_model'] = unsupervised_model
    if protocol_encoder:
        model_package['protocol_encoder'] = protocol_encoder
    model_package['scaler'] = scaler
    
    # Save enhanced model
    print(f"\nSaving enhanced model to: {output_path}")
    joblib.dump(model_package, output_path)
    
    print("\n" + "="*60)
    print("Model Enhancement Complete!")
    print("="*60)
    print(f"\nEnhanced model saved to: {output_path}")
    print("\nModel now contains:")
    print("  ✓ Supervised model (existing)")
    print("  ✓ Unsupervised model (newly added)")
    print("  ✓ Label encoder")
    if protocol_encoder:
        print("  ✓ Protocol encoder")
    print("  ✓ Feature scaler")
    print("  ✓ Feature columns")
    print("\nYou can now use this model in main.py with full unknown attack detection!")
    print("="*60)

if __name__ == '__main__':
    main()


