"""
Retrain Flow-Based Model with All Attack Types

This script retrains the flow-based model using the full CIC-IDS2017 dataset
to detect more attack types (15+ instead of just 4).
"""

import os
import sys
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, accuracy_score, f1_score
import joblib
import warnings
warnings.filterwarnings("ignore")

# Feature columns for flow-based detection (17 features)
FEATURE_COLUMNS = [
    'flow_duration', 'tot_fwd_pkts', 'tot_bwd_pkts', 'totlen_fwd_pkts', 'totlen_bwd_pkts',
    'fwd_pkts_per_s', 'bwd_pkts_per_s', 'avg_fwd_pkt_size', 'avg_bwd_pkt_size',
    'fwd_iat_mean', 'fwd_iat_std', 'bwd_iat_mean', 'bwd_iat_std',
    'syn_count', 'synack_count', 'rst_count', 'fin_count'
]

# Column mapping from CIC-IDS2017 to our features
COLUMN_MAPPING = {
    ' Flow Duration': 'flow_duration',
    ' Total Fwd Packets': 'tot_fwd_pkts',
    ' Total Backward Packets': 'tot_bwd_pkts',
    'Total Length of Fwd Packets': 'totlen_fwd_pkts',
    ' Total Length of Bwd Packets': 'totlen_bwd_pkts',
    'Fwd Packets/s': 'fwd_pkts_per_s',
    ' Bwd Packets/s': 'bwd_pkts_per_s',
    ' Avg Fwd Segment Size': 'avg_fwd_pkt_size',
    ' Avg Bwd Segment Size': 'avg_bwd_pkt_size',
    ' Fwd IAT Mean': 'fwd_iat_mean',
    ' Fwd IAT Std': 'fwd_iat_std',
    ' Bwd IAT Mean': 'bwd_iat_mean',
    ' Bwd IAT Std': 'bwd_iat_std',
    ' SYN Flag Count': 'syn_count',
    ' ACK Flag Count': 'synack_count',  # Using ACK as proxy for SYN-ACK
    ' RST Flag Count': 'rst_count',
    'FIN Flag Count': 'fin_count',
    ' Label': 'label'
}


def load_cicids_files(data_dir: str, sample_per_file: int = None) -> pd.DataFrame:
    """Load all CIC-IDS2017 CSV files."""
    print(f"\n📂 Loading CIC-IDS2017 data from: {data_dir}")
    
    csv_files = [f for f in os.listdir(data_dir) if f.endswith('.csv')]
    print(f"   Found {len(csv_files)} CSV files")
    
    all_data = []
    
    for csv_file in csv_files:
        filepath = os.path.join(data_dir, csv_file)
        print(f"   Loading: {csv_file}...")
        
        try:
            # Read only needed columns
            needed_cols = list(COLUMN_MAPPING.keys())
            df = pd.read_csv(filepath, encoding='latin-1', usecols=lambda c: c in needed_cols)
            
            if sample_per_file and len(df) > sample_per_file:
                df = df.sample(n=sample_per_file, random_state=42)
            
            # Rename columns
            df = df.rename(columns=COLUMN_MAPPING)
            
            # Get label distribution
            if 'label' in df.columns:
                labels = df['label'].value_counts()
                print(f"      Rows: {len(df)}, Labels: {dict(labels)}")
            
            all_data.append(df)
            
        except Exception as e:
            print(f"      Error: {e}")
            continue
    
    if not all_data:
        raise ValueError("No data loaded!")
    
    combined = pd.concat(all_data, ignore_index=True)
    print(f"\n   Total rows: {len(combined):,}")
    
    return combined


def clean_labels(df: pd.DataFrame) -> pd.DataFrame:
    """Clean and standardize attack labels."""
    print("\n🧹 Cleaning labels...")
    
    # Fix encoding issues
    df['label'] = df['label'].str.replace('ï¿½', '-', regex=False)
    df['label'] = df['label'].str.replace('â\x80\x93', '-', regex=False)
    df['label'] = df['label'].str.strip()
    
    # Standardize labels
    label_map = {
        'BENIGN': 'BENIGN',
        'DoS Hulk': 'DoS Hulk',
        'DoS GoldenEye': 'DoS GoldenEye',
        'DoS slowloris': 'DoS Slowloris',
        'DoS Slowhttptest': 'DoS Slowhttptest',
        'DDoS': 'DDoS',
        'PortScan': 'PortScan',
        'FTP-Patator': 'FTP-Patator',
        'SSH-Patator': 'SSH-Patator',
        'Bot': 'Bot',
        'Infiltration': 'Infiltration',
        'Heartbleed': 'Heartbleed',
        'Web Attack - Brute Force': 'Web Attack - Brute Force',
        'Web Attack - XSS': 'Web Attack - XSS',
        'Web Attack - Sql Injection': 'Web Attack - SQL Injection',
    }
    
    df['label'] = df['label'].map(lambda x: label_map.get(x, x))
    
    print("   Label distribution:")
    for label, count in df['label'].value_counts().items():
        print(f"      {label}: {count:,}")
    
    return df


def prepare_features(df: pd.DataFrame) -> tuple:
    """Prepare features for training."""
    print("\n🔧 Preparing features...")
    
    # Select feature columns that exist
    available_features = [c for c in FEATURE_COLUMNS if c in df.columns]
    print(f"   Available features: {len(available_features)}/{len(FEATURE_COLUMNS)}")
    
    if len(available_features) < 10:
        print("   ⚠️ Not enough features, using all numeric columns")
        available_features = df.select_dtypes(include=[np.number]).columns.tolist()
        available_features = [c for c in available_features if c != 'label']
    
    X = df[available_features].copy()
    
    # Handle infinities and NaN
    X = X.replace([np.inf, -np.inf], np.nan)
    X = X.fillna(0)
    
    # Convert to float
    X = X.astype(np.float32)
    
    y = df['label']
    
    print(f"   Features: {list(X.columns)}")
    print(f"   Shape: {X.shape}")
    
    return X, y, list(X.columns)


def train_model(X: pd.DataFrame, y: pd.Series, feature_columns: list) -> dict:
    """Train the flow-based model."""
    print("\n🎯 Training model...")
    
    # Encode labels
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    print(f"   Classes: {list(label_encoder.classes_)}")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
    )
    print(f"   Training samples: {len(X_train):,}")
    print(f"   Test samples: {len(X_test):,}")
    
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Train supervised model (Random Forest)
    print("   Training Random Forest...")
    supervised = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=5,
        n_jobs=-1,
        random_state=42,
        class_weight='balanced'
    )
    supervised.fit(X_train_scaled, y_train)
    
    # Train unsupervised model (Isolation Forest) on benign data only
    print("   Training Isolation Forest...")
    benign_mask = y_train == label_encoder.transform(['BENIGN'])[0]
    X_benign = X_train_scaled[benign_mask]
    
    unsupervised = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42,
        n_jobs=-1
    )
    unsupervised.fit(X_benign)
    
    # Evaluate
    print("\n📈 Evaluating model...")
    y_pred = supervised.predict(X_test_scaled)
    
    accuracy = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred, average='weighted')
    
    print(f"   Accuracy: {accuracy:.4f}")
    print(f"   F1-Score: {f1:.4f}")
    
    print("\n📋 Classification Report:")
    # Get unique labels in test set
    unique_labels = np.unique(np.concatenate([y_test, y_pred]))
    target_names = [label_encoder.classes_[i] for i in unique_labels]
    print(classification_report(y_test, y_pred, 
                               labels=unique_labels,
                               target_names=target_names,
                               zero_division=0))
    
    # Create model bundle
    bundle = {
        'supervised': supervised,
        'supervised_model': supervised,  # Backward compatibility
        'unsupervised': unsupervised,
        'unsupervised_model': unsupervised,  # Backward compatibility
        'scaler': scaler,
        'label_encoder': label_encoder,
        'feature_columns': feature_columns,
        'metrics': {
            'accuracy': accuracy,
            'f1_score': f1,
            'num_classes': len(label_encoder.classes_),
            'training_samples': len(X_train)
        }
    }
    
    return bundle


def main():
    print("=" * 60)
    print("🛡️  FLOW MODEL RETRAINING")
    print("=" * 60)
    
    # Load data
    data_dir = "MachineLearningCVE"
    if not os.path.exists(data_dir):
        print(f"❌ Data directory not found: {data_dir}")
        sys.exit(1)
    
    # Load with sampling to manage memory
    df = load_cicids_files(data_dir, sample_per_file=50000)
    
    # Clean labels
    df = clean_labels(df)
    
    # Remove rows with missing labels
    df = df.dropna(subset=['label'])
    
    # Prepare features
    X, y, feature_columns = prepare_features(df)
    
    # Train model
    bundle = train_model(X, y, feature_columns)
    
    # Save model
    output_path = "data/firewall_model_pretrained.pkl"
    print(f"\n💾 Saving model to: {output_path}")
    
    # Backup old model
    if os.path.exists(output_path):
        backup_path = output_path.replace('.pkl', '_backup.pkl')
        os.rename(output_path, backup_path)
        print(f"   Backed up old model to: {backup_path}")
    
    joblib.dump(bundle, output_path)
    
    size_mb = os.path.getsize(output_path) / (1024 * 1024)
    print(f"   Model size: {size_mb:.1f} MB")
    
    print("\n" + "=" * 60)
    print("✅ RETRAINING COMPLETE")
    print("=" * 60)
    print(f"   Attack types: {len(bundle['label_encoder'].classes_)}")
    print(f"   Classes: {list(bundle['label_encoder'].classes_)}")
    print(f"   Accuracy: {bundle['metrics']['accuracy']:.4f}")


if __name__ == '__main__':
    main()
