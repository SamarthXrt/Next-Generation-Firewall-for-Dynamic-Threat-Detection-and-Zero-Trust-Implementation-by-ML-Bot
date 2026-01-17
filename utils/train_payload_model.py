"""
Train Payload-based ML Model

This script trains a machine learning model on packet payload data
for deep packet inspection.

Usage:
    python train_payload_model.py
    python train_payload_model.py --csv data/Payload_data_CICIDS2017.csv
    python train_payload_model.py --sample 100000  # Use subset for faster training
"""

import os
import sys
import argparse
import numpy as np
import pandas as pd
import joblib
from datetime import datetime
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score, f1_score
import warnings
warnings.filterwarnings("ignore")

# Try to import SMOTE for handling class imbalance
try:
    from imblearn.over_sampling import SMOTE
    SMOTE_AVAILABLE = True
except ImportError:
    SMOTE_AVAILABLE = False
    print("Warning: imbalanced-learn not installed. SMOTE will not be available.")
    print("Install with: pip install imbalanced-learn")


def load_payload_data(csv_path: str, sample_size: int = None) -> pd.DataFrame:
    """
    Load payload data from CSV file using chunked reading for large files.
    
    Args:
        csv_path: Path to the CSV file
        sample_size: Optional sample size for faster training
        
    Returns:
        DataFrame with payload data
    """
    print(f"\n📂 Loading data from: {csv_path}")
    
    # Get file size
    file_size_mb = os.path.getsize(csv_path) / (1024 * 1024)
    print(f"   File size: {file_size_mb:.1f} MB")
    
    # For large files (>500MB), use chunked loading with sampling
    if file_size_mb > 500 or sample_size:
        print("   Using chunked loading for large file...")
        
        # First, count total rows (quick scan)
        print("   Counting rows...")
        total_rows = 0
        with open(csv_path, 'r', encoding='latin-1') as f:
            for _ in f:
                total_rows += 1
        total_rows -= 1  # Subtract header
        print(f"   Total rows: {total_rows:,}")
        
        # Determine sample size
        if sample_size is None:
            # Default: use 200,000 samples for memory efficiency
            sample_size = min(200000, total_rows)
            print(f"   Auto-sampling {sample_size:,} rows (memory optimization)")
        else:
            sample_size = min(sample_size, total_rows)
            print(f"   Sampling {sample_size:,} rows")
        
        # Calculate sampling rate
        sample_rate = sample_size / total_rows
        
        # Read in chunks and sample
        chunks = []
        chunk_size = 50000
        rows_collected = 0
        
        print(f"   Reading chunks (target: {sample_size:,} rows)...")
        for i, chunk in enumerate(pd.read_csv(csv_path, encoding='latin-1', chunksize=chunk_size)):
            # Sample from this chunk
            n_from_chunk = int(len(chunk) * sample_rate * 1.1)  # Slightly oversample
            n_from_chunk = min(n_from_chunk, len(chunk), sample_size - rows_collected)
            
            if n_from_chunk > 0:
                sampled = chunk.sample(n=n_from_chunk, random_state=42+i)
                chunks.append(sampled)
                rows_collected += len(sampled)
            
            if (i + 1) % 10 == 0:
                print(f"      Processed {(i+1) * chunk_size:,} rows, collected {rows_collected:,}")
            
            if rows_collected >= sample_size:
                break
        
        df = pd.concat(chunks, ignore_index=True)
        
        # Final trim to exact sample size
        if len(df) > sample_size:
            df = df.sample(n=sample_size, random_state=42)
        
        print(f"   Loaded {len(df):,} rows")
    else:
        # Small file - load directly
        df = pd.read_csv(csv_path, encoding='latin-1')
        print(f"   Total rows: {len(df):,}")
        print(f"   Total columns: {len(df.columns)}")
        
        if sample_size and sample_size < len(df):
            print(f"   Sampling {sample_size:,} rows...")
            df = df.sample(n=sample_size, random_state=42)
    
    return df


def prepare_features(df: pd.DataFrame) -> tuple:
    """
    Prepare features and labels from DataFrame.
    
    Args:
        df: DataFrame with payload data
        
    Returns:
        Tuple of (X, y, feature_columns)
    """
    print("\n🔧 Preparing features...")
    
    # Identify feature columns (payload_byte_* + metadata)
    payload_cols = [c for c in df.columns if c.startswith('payload_byte_')]
    metadata_cols = ['ttl', 'total_len', 'protocol', 't_delta']
    
    # Check which metadata columns exist
    available_metadata = [c for c in metadata_cols if c in df.columns]
    
    feature_columns = payload_cols + available_metadata
    print(f"   Payload columns: {len(payload_cols)}")
    print(f"   Metadata columns: {available_metadata}")
    print(f"   Total features: {len(feature_columns)}")
    
    # Extract features
    X = df[feature_columns].copy()
    
    # Handle protocol column (convert string to numeric if needed)
    if 'protocol' in X.columns:
        protocol_map = {'tcp': 6, 'udp': 17, 'icmp': 1}
        if X['protocol'].dtype == object:
            X['protocol'] = X['protocol'].str.lower().map(protocol_map).fillna(0)
    
    # Fill NaN values
    X = X.fillna(0)
    
    # Convert to float
    X = X.astype(np.float32)
    
    # Extract labels
    if 'label' not in df.columns:
        raise ValueError("No 'label' column found in data")
    
    y = df['label'].copy()
    
    # Clean labels (fix encoding issues)
    y = y.str.replace('â\x80\x93', '-', regex=False)  # Fix dash encoding
    y = y.str.strip()
    
    print(f"\n📊 Label distribution:")
    label_counts = y.value_counts()
    for label, count in label_counts.items():
        print(f"   {label}: {count:,} ({count/len(y)*100:.1f}%)")
    
    return X, y, feature_columns


def train_model(X: pd.DataFrame, y: pd.Series, 
                use_smote: bool = True,
                test_size: float = 0.2) -> dict:
    """
    Train the payload classification model.
    
    Args:
        X: Feature DataFrame
        y: Label Series
        use_smote: Whether to use SMOTE for class balancing
        test_size: Fraction of data for testing
        
    Returns:
        Dictionary with model bundle
    """
    print("\n🎯 Training model...")
    
    # Encode labels
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    print(f"   Classes: {list(label_encoder.classes_)}")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=test_size, random_state=42, stratify=y_encoded
    )
    print(f"   Training samples: {len(X_train):,}")
    print(f"   Test samples: {len(X_test):,}")
    
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Apply SMOTE if available and requested
    if use_smote and SMOTE_AVAILABLE:
        print("   Applying SMOTE for class balancing...")
        try:
            # Use smaller k_neighbors for minority classes
            min_samples = min(np.bincount(y_train))
            k_neighbors = min(5, min_samples - 1) if min_samples > 1 else 1
            
            smote = SMOTE(random_state=42, k_neighbors=k_neighbors)
            X_train_scaled, y_train = smote.fit_resample(X_train_scaled, y_train)
            print(f"   After SMOTE: {len(X_train_scaled):,} samples")
        except Exception as e:
            print(f"   SMOTE failed: {e}")
            print("   Continuing without SMOTE...")
    
    # Train Random Forest
    print("   Training Random Forest classifier...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        n_jobs=-1,
        random_state=42,
        class_weight='balanced'
    )
    
    model.fit(X_train_scaled, y_train)
    
    # Evaluate
    print("\n📈 Evaluating model...")
    y_pred = model.predict(X_test_scaled)
    
    accuracy = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred, average='weighted')
    
    print(f"   Accuracy: {accuracy:.4f}")
    print(f"   F1-Score (weighted): {f1:.4f}")
    
    print("\n📋 Classification Report:")
    print(classification_report(y_test, y_pred, 
                               target_names=label_encoder.classes_,
                               zero_division=0))
    
    # Create model bundle with version metadata
    bundle = {
        'model': model,
        'scaler': scaler,
        'label_encoder': label_encoder,
        'feature_columns': list(X.columns),
        'accuracy': accuracy,
        'f1_score': f1,
        'training_date': datetime.now().isoformat(),
        'num_classes': len(label_encoder.classes_),
        'num_features': len(X.columns),
        # Version metadata for integrity checking
        'model_version': '2.0.0',
        'model_type': 'payload_inspection',
        'expected_payload_bytes': 1500,
        'expected_metadata_features': 4,  # ttl, total_len, protocol, t_delta
        'attack_types': list(label_encoder.classes_),
        'training_samples': len(X_train),
        'test_samples': len(X_test),
    }
    
    return bundle


def save_model(bundle: dict, output_path: str):
    """Save the model bundle to disk."""
    print(f"\n💾 Saving model to: {output_path}")
    joblib.dump(bundle, output_path)
    
    # Print file size
    size_mb = os.path.getsize(output_path) / (1024 * 1024)
    print(f"   Model size: {size_mb:.1f} MB")


def main():
    parser = argparse.ArgumentParser(description='Train payload-based ML model')
    parser.add_argument('--csv', type=str, 
                       default='data/Payload_data_CICIDS2017.csv',
                       help='Path to payload CSV file')
    parser.add_argument('--output', type=str,
                       default='data/payload_model.pkl',
                       help='Output model path')
    parser.add_argument('--sample', type=int, default=None,
                       help='Sample size for faster training')
    parser.add_argument('--no-smote', action='store_true',
                       help='Disable SMOTE balancing')
    parser.add_argument('--test-size', type=float, default=0.2,
                       help='Test set fraction')
    
    args = parser.parse_args()
    
    print("=" * 60)
    print("🛡️  PAYLOAD MODEL TRAINING")
    print("=" * 60)
    
    # Check if CSV exists
    if not os.path.exists(args.csv):
        print(f"❌ Error: CSV file not found: {args.csv}")
        sys.exit(1)
    
    # Load data
    df = load_payload_data(args.csv, args.sample)
    
    # Prepare features
    X, y, feature_columns = prepare_features(df)
    
    # Train model
    bundle = train_model(X, y, 
                        use_smote=not args.no_smote,
                        test_size=args.test_size)
    
    # Save model
    save_model(bundle, args.output)
    
    print("\n" + "=" * 60)
    print("✅ TRAINING COMPLETE")
    print("=" * 60)
    print(f"   Model saved to: {args.output}")
    print(f"   Accuracy: {bundle['accuracy']:.4f}")
    print(f"   F1-Score: {bundle['f1_score']:.4f}")
    print(f"   Classes: {bundle['num_classes']}")
    print(f"   Features: {bundle['num_features']}")
    print("\nTo use the model:")
    print("   from payload_engine import load_payload_model, inspect_packet_payload")
    print("   load_payload_model()")
    print("   result = inspect_packet_payload(packet)")


if __name__ == '__main__':
    main()
