"""
Test script for the payload inspection system.

This script tests:
1. Payload engine loading
2. Feature extraction
3. Prediction (if model is trained)
"""

import os
import sys
import numpy as np

def test_payload_engine():
    """Test the payload engine module."""
    print("=" * 60)
    print("🧪 PAYLOAD INSPECTION SYSTEM TEST")
    print("=" * 60)
    
    # Test 1: Import
    print("\n1️⃣ Testing import...")
    try:
        from payload_engine import PayloadEngine, get_payload_engine, inspect_packet_payload
        print("   ✅ Import successful")
    except ImportError as e:
        print(f"   ❌ Import failed: {e}")
        return False
    
    # Test 2: Engine initialization
    print("\n2️⃣ Testing engine initialization...")
    try:
        engine = PayloadEngine()
        print("   ✅ Engine created")
        print(f"   Payload bytes: {engine.PAYLOAD_BYTES}")
    except Exception as e:
        print(f"   ❌ Engine creation failed: {e}")
        return False
    
    # Test 3: Feature extraction (raw data)
    print("\n3️⃣ Testing feature extraction...")
    try:
        # Create dummy payload
        payload = bytes([0x47, 0x45, 0x54, 0x20, 0x2f] + [0] * 100)  # "GET /"
        features = engine.extract_features_from_raw(
            payload_bytes=payload,
            ttl=64,
            total_len=150,
            protocol=6,  # TCP
            t_delta=0.001
        )
        print(f"   ✅ Features extracted: shape {features.shape}")
        print(f"   First 5 payload bytes: {features[0, :5]}")
        print(f"   Metadata (ttl, len, proto, delta): {features[0, -4:]}")
    except Exception as e:
        print(f"   ❌ Feature extraction failed: {e}")
        return False
    
    # Test 4: Model loading
    print("\n4️⃣ Testing model loading...")
    import config
    model_path = getattr(config, 'PAYLOAD_MODEL_FILE', 'data/payload_model.pkl')
    
    if os.path.exists(model_path):
        try:
            if engine.load_model():
                print("   ✅ Model loaded successfully")
                info = engine.get_model_info()
                print(f"   Attack types: {info.get('attack_types', [])}")
            else:
                print("   ⚠️ Model loading returned False")
        except Exception as e:
            print(f"   ❌ Model loading failed: {e}")
    else:
        print(f"   ⚠️ Model not found: {model_path}")
        print("   Train with: python train_payload_model.py")
    
    # Test 5: Prediction (if model loaded)
    print("\n5️⃣ Testing prediction...")
    if engine.is_loaded:
        try:
            result = engine.predict(features)
            print(f"   ✅ Prediction successful")
            print(f"   Label: {result['label']}")
            print(f"   Confidence: {result['confidence']:.4f}")
            print(f"   Is attack: {result['is_attack']}")
            print(f"   Reason: {result['decision_reason']}")
        except Exception as e:
            print(f"   ❌ Prediction failed: {e}")
    else:
        print("   ⏭️ Skipped (model not loaded)")
    
    # Test 6: Config settings
    print("\n6️⃣ Checking config settings...")
    try:
        import config
        threshold = getattr(config, 'PAYLOAD_INSPECTION_THRESHOLD', 'NOT SET')
        enabled = getattr(config, 'ENABLE_PAYLOAD_INSPECTION', 'NOT SET')
        min_conf = getattr(config, 'PAYLOAD_MIN_CONFIDENCE', 'NOT SET')
        
        print(f"   PAYLOAD_INSPECTION_THRESHOLD: {threshold}")
        print(f"   ENABLE_PAYLOAD_INSPECTION: {enabled}")
        print(f"   PAYLOAD_MIN_CONFIDENCE: {min_conf}")
        print("   ✅ Config settings OK")
    except Exception as e:
        print(f"   ❌ Config check failed: {e}")
    
    print("\n" + "=" * 60)
    print("✅ PAYLOAD SYSTEM TEST COMPLETE")
    print("=" * 60)
    
    return True


def test_training_data():
    """Check if training data exists."""
    print("\n📂 Checking training data...")
    
    import config
    data_path = getattr(config, 'PAYLOAD_TRAINING_DATA', 'data/Payload_data_CICIDS2017.csv')
    
    if os.path.exists(data_path):
        print(f"   ✅ Training data found: {data_path}")
        
        # Check file size
        size_mb = os.path.getsize(data_path) / (1024 * 1024)
        print(f"   Size: {size_mb:.1f} MB")
        
        # Quick peek at data
        try:
            import pandas as pd
            df = pd.read_csv(data_path, nrows=5, encoding='latin-1')
            print(f"   Columns: {len(df.columns)}")
            print(f"   Sample labels: {df['label'].tolist() if 'label' in df.columns else 'N/A'}")
        except Exception as e:
            print(f"   ⚠️ Could not read data: {e}")
    else:
        print(f"   ❌ Training data not found: {data_path}")
        print("   Copy your payload CSV to the data folder")


if __name__ == '__main__':
    test_payload_engine()
    test_training_data()
    
    print("\n" + "-" * 60)
    print("NEXT STEPS:")
    print("-" * 60)
    print("1. Train the payload model:")
    print("   python train_payload_model.py")
    print("")
    print("2. Or with sampling for faster training:")
    print("   python train_payload_model.py --sample 100000")
    print("")
    print("3. Then run the main application:")
    print("   python main.py")
    print("-" * 60)
