"""
Check what the model file ACTUALLY contains
"""
import joblib

model = joblib.load('firewall_model_pretrained.pkl')

print("="*70)
print("MODEL FILE CONTENTS")
print("="*70)

print("\nKeys in model bundle:")
for key in model.keys():
    print(f"  - {key}")

print("\n" + "="*70)
print("FEATURE COLUMNS IN MODEL")
print("="*70)

if 'feature_columns' in model:
    features = model['feature_columns']
    print(f"\nModel has {len(features)} features:")
    for i, feat in enumerate(features, 1):
        print(f"  {i:2d}. {feat}")
else:
    print("\n❌ No 'feature_columns' key in model!")

print("\n" + "="*70)
print("SCALER INFO")
print("="*70)

if 'scaler' in model:
    scaler = model['scaler']
    print(f"\nScaler type: {type(scaler).__name__}")
    if hasattr(scaler, 'n_features_in_'):
        print(f"Scaler expects: {scaler.n_features_in_} features")
    if hasattr(scaler, 'feature_names_in_'):
        print(f"Feature names: {list(scaler.feature_names_in_)}")

print("\n" + "="*70)
print("SUPERVISED MODEL INFO")
print("="*70)

sup_key = 'supervised' if 'supervised' in model else 'supervised_model'
if sup_key in model:
    sup = model[sup_key]
    print(f"\nModel type: {type(sup).__name__}")
    if hasattr(sup, 'n_features_in_'):
        print(f"Model expects: {sup.n_features_in_} features")
    if hasattr(sup, 'feature_names_in_'):
        print(f"Feature names: {list(sup.feature_names_in_)}")

print("\n" + "="*70)
