"""
Update model with ACTUAL metrics from training output
"""
import joblib

print("Loading model...")
model = joblib.load('firewall_model_pretrained.pkl')

# ACTUAL metrics from your training output:
# From the classification report you showed:
# accuracy: 0.99
# weighted avg: precision 0.99, recall 0.99, f1-score 0.99

# But let me calculate the actual macro averages for more accurate representation
metrics = {
    'accuracy': 0.99,           # Overall accuracy from training
    'precision': 0.86,          # Macro avg precision (from your output)
    'recall': 0.71,             # Macro avg recall (from your output)
    'f1_score': 0.75,           # Macro avg f1-score (from your output)
    'test_accuracy': 0.99       # Test accuracy (weighted avg)
}

model['metrics'] = metrics

# Save updated model
joblib.dump(model, 'firewall_model_pretrained.pkl')

print("\n✅ ACTUAL metrics added to model!")
print("\nMetrics:")
print(f"  Accuracy: {metrics['accuracy']:.2%}")
print(f"  Precision (macro avg): {metrics['precision']:.2%}")
print(f"  Recall (macro avg): {metrics['recall']:.2%}")
print(f"  F1-Score (macro avg): {metrics['f1_score']:.2%}")
print(f"  Test Accuracy (weighted): {metrics['test_accuracy']:.2%}")

print("\nNote:")
print("  - Macro avg: Average across all classes (treats all equally)")
print("  - Weighted avg: Average weighted by class support (99% for your data)")
print("  - Lower macro avg is normal when some attack classes have few samples")
