"""
Centralized ML Engine for Firewall IDS
Handles all ML operations: training, inference, model management
"""

import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, precision_recall_fscore_support
from imblearn.over_sampling import SMOTE
from typing import Dict, Tuple, Optional, List
import warnings
warnings.filterwarnings('ignore')


class MLEngine:
    """
    Centralized ML engine for training and inference.
    
    Features:
    1️⃣ Dual Confidence Check - Verifies benign confidence is low before attack classification
    2️⃣ Dynamic Anomaly Thresholds - Different thresholds for benign vs attack predictions
    3️⃣ SUSPICIOUS Classification - Borderline cases flagged for manual review
    4️⃣ Score Fusion - Weighted combination of supervised + anomaly scores
    5️⃣ Explainability Logging - Full reasoning for every prediction
    6️⃣ Attack-Type Confidence Rules - Strong validation before declaring attack
    7️⃣ Flow-based Decision Integration - Historical flow context for better detection
    """
    
    def __init__(self, model_path: str = None):
        """Initialize ML Engine with correct path handling."""
        # Use provided path or construct default path
        if model_path is None:
            # Get project root (2 levels up from src/)
            project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            model_path = os.path.join(project_root, "data", "firewall_model_pretrained.pkl")
        
        self.model_path = model_path
        self.models = None
        self.feature_columns = [
            'flow_duration', 'tot_fwd_pkts', 'tot_bwd_pkts', 'totlen_fwd_pkts', 'totlen_bwd_pkts',
            'fwd_pkts_per_s', 'bwd_pkts_per_s', 'avg_fwd_pkt_size', 'avg_bwd_pkt_size',
            'fwd_iat_mean', 'fwd_iat_std', 'bwd_iat_mean', 'bwd_iat_std',
            'syn_count', 'synack_count', 'rst_count', 'fin_count'
        ]
        
        # 7️⃣ Flow History for context-aware detection
        self.flow_history = {}  # {src_ip: [recent_predictions]}
        self.max_history_per_ip = 10  # Keep last 10 predictions per IP
    
    def load_model(self) -> bool:
        """Load trained model from disk."""
        try:
            if not os.path.exists(self.model_path):
                print(f"❌ Model file not found: {self.model_path}")
                return False
            
            bundle = joblib.load(self.model_path)
            
            if not isinstance(bundle, dict):
                print("❌ Invalid model format")
                return False
            
            # Backward compatibility
            if 'supervised_model' in bundle and 'supervised' not in bundle:
                bundle['supervised'] = bundle['supervised_model']
            if 'unsupervised_model' in bundle and 'unsupervised' not in bundle:
                bundle['unsupervised'] = bundle['unsupervised_model']
            
            required = ['scaler', 'supervised', 'unsupervised', 'label_encoder']
            if not all(k in bundle for k in required):
                missing = [k for k in required if k not in bundle]
                print(f"❌ Model missing components: {missing}")
                return False
            
            self.models = bundle
            print(f"✅ Model loaded: {len(bundle['label_encoder'].classes_)} attack types")
            return True
            
        except Exception as e:
            print(f"❌ Error loading model: {e}")
            return False
    
    def train_model(self, data_path: str, use_smote: bool = True, 
                   test_size: float = 0.2) -> Dict:
        """
        Train ML models on dataset.
        
        Args:
            data_path: Path to training CSV file
            use_smote: Whether to use SMOTE for balancing
            test_size: Fraction of data for testing
            
        Returns:
            Dict with training results
        """
        print("="*80)
        print("🤖 TRAINING ML MODELS")
        print("="*80)
        
        try:
            # Load data
            print(f"\n📊 Loading data from {data_path}...")
            df = pd.read_csv(data_path)
            print(f"✅ Loaded {len(df):,} samples")
            
            # Prepare features and labels
            X = df[self.feature_columns].values
            y = df['label'].values
            
            print(f"\n📋 Attack distribution:")
            for label, count in pd.Series(y).value_counts().items():
                print(f"  {label:30s} : {count:>8,}")
            
            # Encode labels
            label_encoder = LabelEncoder()
            y_encoded = label_encoder.fit_transform(y)
            
            # Split data
            print(f"\n✂️  Splitting data ({int((1-test_size)*100)}% train, {int(test_size*100)}% test)...")
            X_train, X_test, y_train, y_test = train_test_split(
                X, y_encoded, test_size=test_size, random_state=42, stratify=y_encoded
            )
            print(f"✅ Train: {len(X_train):,} | Test: {len(X_test):,}")
            
            # Apply SMOTE if requested
            if use_smote:
                X_train, y_train = self._apply_smote(X_train, y_train, label_encoder)
            
            # Scale features
            print("\n📏 Scaling features...")
            scaler = StandardScaler()
            X_train_scaled = scaler.fit_transform(X_train)
            X_test_scaled = scaler.transform(X_test)
            
            # Train supervised model
            print("\n🌲 Training Random Forest (supervised)...")
            supervised_model = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                min_samples_split=10,
                min_samples_leaf=4,
                random_state=42,
                n_jobs=-1,
                verbose=0
            )
            supervised_model.fit(X_train_scaled, y_train)
            print("✅ Supervised model trained")
            
            # Train unsupervised model
            print("\n🌳 Training Isolation Forest (unsupervised)...")
            benign_mask = y_train == label_encoder.transform(['BENIGN'])[0]
            X_benign = X_train_scaled[benign_mask]
            
            unsupervised_model = IsolationForest(
                n_estimators=100,
                contamination=0.1,
                random_state=42,
                n_jobs=-1,
                verbose=0
            )
            unsupervised_model.fit(X_benign)
            print("✅ Unsupervised model trained")
            
            # Evaluate
            print("\n📊 Evaluating model...")
            y_pred = supervised_model.predict(X_test_scaled)
            accuracy = accuracy_score(y_test, y_pred)
            precision, recall, f1, _ = precision_recall_fscore_support(
                y_test, y_pred, average='weighted', zero_division=0
            )
            
            print(f"\n✅ Model Performance:")
            print(f"   Accuracy:  {accuracy:.4f} ({accuracy*100:.2f}%)")
            print(f"   Precision: {precision:.4f}")
            print(f"   Recall:    {recall:.4f}")
            print(f"   F1-Score:  {f1:.4f}")
            
            # Save model
            print(f"\n💾 Saving model to {self.model_path}...")
            model_bundle = {
                'supervised': supervised_model,
                'unsupervised': unsupervised_model,
                'scaler': scaler,
                'label_encoder': label_encoder,
                'feature_columns': self.feature_columns,
                'attack_types': list(label_encoder.classes_),
                'num_attacks': len(label_encoder.classes_),
                'accuracy': accuracy,
                'precision': precision,
                'recall': recall,
                'f1_score': f1,
                'training_samples': len(X_train)
            }
            
            joblib.dump(model_bundle, self.model_path)
            self.models = model_bundle
            print("✅ Model saved successfully")
            
            print("\n" + "="*80)
            print("🎉 TRAINING COMPLETE!")
            print("="*80)
            
            return {
                'success': True,
                'accuracy': accuracy,
                'precision': precision,
                'recall': recall,
                'f1_score': f1,
                'attack_types': len(label_encoder.classes_),
                'training_samples': len(X_train),
                'test_samples': len(X_test)
            }
            
        except Exception as e:
            print(f"\n❌ Training failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def _apply_smote(self, X_train, y_train, label_encoder) -> Tuple[np.ndarray, np.ndarray]:
        """Apply SMOTE to balance rare classes."""
        print("\n⚖️  Applying SMOTE for class balancing...")
        
        unique, counts = np.unique(y_train, return_counts=True)
        class_counts = dict(zip(unique, counts))
        
        max_count = max(counts)
        min_samples = min(1000, max_count // 10)
        
        sampling_strategy = {}
        for class_id, count in class_counts.items():
            if count < min_samples:
                sampling_strategy[class_id] = min_samples
                class_name = label_encoder.inverse_transform([class_id])[0]
                print(f"   {class_name:30s} : {count:>6,} → {min_samples:>6,}")
        
        if sampling_strategy:
            smote = SMOTE(sampling_strategy=sampling_strategy, random_state=42, k_neighbors=3)
            X_balanced, y_balanced = smote.fit_resample(X_train, y_train)
            print(f"✅ Balanced: {len(X_train):,} → {len(X_balanced):,} samples")
            return X_balanced, y_balanced
        else:
            print("ℹ️  No balancing needed")
            return X_train, y_train
    
    def predict(self, features: np.ndarray, min_confidence: float = 0.35,
                anomaly_threshold: float = -0.40, use_enhanced_logic: bool = True) -> Dict:
        """
        Make prediction on features.
        
        Args:
            features: Feature array (1, 17)
            min_confidence: Minimum confidence for supervised prediction
            anomaly_threshold: Threshold for anomaly detection
            
        Returns:
            Dict with prediction results
        """
        if self.models is None:
            return {
                'label': 'ERROR',
                'confidence': 0.0,
                'anomaly_score': 0.0,
                'is_attack': False,
                'error': 'Model not loaded'
            }
        
        try:
            # Scale features
            scaled = self.models['scaler'].transform(features)
            
            # Supervised prediction
            supervised_pred = self.models['supervised'].predict(scaled)
            predicted_label = self.models['label_encoder'].inverse_transform(supervised_pred)[0]
            
            # Get full probability distribution
            confidence = 0.5
            benign_confidence = 0.0
            attack_confidence = 0.0
            proba_dict = {}
            
            if hasattr(self.models['supervised'], 'predict_proba'):
                proba = self.models['supervised'].predict_proba(scaled)[0]
                confidence = float(np.max(proba))
                
                # Get benign confidence (1️⃣ Dual Confidence Check)
                classes = self.models['label_encoder'].classes_
                for i, class_name in enumerate(classes):
                    proba_dict[class_name] = float(proba[i])
                    if class_name == 'BENIGN':
                        benign_confidence = float(proba[i])
                    else:
                        attack_confidence = max(attack_confidence, float(proba[i]))
            
            # Anomaly detection
            anomaly_score = float(self.models['unsupervised'].decision_function(scaled)[0])
            
            # 2️⃣ Dynamic Anomaly Thresholds
            if predicted_label == "BENIGN":
                # More sensitive for benign predictions (catch stealthy attacks)
                dynamic_threshold = anomaly_threshold * 0.7  # e.g., -0.40 * 0.7 = -0.28
            else:
                # Use standard threshold for attack predictions
                dynamic_threshold = anomaly_threshold
            
            is_anomalous = anomaly_score < dynamic_threshold
            
            # 5️⃣ Score Fusion (weighted combination)
            if use_enhanced_logic:
                # Normalize anomaly score to 0-1 range (more negative = higher score)
                normalized_anomaly = max(0, min(1, (-anomaly_score) / 0.5))
                
                # Weighted fusion score
                W1 = 0.7  # Weight for supervised confidence
                W2 = 0.3  # Weight for anomaly detection
                fusion_score = W1 * attack_confidence + W2 * normalized_anomaly
                
                # 6️⃣ Attack-Type Confidence Rules
                # Attack only if: predicted attack AND benign confidence is low
                strong_attack_signal = (
                    predicted_label != "BENIGN" and 
                    confidence >= min_confidence and
                    benign_confidence < 0.6  # Benign must be low confidence
                )
                
                # 3️⃣ Safety / Uncertainty Zone ("SUSPICIOUS")
                is_suspicious = (
                    (0.3 <= confidence < min_confidence and predicted_label != "BENIGN") or
                    (-0.30 < anomaly_score < -0.15) or
                    (0.4 < benign_confidence < 0.7 and attack_confidence > 0.2)
                )
                
                # Enhanced decision logic
                if strong_attack_signal:
                    final_label = predicted_label
                    is_attack = True
                    decision_reason = "Strong attack signal (high confidence, low benign)"
                elif is_anomalous:
                    final_label = "UNKNOWN"
                    is_attack = True
                    decision_reason = f"Anomalous behavior (score: {anomaly_score:.3f})"
                elif is_suspicious:
                    final_label = "SUSPICIOUS"
                    is_attack = False  # Don't block, but flag for review
                    decision_reason = "Borderline case - requires manual review"
                elif fusion_score > 0.5:
                    final_label = "UNKNOWN"
                    is_attack = True
                    decision_reason = f"High fusion score ({fusion_score:.3f})"
                else:
                    final_label = "BENIGN"
                    is_attack = False
                    decision_reason = "Normal traffic pattern"
            else:
                # Original simple logic
                if predicted_label != "BENIGN" and confidence >= min_confidence:
                    final_label = predicted_label
                    is_attack = True
                    decision_reason = "Supervised detection"
                elif is_anomalous:
                    final_label = "UNKNOWN"
                    is_attack = True
                    decision_reason = "Anomaly detection"
                else:
                    final_label = "BENIGN"
                    is_attack = False
                    decision_reason = "Normal traffic"
            
            # 5️⃣ Explainability Logging
            return {
                'label': final_label,
                'supervised_label': predicted_label,
                'confidence': confidence,
                'benign_confidence': benign_confidence,
                'attack_confidence': attack_confidence,
                'anomaly_score': anomaly_score,
                'fusion_score': fusion_score if use_enhanced_logic else 0.0,
                'is_attack': is_attack,
                'is_known': final_label != "UNKNOWN" and final_label != "SUSPICIOUS" and is_attack,
                'is_suspicious': final_label == "SUSPICIOUS",
                'decision_reason': decision_reason,
                'probability_distribution': proba_dict
            }
            
        except Exception as e:
            return {
                'label': 'ERROR',
                'confidence': 0.0,
                'anomaly_score': 0.0,
                'is_attack': False,
                'error': str(e)
            }
    
    def get_model_info(self) -> Dict:
        """Get information about loaded model."""
        if self.models is None:
            return {'loaded': False}
        
        return {
            'loaded': True,
            'attack_types': self.models.get('attack_types', []),
            'num_attacks': self.models.get('num_attacks', 0),
            'accuracy': self.models.get('accuracy', 0.0),
            'precision': self.models.get('precision', 0.0),
            'recall': self.models.get('recall', 0.0),
            'f1_score': self.models.get('f1_score', 0.0),
            'training_samples': self.models.get('training_samples', 0),
            'features': len(self.feature_columns)
        }
    
    # =========================================================================
    # 7️⃣ FLOW-BASED DECISION INTEGRATION
    # =========================================================================
    
    def predict_with_flow_context(self, features: np.ndarray, src_ip: str,
                                   min_confidence: float = 0.35,
                                   anomaly_threshold: float = -0.40) -> Dict:
        """
        Make prediction with flow history context.
        
        Considers historical behavior of the source IP to detect:
        - Slow/low-rate attacks that look benign individually
        - Repeated suspicious behavior patterns
        - Escalating attack patterns
        
        Args:
            features: Feature array (1, 17)
            src_ip: Source IP address for flow tracking
            min_confidence: Minimum confidence threshold
            anomaly_threshold: Anomaly detection threshold
            
        Returns:
            Dict with prediction results including flow context
        """
        # Get base prediction
        result = self.predict(features, min_confidence, anomaly_threshold)
        
        # Initialize flow history for this IP if needed
        if src_ip not in self.flow_history:
            self.flow_history[src_ip] = []
        
        # Add current prediction to history
        history_entry = {
            'label': result['label'],
            'confidence': result['confidence'],
            'anomaly_score': result['anomaly_score'],
            'is_attack': result['is_attack']
        }
        self.flow_history[src_ip].append(history_entry)
        
        # Keep only recent history
        if len(self.flow_history[src_ip]) > self.max_history_per_ip:
            self.flow_history[src_ip] = self.flow_history[src_ip][-self.max_history_per_ip:]
        
        # Analyze flow history
        history = self.flow_history[src_ip]
        flow_context = self._analyze_flow_history(history)
        
        # Enhance decision based on flow context
        enhanced_result = result.copy()
        enhanced_result['flow_context'] = flow_context
        
        # Override decision if flow history indicates attack pattern
        if not result['is_attack'] and flow_context['is_suspicious_pattern']:
            enhanced_result['label'] = 'SUSPICIOUS'
            enhanced_result['is_suspicious'] = True
            enhanced_result['decision_reason'] = (
                f"Flow history suspicious: {flow_context['reason']}"
            )
        
        # Escalate to attack if repeated suspicious/attack behavior
        if flow_context['attack_ratio'] > 0.5 and len(history) >= 3:
            if result['label'] in ['BENIGN', 'SUSPICIOUS']:
                enhanced_result['label'] = 'UNKNOWN'
                enhanced_result['is_attack'] = True
                enhanced_result['decision_reason'] = (
                    f"Repeated attack pattern from {src_ip} "
                    f"({flow_context['attack_count']}/{len(history)} attacks)"
                )
        
        return enhanced_result
    
    def _analyze_flow_history(self, history: List[Dict]) -> Dict:
        """Analyze flow history for patterns."""
        if not history:
            return {
                'is_suspicious_pattern': False,
                'attack_ratio': 0.0,
                'attack_count': 0,
                'suspicious_count': 0,
                'avg_anomaly_score': 0.0,
                'reason': 'No history'
            }
        
        attack_count = sum(1 for h in history if h['is_attack'])
        suspicious_count = sum(1 for h in history if h['label'] == 'SUSPICIOUS')
        avg_anomaly = np.mean([h['anomaly_score'] for h in history])
        attack_ratio = attack_count / len(history)
        
        # Detect suspicious patterns
        is_suspicious = False
        reason = ""
        
        # Pattern 1: Multiple attacks from same IP
        if attack_count >= 2:
            is_suspicious = True
            reason = f"Multiple attacks detected ({attack_count})"
        
        # Pattern 2: Consistently negative anomaly scores
        elif avg_anomaly < -0.15 and len(history) >= 3:
            is_suspicious = True
            reason = f"Consistently anomalous (avg: {avg_anomaly:.3f})"
        
        # Pattern 3: Mix of suspicious and attacks
        elif suspicious_count >= 2 and attack_count >= 1:
            is_suspicious = True
            reason = f"Suspicious pattern ({suspicious_count} suspicious, {attack_count} attacks)"
        
        # Pattern 4: Escalating behavior (recent predictions worse)
        elif len(history) >= 3:
            recent = history[-3:]
            recent_attacks = sum(1 for h in recent if h['is_attack'] or h['label'] == 'SUSPICIOUS')
            if recent_attacks >= 2:
                is_suspicious = True
                reason = "Escalating suspicious behavior"
        
        return {
            'is_suspicious_pattern': is_suspicious,
            'attack_ratio': attack_ratio,
            'attack_count': attack_count,
            'suspicious_count': suspicious_count,
            'avg_anomaly_score': float(avg_anomaly),
            'reason': reason
        }
    
    def clear_flow_history(self, src_ip: str = None):
        """Clear flow history for an IP or all IPs."""
        if src_ip:
            if src_ip in self.flow_history:
                del self.flow_history[src_ip]
        else:
            self.flow_history.clear()
    
    def get_flow_stats(self, src_ip: str) -> Dict:
        """Get flow statistics for an IP."""
        if src_ip not in self.flow_history:
            return {'exists': False}
        
        history = self.flow_history[src_ip]
        return {
            'exists': True,
            'total_flows': len(history),
            **self._analyze_flow_history(history)
        }


# Convenience functions for backward compatibility
def load_model(model_path: str = "firewall_model_pretrained.pkl") -> Optional[MLEngine]:
    """Load model and return MLEngine instance."""
    engine = MLEngine(model_path)
    if engine.load_model():
        return engine
    return None


def train_model(data_path: str, model_path: str = "firewall_model_pretrained.pkl",
                use_smote: bool = True) -> Dict:
    """Train model and save to disk."""
    engine = MLEngine(model_path)
    return engine.train_model(data_path, use_smote=use_smote)
