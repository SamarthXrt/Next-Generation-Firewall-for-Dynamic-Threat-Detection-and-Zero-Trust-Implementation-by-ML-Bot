"""
Payload-based ML Detection Engine

This module provides deep packet inspection using ML trained on payload bytes.
It's triggered when flow-based detection shows threat level >= PAYLOAD_INSPECTION_THRESHOLD.

Features extracted from packets:
- payload_byte_1 to payload_byte_1500 (first 1500 bytes of payload)
- ttl (Time To Live)
- total_len (Total packet length)
- protocol (TCP/UDP/ICMP)
- t_delta (Time since last packet - optional)

Also includes signature-based detection for:
- SQL Injection
- XSS (Cross-Site Scripting)
- Command Injection
- Malware signatures
- Data exfiltration patterns
"""

import os
import numpy as np
import joblib
from typing import Dict, Optional, Tuple, List
import warnings
warnings.filterwarnings("ignore")

# Try to import scapy for packet parsing
try:
    import scapy.all as scapy
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# Try to import signature detector
try:
    from signature_detector import (
        get_signature_detector, 
        detect_packet_signatures,
        SignatureMatch
    )
    SIGNATURE_DETECTOR_AVAILABLE = True
except ImportError:
    SIGNATURE_DETECTOR_AVAILABLE = False


class PayloadEngine:
    """ML engine for payload-based attack detection."""
    
    # Number of payload bytes to extract (must match training data)
    PAYLOAD_BYTES = 1500
    
    # Protocol mapping
    PROTOCOL_MAP = {
        'tcp': 6,
        'udp': 17,
        'icmp': 1,
        6: 6,
        17: 17,
        1: 1
    }
    
    def __init__(self, model_path: str = None):
        """
        Initialize the payload engine.
        
        Args:
            model_path: Path to the trained payload model file
        """
        if model_path is None:
            # Default path
            import config
            model_path = os.path.join(config.DATA_DIR, "payload_model.pkl")
        
        self.model_path = model_path
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.feature_columns = None
        self.is_loaded = False
        self.last_packet_time = {}  # Track last packet time per flow for t_delta
        
    def load_model(self) -> bool:
        """
        Load the trained payload model from disk.
        
        Returns:
            True if successful, False otherwise
        """
        try:
            if not os.path.exists(self.model_path):
                print(f"[PayloadEngine] Model file not found: {self.model_path}")
                return False
            
            bundle = joblib.load(self.model_path)
            
            if not isinstance(bundle, dict):
                print("[PayloadEngine] Invalid model format")
                return False
            
            required_keys = ['model', 'scaler', 'label_encoder']
            if not all(k in bundle for k in required_keys):
                missing = [k for k in required_keys if k not in bundle]
                print(f"[PayloadEngine] Missing model components: {missing}")
                return False
            
            self.model = bundle['model']
            self.scaler = bundle['scaler']
            self.label_encoder = bundle['label_encoder']
            self.feature_columns = bundle.get('feature_columns', None)
            self.is_loaded = True
            
            print(f"[PayloadEngine] Model loaded successfully")
            print(f"[PayloadEngine] Attack types: {list(self.label_encoder.classes_)}")
            
            return True
            
        except Exception as e:
            print(f"[PayloadEngine] Error loading model: {e}")
            self.is_loaded = False
            return False
    
    def extract_payload_from_packet(self, packet) -> Optional[np.ndarray]:
        """
        Extract payload bytes and metadata from a scapy packet.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            Feature array (1, num_features) or None if extraction fails
        """
        if not SCAPY_AVAILABLE:
            print("[PayloadEngine] Scapy not available")
            return None
        
        try:
            # Must have IP layer
            if scapy.IP not in packet:
                return None
            
            ip_layer = packet[scapy.IP]
            
            # Extract metadata
            ttl = int(ip_layer.ttl)
            total_len = int(ip_layer.len)
            protocol = int(ip_layer.proto)
            
            # Extract payload bytes
            payload_bytes = self._extract_payload_bytes(packet)
            
            # Calculate t_delta (time since last packet from same source)
            src_ip = ip_layer.src
            current_time = float(packet.time) if hasattr(packet, 'time') else 0.0
            t_delta = 0.0
            if src_ip in self.last_packet_time:
                t_delta = current_time - self.last_packet_time[src_ip]
            self.last_packet_time[src_ip] = current_time
            
            # Build feature array
            # Order: payload_byte_1...payload_byte_1500, ttl, total_len, protocol, t_delta
            features = np.zeros(self.PAYLOAD_BYTES + 4, dtype=np.float32)
            
            # Fill payload bytes
            for i, byte_val in enumerate(payload_bytes[:self.PAYLOAD_BYTES]):
                features[i] = float(byte_val)
            
            # Fill metadata
            features[self.PAYLOAD_BYTES] = float(ttl)
            features[self.PAYLOAD_BYTES + 1] = float(total_len)
            features[self.PAYLOAD_BYTES + 2] = float(protocol)
            features[self.PAYLOAD_BYTES + 3] = float(t_delta)
            
            return features.reshape(1, -1)
            
        except Exception as e:
            print(f"[PayloadEngine] Error extracting payload: {e}")
            return None
    
    def _extract_payload_bytes(self, packet) -> List[int]:
        """
        Extract raw payload bytes from packet.
        
        Args:
            packet: Scapy packet
            
        Returns:
            List of byte values (0-255)
        """
        payload_bytes = []
        
        try:
            # Get the payload after transport layer
            if scapy.TCP in packet:
                payload = bytes(packet[scapy.TCP].payload)
            elif scapy.UDP in packet:
                payload = bytes(packet[scapy.UDP].payload)
            elif scapy.ICMP in packet:
                payload = bytes(packet[scapy.ICMP].payload)
            elif scapy.Raw in packet:
                payload = bytes(packet[scapy.Raw].load)
            else:
                # Fallback: get everything after IP header
                payload = bytes(packet[scapy.IP].payload)
            
            # Convert to list of integers
            payload_bytes = list(payload)
            
        except Exception:
            payload_bytes = []
        
        # Pad to PAYLOAD_BYTES length
        while len(payload_bytes) < self.PAYLOAD_BYTES:
            payload_bytes.append(0)
        
        return payload_bytes[:self.PAYLOAD_BYTES]
    
    def extract_features_from_raw(self, payload_bytes: bytes, ttl: int, 
                                   total_len: int, protocol: int,
                                   t_delta: float = 0.0) -> np.ndarray:
        """
        Extract features from raw data (for testing or non-scapy usage).
        
        Args:
            payload_bytes: Raw payload bytes
            ttl: Time to live
            total_len: Total packet length
            protocol: Protocol number (6=TCP, 17=UDP, 1=ICMP)
            t_delta: Time since last packet
            
        Returns:
            Feature array (1, num_features)
        """
        features = np.zeros(self.PAYLOAD_BYTES + 4, dtype=np.float32)
        
        # Fill payload bytes
        byte_list = list(payload_bytes)
        for i, byte_val in enumerate(byte_list[:self.PAYLOAD_BYTES]):
            features[i] = float(byte_val)
        
        # Fill metadata
        features[self.PAYLOAD_BYTES] = float(ttl)
        features[self.PAYLOAD_BYTES + 1] = float(total_len)
        features[self.PAYLOAD_BYTES + 2] = float(protocol)
        features[self.PAYLOAD_BYTES + 3] = float(t_delta)
        
        return features.reshape(1, -1)
    
    def predict(self, features: np.ndarray, min_confidence: float = 0.35) -> Dict:
        """
        Make prediction on payload features.
        
        Args:
            features: Feature array from extract_payload_from_packet or extract_features_from_raw
            min_confidence: Minimum confidence threshold
            
        Returns:
            Dictionary with prediction results
        """
        result = {
            'label': 'UNKNOWN',
            'confidence': 0.0,
            'is_attack': False,
            'is_known': False,
            'probabilities': {},
            'decision_reason': 'Model not loaded'
        }
        
        if not self.is_loaded:
            return result
        
        try:
            # Scale features
            features_scaled = self.scaler.transform(features)
            
            # Get probabilities first
            pred_proba = self.model.predict_proba(features_scaled)[0]
            
            # FIX: Use argmax on probabilities instead of predict index
            # This ensures we get the class with highest probability
            best_idx = int(np.argmax(pred_proba))
            confidence = float(pred_proba[best_idx])
            
            # Get label from the best index
            pred_label = self.label_encoder.inverse_transform([best_idx])[0]
            
            # Build probability distribution
            probabilities = {}
            for i, cls in enumerate(self.label_encoder.classes_):
                probabilities[cls] = float(pred_proba[i])
            
            # Get benign confidence for dual-check
            benign_conf = probabilities.get('BENIGN', 0.0)
            
            # Determine if attack
            is_benign = pred_label.upper() == 'BENIGN'
            is_attack = not is_benign and confidence >= min_confidence
            
            # Build decision reason
            if is_benign:
                reason = f"PAYLOAD: Classified as BENIGN (conf: {confidence:.3f})"
            elif confidence >= min_confidence:
                reason = f"PAYLOAD: Attack detected - {pred_label} (conf: {confidence:.3f})"
            else:
                reason = f"PAYLOAD: Low confidence {pred_label} (conf: {confidence:.3f} < {min_confidence})"
            
            result = {
                'label': pred_label,
                'confidence': confidence,
                'is_attack': is_attack,
                'is_known': True,
                'probabilities': probabilities,
                'decision_reason': reason
            }
            
        except Exception as e:
            result['decision_reason'] = f"Prediction error: {e}"
        
        return result
    
    def predict_packet(self, packet, min_confidence: float = 0.35) -> Dict:
        """
        Convenience method to extract features and predict in one call.
        
        Args:
            packet: Scapy packet object
            min_confidence: Minimum confidence threshold
            
        Returns:
            Prediction result dictionary
        """
        features = self.extract_payload_from_packet(packet)
        if features is None:
            return {
                'label': 'UNKNOWN',
                'confidence': 0.0,
                'is_attack': False,
                'is_known': False,
                'probabilities': {},
                'decision_reason': 'Failed to extract payload features'
            }
        
        return self.predict(features, min_confidence)
    
    def get_model_info(self) -> Dict:
        """Get information about the loaded model."""
        if not self.is_loaded:
            return {'loaded': False}
        
        return {
            'loaded': True,
            'model_path': self.model_path,
            'attack_types': list(self.label_encoder.classes_),
            'num_features': self.PAYLOAD_BYTES + 4,
            'payload_bytes': self.PAYLOAD_BYTES
        }


# Singleton instance for easy access
_payload_engine = None

def get_payload_engine() -> PayloadEngine:
    """Get or create the singleton PayloadEngine instance."""
    global _payload_engine
    if _payload_engine is None:
        _payload_engine = PayloadEngine()
    return _payload_engine

def load_payload_model() -> bool:
    """Load the payload model (convenience function)."""
    engine = get_payload_engine()
    return engine.load_model()

def inspect_packet_payload(packet, min_confidence: float = 0.35) -> Dict:
    """
    Inspect a packet's payload for attacks using both ML and signature detection.
    
    This function combines:
    1. ML-based payload analysis (1504 features)
    2. Signature-based detection (SQL injection, XSS, command injection, etc.)
    
    Args:
        packet: Scapy packet object
        min_confidence: Minimum confidence threshold
        
    Returns:
        Prediction result dictionary with combined results
    """
    result = {
        'label': 'UNKNOWN',
        'confidence': 0.0,
        'is_attack': False,
        'is_known': False,
        'probabilities': {},
        'decision_reason': '',
        'signature_matches': [],
        'is_encrypted': False
    }
    
    # Step 1: Check if payload is encrypted
    if SCAPY_AVAILABLE and SIGNATURE_DETECTOR_AVAILABLE:
        try:
            detector = get_signature_detector()
            
            # Extract payload
            if scapy.TCP in packet:
                payload = bytes(packet[scapy.TCP].payload)
            elif scapy.UDP in packet:
                payload = bytes(packet[scapy.UDP].payload)
            elif scapy.Raw in packet:
                payload = bytes(packet[scapy.Raw].load)
            else:
                payload = b''
            
            if payload:
                is_encrypted, enc_reason = detector.is_encrypted(payload)
                result['is_encrypted'] = is_encrypted
                
                if is_encrypted:
                    result['decision_reason'] = f"Encrypted payload ({enc_reason}) - signature detection limited"
        except Exception:
            pass
    
    # Step 2: Signature-based detection (works on unencrypted payloads)
    signature_attacks = []
    if SIGNATURE_DETECTOR_AVAILABLE:
        try:
            matches = detect_packet_signatures(packet)
            if matches:
                signature_attacks = matches
                result['signature_matches'] = [
                    {
                        'type': m.attack_type.value,
                        'pattern': m.pattern_name,
                        'confidence': m.confidence,
                        'severity': m.severity
                    }
                    for m in matches
                ]
                
                # Get highest severity match
                best_match = max(matches, key=lambda m: (m.severity, m.confidence))
                
                # If signature detection found something with high confidence
                if best_match.confidence >= 0.8:
                    result['label'] = best_match.attack_type.value
                    result['confidence'] = best_match.confidence
                    result['is_attack'] = True
                    result['is_known'] = True
                    result['decision_reason'] = (
                        f"SIGNATURE: {best_match.attack_type.value} detected - "
                        f"{best_match.pattern_name} (conf: {best_match.confidence:.2f}, "
                        f"severity: {best_match.severity}/10)"
                    )
                    return result
        except Exception as e:
            pass
    
    # Step 3: ML-based payload analysis
    engine = get_payload_engine()
    if not engine.is_loaded:
        engine.load_model()
    
    if engine.is_loaded:
        ml_result = engine.predict_packet(packet, min_confidence)
        
        # Combine results
        if ml_result.get('is_attack', False):
            result['label'] = ml_result['label']
            result['confidence'] = ml_result['confidence']
            result['is_attack'] = True
            result['is_known'] = ml_result.get('is_known', True)
            result['probabilities'] = ml_result.get('probabilities', {})
            result['decision_reason'] = ml_result.get('decision_reason', '')
        elif signature_attacks:
            # ML didn't detect but signatures did (lower confidence)
            best_match = max(signature_attacks, key=lambda m: (m.severity, m.confidence))
            result['label'] = best_match.attack_type.value
            result['confidence'] = best_match.confidence * 0.8  # Reduce confidence
            result['is_attack'] = best_match.confidence >= 0.6
            result['is_known'] = True
            result['decision_reason'] = (
                f"SIGNATURE (ML negative): {best_match.attack_type.value} - "
                f"{best_match.pattern_name}"
            )
        else:
            # Neither detected attack
            result['label'] = ml_result.get('label', 'BENIGN')
            result['confidence'] = ml_result.get('confidence', 0.0)
            result['is_attack'] = False
            result['probabilities'] = ml_result.get('probabilities', {})
            result['decision_reason'] = ml_result.get('decision_reason', 'No attack detected')
    elif signature_attacks:
        # No ML model but signatures detected
        best_match = max(signature_attacks, key=lambda m: (m.severity, m.confidence))
        result['label'] = best_match.attack_type.value
        result['confidence'] = best_match.confidence
        result['is_attack'] = best_match.confidence >= 0.6
        result['is_known'] = True
        result['decision_reason'] = f"SIGNATURE: {best_match.attack_type.value} - {best_match.pattern_name}"
    else:
        result['decision_reason'] = 'No ML model loaded and no signatures detected'
    
    return result
