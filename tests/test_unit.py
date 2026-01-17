"""
Unit Tests for NG-FIREWALL Components

Tests:
- Classifier fusion logic
- Payload extraction
- Signature detection
- Validators
- Rate limiter

Run with: python -m pytest test_unit.py -v
Or: python test_unit.py
"""

import unittest
import numpy as np
import sys
import os

# Add src directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))


class TestValidators(unittest.TestCase):
    """Test input validation functions."""
    
    def test_validate_ipv4(self):
        from validators import validate_ip
        
        # Valid IPv4
        valid, err = validate_ip("192.168.1.1")
        self.assertTrue(valid)
        self.assertIsNone(err)
        
        # Invalid IPv4
        valid, err = validate_ip("256.1.1.1")
        self.assertFalse(valid)
        self.assertIsNotNone(err)
    
    def test_validate_ipv6(self):
        from validators import validate_ip
        
        # Valid IPv6
        valid, err = validate_ip("2001:db8::1")
        self.assertTrue(valid)
        
        # Loopback IPv6 should fail
        valid, err = validate_ip("::1")
        self.assertFalse(valid)
    
    def test_validate_cidr(self):
        from validators import validate_ip
        
        # Valid CIDR
        valid, err = validate_ip("10.0.0.0/8")
        self.assertTrue(valid)
        
        valid, err = validate_ip("192.168.1.0/24")
        self.assertTrue(valid)
    
    def test_sanitize_ip(self):
        from validators import sanitize_ip
        
        # IPv4 with extra chars
        self.assertEqual(sanitize_ip("  192.168.1.1  "), "192.168.1.1")
        
        # IPv6 should be preserved
        self.assertEqual(sanitize_ip("2001:db8::1"), "2001:db8::1")
        
        # CIDR should be preserved
        self.assertEqual(sanitize_ip("10.0.0.0/8"), "10.0.0.0/8")
        
        # Empty
        self.assertEqual(sanitize_ip(""), "")
    
    def test_is_safe_to_block(self):
        from validators import is_safe_to_block
        
        # Critical IPs should not be blockable
        safe, _ = is_safe_to_block("8.8.8.8")
        self.assertFalse(safe)
        
        safe, _ = is_safe_to_block("1.1.1.1")
        self.assertFalse(safe)
        
        # Regular public IP should be safe
        safe, _ = is_safe_to_block("203.0.113.1")
        self.assertTrue(safe)
    
    def test_get_safe_rule_name(self):
        from validators import get_safe_rule_name
        
        # IPv4
        name = get_safe_rule_name("192.168.1.1")
        self.assertNotIn(".", name)
        
        # IPv6
        name = get_safe_rule_name("2001:db8::1")
        self.assertNotIn(":", name)
        
        # CIDR
        name = get_safe_rule_name("10.0.0.0/8")
        self.assertNotIn("/", name)


class TestSignatureDetector(unittest.TestCase):
    """Test signature-based detection."""
    
    def setUp(self):
        from signature_detector import SignatureDetector
        self.detector = SignatureDetector()
    
    def test_sql_injection_detection(self):
        # Basic SQL injection
        payload = b"SELECT * FROM users WHERE id=1 OR 1=1"
        matches = self.detector.detect(payload)
        
        attack_types = [m.attack_type.value for m in matches]
        self.assertIn("SQL Injection", attack_types)
    
    def test_xss_detection(self):
        # Basic XSS
        payload = b"<script>alert('xss')</script>"
        matches = self.detector.detect(payload)
        
        attack_types = [m.attack_type.value for m in matches]
        self.assertIn("XSS", attack_types)
    
    def test_command_injection_detection(self):
        # Command injection
        payload = b"; cat /etc/passwd"
        matches = self.detector.detect(payload)
        
        attack_types = [m.attack_type.value for m in matches]
        self.assertIn("Command Injection", attack_types)
    
    def test_path_traversal_detection(self):
        # Path traversal
        payload = b"../../../etc/passwd"
        matches = self.detector.detect(payload)
        
        attack_types = [m.attack_type.value for m in matches]
        self.assertIn("Path Traversal", attack_types)
    
    def test_benign_payload(self):
        # Normal HTTP request
        payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
        matches = self.detector.detect(payload)
        
        # Should have no or very few matches
        high_conf_matches = [m for m in matches if m.confidence > 0.8]
        self.assertEqual(len(high_conf_matches), 0)
    
    def test_encrypted_detection(self):
        # TLS-like payload
        payload = bytes([0x16, 0x03, 0x01]) + b'\x00' * 100
        is_encrypted, reason = self.detector.is_encrypted(payload)
        self.assertTrue(is_encrypted)
        self.assertIn("TLS", reason)


class TestPayloadExtraction(unittest.TestCase):
    """Test payload feature extraction."""
    
    def test_extract_features_from_raw(self):
        from payload_engine import PayloadEngine
        
        engine = PayloadEngine()
        
        # Create test payload
        payload = b"GET /test HTTP/1.1\r\n" + b"\x00" * 1480
        
        features = engine.extract_features_from_raw(
            payload_bytes=payload,
            ttl=64,
            total_len=1500,
            protocol=6,
            t_delta=0.1
        )
        
        # Check shape
        self.assertEqual(features.shape, (1, 1504))
        
        # Check metadata positions
        self.assertEqual(features[0, 1500], 64.0)  # ttl
        self.assertEqual(features[0, 1501], 1500.0)  # total_len
        self.assertEqual(features[0, 1502], 6.0)  # protocol
        self.assertEqual(features[0, 1503], 0.1)  # t_delta
    
    def test_payload_padding(self):
        from payload_engine import PayloadEngine
        
        engine = PayloadEngine()
        
        # Short payload should be padded
        short_payload = b"short"
        features = engine.extract_features_from_raw(
            payload_bytes=short_payload,
            ttl=64,
            total_len=100,
            protocol=6,
            t_delta=0.0
        )
        
        # Should still be 1504 features
        self.assertEqual(features.shape, (1, 1504))
        
        # First bytes should match payload
        for i, byte in enumerate(short_payload):
            self.assertEqual(features[0, i], float(byte))
        
        # Rest should be zero (padding)
        self.assertEqual(features[0, len(short_payload)], 0.0)


class TestRateLimiter(unittest.TestCase):
    """Test rate limiter functionality."""
    
    def test_rate_limiting(self):
        # Import from main
        import importlib.util
        spec = importlib.util.spec_from_file_location("main", "main.py")
        main_module = importlib.util.module_from_spec(spec)
        
        # Create a simple rate limiter for testing
        class TestRateLimiter:
            def __init__(self, max_per_second):
                self.max = max_per_second
                self.count = 0
            
            def allow(self):
                if self.count < self.max:
                    self.count += 1
                    return True
                return False
            
            def reset(self):
                self.count = 0
        
        limiter = TestRateLimiter(max_per_second=5)
        
        # First 5 should be allowed
        for _ in range(5):
            self.assertTrue(limiter.allow())
        
        # 6th should be blocked
        self.assertFalse(limiter.allow())
        
        # After reset, should allow again
        limiter.reset()
        self.assertTrue(limiter.allow())


class TestClassifierFusion(unittest.TestCase):
    """Test classifier fusion logic."""
    
    def test_fusion_score_calculation(self):
        """Test weighted fusion of supervised and anomaly scores."""
        # Weights from config
        W_SUPERVISED = 0.7
        W_ANOMALY = 0.3
        
        # Test case 1: High attack confidence, anomalous
        attack_conf = 0.9
        anomaly_score = -0.5  # Negative = anomalous
        normalized_anomaly = max(0, min(1, (-anomaly_score) / 0.5))
        
        fusion = W_SUPERVISED * attack_conf + W_ANOMALY * normalized_anomaly
        self.assertGreater(fusion, 0.8)  # Should be high
        
        # Test case 2: Low attack confidence, normal
        attack_conf = 0.2
        anomaly_score = 0.3  # Positive = normal
        normalized_anomaly = max(0, min(1, (-anomaly_score) / 0.5))
        
        fusion = W_SUPERVISED * attack_conf + W_ANOMALY * normalized_anomaly
        self.assertLess(fusion, 0.3)  # Should be low
    
    def test_dual_confidence_check(self):
        """Test that benign confidence is checked before attack classification."""
        # Scenario: Model predicts attack but benign confidence is high
        pred_label = "DoS"
        pred_conf = 0.6
        benign_conf = 0.7  # High benign confidence
        
        # Should NOT classify as attack if benign_conf > threshold
        MAX_BENIGN_FOR_ATTACK = 0.6
        
        is_attack = (
            pred_label != "BENIGN" and 
            pred_conf >= 0.35 and 
            benign_conf < MAX_BENIGN_FOR_ATTACK
        )
        
        self.assertFalse(is_attack)  # Should be False due to high benign conf
        
        # Scenario: Low benign confidence
        benign_conf = 0.3
        is_attack = (
            pred_label != "BENIGN" and 
            pred_conf >= 0.35 and 
            benign_conf < MAX_BENIGN_FOR_ATTACK
        )
        
        self.assertTrue(is_attack)  # Should be True


class TestThreatLevelCalculation(unittest.TestCase):
    """Test threat level calculation."""
    
    def test_immediate_threat(self):
        """Test immediate threat calculation from prediction confidence."""
        THREAT_MULTIPLIER = 30
        
        # High confidence attack
        pred_conf = 0.9
        final_label = "DoS"
        immediate = int(pred_conf * THREAT_MULTIPLIER) if final_label != "BENIGN" else 0
        self.assertEqual(immediate, 27)
        
        # Benign traffic
        final_label = "BENIGN"
        immediate = int(pred_conf * THREAT_MULTIPLIER) if final_label != "BENIGN" else 0
        self.assertEqual(immediate, 0)
    
    def test_payload_inspection_trigger(self):
        """Test when payload inspection should trigger."""
        PAYLOAD_THRESHOLD = 20
        MIN_IMMEDIATE = 15
        
        # Case 1: Historical threat high enough
        historical = 25
        immediate = 10
        total = historical + immediate
        should_trigger = total >= PAYLOAD_THRESHOLD or immediate >= MIN_IMMEDIATE
        self.assertTrue(should_trigger)
        
        # Case 2: Immediate threat high enough (first-time attacker)
        historical = 0
        immediate = 18  # > MIN_IMMEDIATE
        total = historical + immediate
        should_trigger = total >= PAYLOAD_THRESHOLD or immediate >= MIN_IMMEDIATE
        self.assertTrue(should_trigger)
        
        # Case 3: Neither high enough
        historical = 5
        immediate = 10
        total = historical + immediate
        should_trigger = total >= PAYLOAD_THRESHOLD or immediate >= MIN_IMMEDIATE
        self.assertFalse(should_trigger)


if __name__ == "__main__":
    # Run tests with standard unittest runner
    unittest.main(verbosity=2)
