"""
Test script for signature-based attack detection.
"""

from signature_detector import SignatureDetector, detect_signatures

def test_sql_injection():
    """Test SQL injection detection."""
    print("\n🔍 Testing SQL Injection Detection...")
    
    test_cases = [
        (b"SELECT * FROM users WHERE id=1", True, "Basic SELECT"),
        (b"' OR '1'='1", True, "Classic OR injection"),
        (b"admin'--", True, "Comment injection"),
        (b"1; DROP TABLE users--", True, "DROP TABLE"),
        (b"UNION SELECT password FROM users", True, "UNION SELECT"),
        (b"Hello World", False, "Normal text"),
        (b"SELECT your favorite color", False, "Normal SELECT word"),
    ]
    
    detector = SignatureDetector()
    passed = 0
    
    for payload, should_detect, name in test_cases:
        matches = detector.detect(payload)
        sql_matches = [m for m in matches if 'SQL' in m.attack_type.value]
        detected = len(sql_matches) > 0
        
        status = "✅" if detected == should_detect else "❌"
        print(f"   {status} {name}: {'Detected' if detected else 'Clean'}")
        if detected == should_detect:
            passed += 1
    
    print(f"   Passed: {passed}/{len(test_cases)}")
    return passed == len(test_cases)


def test_xss():
    """Test XSS detection."""
    print("\n🔍 Testing XSS Detection...")
    
    test_cases = [
        (b"<script>alert('XSS')</script>", True, "Script tag"),
        (b"<img src=x onerror=alert(1)>", True, "IMG onerror"),
        (b"javascript:alert(1)", True, "JavaScript URI"),
        (b"<svg onload=alert(1)>", True, "SVG onload"),
        (b"document.cookie", True, "Cookie access"),
        (b"<p>Hello World</p>", False, "Normal HTML"),
        (b"Click here for more info", False, "Normal text"),
    ]
    
    detector = SignatureDetector()
    passed = 0
    
    for payload, should_detect, name in test_cases:
        matches = detector.detect(payload)
        xss_matches = [m for m in matches if 'XSS' in m.attack_type.value]
        detected = len(xss_matches) > 0
        
        status = "✅" if detected == should_detect else "❌"
        print(f"   {status} {name}: {'Detected' if detected else 'Clean'}")
        if detected == should_detect:
            passed += 1
    
    print(f"   Passed: {passed}/{len(test_cases)}")
    return passed == len(test_cases)


def test_command_injection():
    """Test command injection detection."""
    print("\n🔍 Testing Command Injection Detection...")
    
    test_cases = [
        (b"; ls -la", True, "Semicolon ls"),
        (b"| cat /etc/passwd", True, "Pipe cat"),
        (b"`whoami`", True, "Backtick"),
        (b"$(id)", True, "Subshell"),
        (b"/bin/bash", True, "Shell path"),
        (b"nc -e /bin/sh", True, "Netcat reverse shell"),
        (b"Hello World", False, "Normal text"),
    ]
    
    detector = SignatureDetector()
    passed = 0
    
    for payload, should_detect, name in test_cases:
        matches = detector.detect(payload)
        cmd_matches = [m for m in matches if 'Command' in m.attack_type.value]
        detected = len(cmd_matches) > 0
        
        status = "✅" if detected == should_detect else "❌"
        print(f"   {status} {name}: {'Detected' if detected else 'Clean'}")
        if detected == should_detect:
            passed += 1
    
    print(f"   Passed: {passed}/{len(test_cases)}")
    return passed == len(test_cases)


def test_path_traversal():
    """Test path traversal detection."""
    print("\n🔍 Testing Path Traversal Detection...")
    
    test_cases = [
        (b"../../../etc/passwd", True, "Dot-dot-slash"),
        (b"..\\..\\windows\\system32", True, "Backslash traversal"),
        (b"%2e%2e%2f", True, "URL encoded"),
        (b"/etc/shadow", True, "Shadow file"),
        (b"/home/user/file.txt", False, "Normal path"),
    ]
    
    detector = SignatureDetector()
    passed = 0
    
    for payload, should_detect, name in test_cases:
        matches = detector.detect(payload)
        path_matches = [m for m in matches if 'Path' in m.attack_type.value or 'Traversal' in m.attack_type.value]
        detected = len(path_matches) > 0
        
        status = "✅" if detected == should_detect else "❌"
        print(f"   {status} {name}: {'Detected' if detected else 'Clean'}")
        if detected == should_detect:
            passed += 1
    
    print(f"   Passed: {passed}/{len(test_cases)}")
    return passed == len(test_cases)


def test_malware_signatures():
    """Test malware signature detection."""
    print("\n🔍 Testing Malware Signature Detection...")
    
    test_cases = [
        (b"\x90" * 20, True, "NOP sled"),
        (b"powershell -enc base64string", True, "PowerShell encoded"),
        (b"powershell IEX(downloadstring", True, "PowerShell download"),
        (b"certutil -decode", True, "Certutil"),
        (b"Normal text content", False, "Normal text"),
    ]
    
    detector = SignatureDetector()
    passed = 0
    
    for payload, should_detect, name in test_cases:
        matches = detector.detect(payload)
        malware_matches = [m for m in matches if 'Malware' in m.attack_type.value or 'Shellcode' in m.attack_type.value or 'Shell' in m.attack_type.value]
        detected = len(malware_matches) > 0
        
        status = "✅" if detected == should_detect else "❌"
        print(f"   {status} {name}: {'Detected' if detected else 'Clean'}")
        if detected == should_detect:
            passed += 1
    
    print(f"   Passed: {passed}/{len(test_cases)}")
    return passed == len(test_cases)


def test_encryption_detection():
    """Test encryption detection."""
    print("\n🔍 Testing Encryption Detection...")
    
    detector = SignatureDetector()
    
    # TLS record (handshake)
    tls_payload = bytes([0x16, 0x03, 0x01, 0x00, 0x05]) + b"hello"
    is_enc, reason = detector.is_encrypted(tls_payload)
    print(f"   TLS Record: {'Encrypted' if is_enc else 'Not encrypted'} - {reason}")
    
    # High entropy (random bytes)
    import os
    random_payload = os.urandom(100)
    is_enc, reason = detector.is_encrypted(random_payload)
    print(f"   Random bytes: {'Encrypted' if is_enc else 'Not encrypted'} - {reason}")
    
    # Normal text (low entropy)
    text_payload = b"Hello World! This is normal text content."
    is_enc, reason = detector.is_encrypted(text_payload)
    print(f"   Normal text: {'Encrypted' if is_enc else 'Not encrypted'} - {reason}")
    
    # Gzip
    gzip_payload = b"\x1f\x8b" + b"compressed data"
    is_enc, reason = detector.is_encrypted(gzip_payload)
    print(f"   Gzip: {'Encrypted' if is_enc else 'Not encrypted'} - {reason}")


def main():
    print("=" * 60)
    print("🛡️  SIGNATURE DETECTOR TEST")
    print("=" * 60)
    
    results = []
    results.append(("SQL Injection", test_sql_injection()))
    results.append(("XSS", test_xss()))
    results.append(("Command Injection", test_command_injection()))
    results.append(("Path Traversal", test_path_traversal()))
    results.append(("Malware", test_malware_signatures()))
    
    test_encryption_detection()
    
    print("\n" + "=" * 60)
    print("📊 SUMMARY")
    print("=" * 60)
    
    all_passed = True
    for name, passed in results:
        status = "✅" if passed else "❌"
        print(f"   {status} {name}")
        if not passed:
            all_passed = False
    
    if all_passed:
        print("\n🎉 All tests passed!")
    else:
        print("\n⚠️ Some tests failed")
    
    return all_passed


if __name__ == '__main__':
    main()
