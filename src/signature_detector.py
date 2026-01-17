"""
Signature-Based Attack Detection

Detects specific attack patterns in packet payloads:
- SQL Injection
- XSS (Cross-Site Scripting)
- Command Injection
- Path Traversal
- Malware signatures
- Data exfiltration patterns

Works on UNENCRYPTED traffic only (HTTP, FTP, Telnet, etc.)
For encrypted traffic, use TLS metadata analysis.
"""

import re
import logging
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass
from enum import Enum

# Setup logger for signature detection
_logger = logging.getLogger('signature_detector')
if not _logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setLevel(logging.WARNING)
    _logger.addHandler(_handler)
    _logger.setLevel(logging.WARNING)


class AttackType(Enum):
    SQL_INJECTION = "SQL Injection"
    XSS = "XSS"
    COMMAND_INJECTION = "Command Injection"
    PATH_TRAVERSAL = "Path Traversal"
    LFI = "Local File Inclusion"
    RFI = "Remote File Inclusion"
    LDAP_INJECTION = "LDAP Injection"
    XML_INJECTION = "XML Injection"
    MALWARE = "Malware Signature"
    DATA_EXFIL = "Data Exfiltration"
    CREDENTIAL_LEAK = "Credential Leak"
    SHELLCODE = "Shellcode"
    WEBSHELL = "Web Shell"


@dataclass
class SignatureMatch:
    """Result of a signature match."""
    attack_type: AttackType
    pattern_name: str
    matched_text: str
    confidence: float
    severity: int  # 1-10


class SignatureDetector:
    """Signature-based attack detection engine."""
    
    def __init__(self):
        self._compile_patterns()
    
    def _compile_patterns(self):
        """Compile all regex patterns for performance."""
        
        # SQL Injection patterns
        self.sql_patterns = [
            (r"(\%27)|(\')|(\-\-)|(\%23)|(#)", "SQL Comment/Quote", 0.6),
            (r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))", "SQL Assignment", 0.7),
            (r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))", "SQL OR", 0.8),
            (r"((\%27)|(\'))union", "SQL UNION", 0.9),
            (r"union(\s+)select", "SQL UNION SELECT", 0.95),
            (r"select(\s+).+(\s+)from", "SQL SELECT FROM", 0.8),
            (r"insert(\s+)into", "SQL INSERT", 0.85),
            (r"drop(\s+)(table|database)", "SQL DROP", 0.95),
            (r"delete(\s+)from", "SQL DELETE", 0.85),
            (r"update(\s+).+(\s+)set", "SQL UPDATE", 0.8),
            (r"exec(\s+)(xp_|sp_)", "SQL EXEC", 0.9),
            (r"waitfor(\s+)delay", "SQL Time-based", 0.9),
            (r"benchmark\s*\(", "SQL Benchmark", 0.85),
            (r"sleep\s*\(\s*\d+\s*\)", "SQL Sleep", 0.9),
            (r"1\s*=\s*1", "SQL Always True", 0.7),
            (r"or\s+1\s*=\s*1", "SQL OR 1=1", 0.9),
            (r"'\s*or\s+'", "SQL OR Quote", 0.85),
            (r"admin'\s*--", "SQL Admin Bypass", 0.95),
            (r"'\s*;\s*--", "SQL Statement End", 0.8),
            (r"information_schema", "SQL Info Schema", 0.9),
            (r"load_file\s*\(", "SQL Load File", 0.95),
            (r"into\s+(out|dump)file", "SQL Into File", 0.95),
        ]
        
        # XSS patterns
        self.xss_patterns = [
            (r"<script[^>]*>", "XSS Script Tag", 0.9),
            (r"</script>", "XSS Script Close", 0.85),
            (r"javascript\s*:", "XSS JavaScript URI", 0.9),
            (r"on(load|error|click|mouse|focus|blur|change|submit)\s*=", "XSS Event Handler", 0.9),
            (r"<img[^>]+onerror\s*=", "XSS IMG Onerror", 0.95),
            (r"<svg[^>]+onload\s*=", "XSS SVG Onload", 0.95),
            (r"<iframe", "XSS Iframe", 0.7),
            (r"<object", "XSS Object", 0.7),
            (r"<embed", "XSS Embed", 0.7),
            (r"document\.cookie", "XSS Cookie Access", 0.9),
            (r"document\.location", "XSS Location", 0.8),
            (r"window\.location", "XSS Window Location", 0.8),
            (r"eval\s*\(", "XSS Eval", 0.85),
            (r"alert\s*\(", "XSS Alert", 0.7),
            (r"prompt\s*\(", "XSS Prompt", 0.7),
            (r"confirm\s*\(", "XSS Confirm", 0.7),
            (r"expression\s*\(", "XSS CSS Expression", 0.9),
            (r"<body[^>]+onload", "XSS Body Onload", 0.9),
            (r"fromCharCode", "XSS fromCharCode", 0.8),
            (r"&#x?[0-9a-f]+;", "XSS HTML Encoding", 0.6),
        ]
        
        # Command Injection patterns
        self.cmd_patterns = [
            (r";\s*(ls|dir|cat|type|pwd|whoami|id|uname)", "CMD Basic", 0.9),
            (r"\|\s*(ls|dir|cat|type|pwd|whoami|id|uname)", "CMD Pipe", 0.9),
            (r"`[^`]+`", "CMD Backtick", 0.8),
            (r"\$\([^)]+\)", "CMD Subshell", 0.8),
            (r"&&\s*(ls|dir|cat|type|pwd|whoami)", "CMD Chain", 0.9),
            (r"\|\|\s*(ls|dir|cat|type|pwd|whoami)", "CMD OR Chain", 0.9),
            (r"/bin/(sh|bash|zsh|csh)", "CMD Shell Path", 0.95),
            (r"cmd\.exe|powershell", "CMD Windows Shell", 0.95),
            (r"nc\s+-[elp]", "CMD Netcat", 0.95),
            (r"wget\s+http|curl\s+http", "CMD Download", 0.8),
            (r"/etc/passwd", "CMD Passwd Access", 0.9),
            (r"/etc/shadow", "CMD Shadow Access", 0.95),
            (r"rm\s+-rf", "CMD Remove", 0.9),
            (r"chmod\s+[0-7]{3,4}", "CMD Chmod", 0.8),
            (r"chown\s+", "CMD Chown", 0.8),
        ]
        
        # Path Traversal patterns
        self.path_patterns = [
            (r"\.\./", "Path Traversal Dot", 0.8),
            (r"\.\.\\", "Path Traversal Backslash", 0.8),
            (r"%2e%2e%2f", "Path Traversal Encoded", 0.9),
            (r"%2e%2e/", "Path Traversal Mixed", 0.85),
            (r"\.\.%2f", "Path Traversal Mixed2", 0.85),
            (r"%252e%252e", "Path Double Encoded", 0.95),
            (r"/etc/passwd", "Path Passwd", 0.9),
            (r"/etc/shadow", "Path Shadow", 0.95),
            (r"/proc/self", "Path Proc", 0.9),
            (r"c:\\windows", "Path Windows", 0.85),
            (r"c:/windows", "Path Windows Slash", 0.85),
            (r"boot\.ini", "Path Boot.ini", 0.9),
            (r"win\.ini", "Path Win.ini", 0.85),
        ]
        
        # Malware/Shellcode signatures
        self.malware_patterns = [
            (r"(\x90){10,}", "NOP Sled", 0.95),  # NOP sled (0x90 repeated)
            (r"\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){20,}", "Hex Shellcode", 0.9),
            (r"MZ.*PE\x00\x00", "PE Header", 0.85),
            (r"TVqQAAMAAAA", "Base64 PE", 0.9),
            (r"4d5a.*50450000", "Hex PE Header", 0.9),
            (r"powershell.*-enc", "PS Encoded", 0.95),
            (r"powershell.*downloadstring", "PS Download", 0.95),
            (r"powershell.*iex", "PS IEX", 0.95),
            (r"certutil.*-decode", "Certutil Decode", 0.9),
            (r"bitsadmin.*/transfer", "Bitsadmin", 0.9),
            (r"mshta\s+http", "MSHTA", 0.95),
            (r"regsvr32.*/s.*/u", "Regsvr32", 0.9),
            (r"wscript.*\.js", "WScript JS", 0.85),
            (r"cscript.*\.vbs", "CScript VBS", 0.85),
        ]
        
        # Data Exfiltration patterns
        self.exfil_patterns = [
            (r"(password|passwd|pwd)\s*[=:]\s*\S+", "Password Leak", 0.9),
            (r"(api[_-]?key|apikey)\s*[=:]\s*\S+", "API Key Leak", 0.9),
            (r"(secret|token)\s*[=:]\s*\S+", "Secret Leak", 0.85),
            (r"(credit.?card|cc.?num)\s*[=:]\s*\d+", "Credit Card", 0.95),
            (r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b", "Card Number", 0.8),
            (r"\b\d{3}-\d{2}-\d{4}\b", "SSN Pattern", 0.9),
            (r"(aws|amazon).*(key|secret|access)", "AWS Credentials", 0.9),
            (r"AKIA[0-9A-Z]{16}", "AWS Access Key", 0.95),
            (r"-----BEGIN (RSA |DSA |EC )?PRIVATE KEY-----", "Private Key", 0.95),
            (r"-----BEGIN CERTIFICATE-----", "Certificate", 0.7),
            (r"(mysql|postgres|mongodb)://[^@]+@", "DB Connection String", 0.9),
        ]
        
        # Web Shell patterns
        self.webshell_patterns = [
            (r"eval\s*\(\s*\$_(GET|POST|REQUEST)", "PHP Eval Shell", 0.95),
            (r"system\s*\(\s*\$_(GET|POST|REQUEST)", "PHP System Shell", 0.95),
            (r"exec\s*\(\s*\$_(GET|POST|REQUEST)", "PHP Exec Shell", 0.95),
            (r"passthru\s*\(\s*\$_(GET|POST|REQUEST)", "PHP Passthru", 0.95),
            (r"shell_exec\s*\(\s*\$_(GET|POST|REQUEST)", "PHP Shell Exec", 0.95),
            (r"base64_decode\s*\(\s*\$", "PHP Base64 Decode", 0.85),
            (r"assert\s*\(\s*\$", "PHP Assert", 0.9),
            (r"preg_replace.*\/e", "PHP Preg Replace", 0.9),
            (r"c99|r57|b374k|weevely", "Known Webshell", 0.95),
            (r"<%.*Runtime\.getRuntime\(\)\.exec", "JSP Shell", 0.95),
            (r"ProcessBuilder.*\.start\(\)", "Java Process", 0.9),
        ]
        
        # Compile all patterns
        self._compiled = {}
        for name, patterns in [
            ('sql', self.sql_patterns),
            ('xss', self.xss_patterns),
            ('cmd', self.cmd_patterns),
            ('path', self.path_patterns),
            ('malware', self.malware_patterns),
            ('exfil', self.exfil_patterns),
            ('webshell', self.webshell_patterns),
        ]:
            self._compiled[name] = [
                (re.compile(p, re.IGNORECASE), n, c) 
                for p, n, c in patterns
            ]
    
    def detect(self, payload: bytes, check_all: bool = True) -> List[SignatureMatch]:
        """
        Detect attack signatures in payload.
        
        Args:
            payload: Raw payload bytes
            check_all: If True, check all patterns. If False, stop at first match.
            
        Returns:
            List of SignatureMatch objects
        """
        matches = []
        
        # Check for NOP sled (raw bytes check - 0x90 repeated 10+ times)
        nop_count = 0
        for b in payload:
            if b == 0x90:
                nop_count += 1
                if nop_count >= 10:
                    matches.append(SignatureMatch(
                        attack_type=AttackType.SHELLCODE,
                        pattern_name="NOP Sled",
                        matched_text=f"0x90 x {nop_count}+",
                        confidence=0.95,
                        severity=10
                    ))
                    break
            else:
                nop_count = 0
        
        # Try to decode payload as text
        try:
            text = payload.decode('utf-8', errors='ignore')
        except UnicodeDecodeError:
            try:
                text = payload.decode('latin-1', errors='ignore')
            except Exception:
                text = ""
        except Exception:
            text = ""
        
        # Also check URL-decoded version
        try:
            from urllib.parse import unquote
            text_decoded = unquote(text)
        except Exception:
            text_decoded = text
        
        # Check both versions
        for check_text in [text, text_decoded]:
            if not check_text:
                continue
            
            # SQL Injection
            for pattern, name, conf in self._compiled['sql']:
                if pattern.search(check_text):
                    matches.append(SignatureMatch(
                        attack_type=AttackType.SQL_INJECTION,
                        pattern_name=name,
                        matched_text=pattern.search(check_text).group()[:100],
                        confidence=conf,
                        severity=8
                    ))
                    if not check_all:
                        return matches
            
            # XSS
            for pattern, name, conf in self._compiled['xss']:
                if pattern.search(check_text):
                    matches.append(SignatureMatch(
                        attack_type=AttackType.XSS,
                        pattern_name=name,
                        matched_text=pattern.search(check_text).group()[:100],
                        confidence=conf,
                        severity=7
                    ))
                    if not check_all:
                        return matches
            
            # Command Injection
            for pattern, name, conf in self._compiled['cmd']:
                if pattern.search(check_text):
                    matches.append(SignatureMatch(
                        attack_type=AttackType.COMMAND_INJECTION,
                        pattern_name=name,
                        matched_text=pattern.search(check_text).group()[:100],
                        confidence=conf,
                        severity=9
                    ))
                    if not check_all:
                        return matches
            
            # Path Traversal
            for pattern, name, conf in self._compiled['path']:
                if pattern.search(check_text):
                    matches.append(SignatureMatch(
                        attack_type=AttackType.PATH_TRAVERSAL,
                        pattern_name=name,
                        matched_text=pattern.search(check_text).group()[:100],
                        confidence=conf,
                        severity=7
                    ))
                    if not check_all:
                        return matches
            
            # Malware/Shellcode
            for pattern, name, conf in self._compiled['malware']:
                if pattern.search(check_text):
                    matches.append(SignatureMatch(
                        attack_type=AttackType.MALWARE,
                        pattern_name=name,
                        matched_text=pattern.search(check_text).group()[:50],
                        confidence=conf,
                        severity=10
                    ))
                    if not check_all:
                        return matches
            
            # Data Exfiltration
            for pattern, name, conf in self._compiled['exfil']:
                if pattern.search(check_text):
                    matches.append(SignatureMatch(
                        attack_type=AttackType.DATA_EXFIL,
                        pattern_name=name,
                        matched_text="[REDACTED]",  # Don't log sensitive data
                        confidence=conf,
                        severity=9
                    ))
                    if not check_all:
                        return matches
            
            # Web Shell
            for pattern, name, conf in self._compiled['webshell']:
                if pattern.search(check_text):
                    matches.append(SignatureMatch(
                        attack_type=AttackType.WEBSHELL,
                        pattern_name=name,
                        matched_text=pattern.search(check_text).group()[:100],
                        confidence=conf,
                        severity=10
                    ))
                    if not check_all:
                        return matches
        
        # Remove duplicates (same attack type)
        seen = set()
        unique_matches = []
        for m in matches:
            key = (m.attack_type, m.pattern_name)
            if key not in seen:
                seen.add(key)
                unique_matches.append(m)
        
        return unique_matches
    
    def detect_packet(self, packet) -> List[SignatureMatch]:
        """
        Detect attack signatures in a scapy packet.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            List of SignatureMatch objects
        """
        try:
            import scapy.all as scapy
            
            # Extract payload
            if scapy.TCP in packet:
                payload = bytes(packet[scapy.TCP].payload)
            elif scapy.UDP in packet:
                payload = bytes(packet[scapy.UDP].payload)
            elif scapy.Raw in packet:
                payload = bytes(packet[scapy.Raw].load)
            else:
                return []
            
            if not payload:
                return []
            
            return self.detect(payload)
            
        except ImportError as e:
            _logger.error(f"Scapy import error in detect_packet: {e}")
            return []
        except AttributeError as e:
            _logger.debug(f"Packet layer access error: {e}")
            return []
        except Exception as e:
            _logger.error(f"Unexpected error in detect_packet: {e}", exc_info=True)
            return []
    
    def is_encrypted(self, payload: bytes) -> Tuple[bool, str]:
        """
        Check if payload appears to be encrypted/compressed.
        
        Args:
            payload: Raw payload bytes
            
        Returns:
            Tuple of (is_encrypted, reason)
        """
        if len(payload) < 10:
            return False, "Too short"
        
        # Check for TLS/SSL record
        if payload[0] in [0x16, 0x17, 0x15, 0x14]:  # TLS content types
            if payload[1:3] in [b'\x03\x01', b'\x03\x02', b'\x03\x03']:  # TLS versions
                return True, "TLS Record"
        
        # Check entropy (high entropy = likely encrypted)
        byte_counts = [0] * 256
        for b in payload:
            byte_counts[b] += 1
        
        import math
        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                p = count / len(payload)
                entropy -= p * math.log2(p)
        
        # High entropy (> 7.5 out of 8) suggests encryption
        if entropy > 7.5:
            return True, f"High entropy ({entropy:.2f})"
        
        # Check for common compressed/encrypted headers
        if payload[:2] == b'\x1f\x8b':  # gzip
            return True, "Gzip compressed"
        if payload[:4] == b'PK\x03\x04':  # zip
            return True, "ZIP compressed"
        
        return False, f"Entropy: {entropy:.2f}"


# Singleton instance
_detector = None

def get_signature_detector() -> SignatureDetector:
    """Get or create the singleton SignatureDetector instance."""
    global _detector
    if _detector is None:
        _detector = SignatureDetector()
    return _detector

def detect_signatures(payload: bytes) -> List[SignatureMatch]:
    """Convenience function to detect signatures in payload."""
    return get_signature_detector().detect(payload)

def detect_packet_signatures(packet) -> List[SignatureMatch]:
    """Convenience function to detect signatures in a packet."""
    return get_signature_detector().detect_packet(packet)
