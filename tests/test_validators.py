"""
Unit tests for validator functions
"""

import unittest
from validators import sanitize_ip, validate_ip, validate_firewall_rule


class TestSanitizeIP(unittest.TestCase):
    """Test sanitize_ip function."""

    def test_ipv4_valid(self):
        """Test valid IPv4 addresses."""
        self.assertEqual(sanitize_ip("192.168.1.1"), "192.168.1.1")
        self.assertEqual(sanitize_ip("8.8.8.8"), "8.8.8.8")
        self.assertEqual(sanitize_ip("  10.0.0.1  "), "10.0.0.1")

    def test_ipv4_cidr(self):
        """Test IPv4 CIDR notation."""
        result = sanitize_ip("192.168.1.0/24")
        self.assertIn("/", result)
        self.assertTrue(result.startswith("192.168.1"))

    def test_ipv6_valid(self):
        """Test valid IPv6 addresses."""
        self.assertEqual(sanitize_ip("2001:db8::1"), "2001:db8::1")
        self.assertEqual(sanitize_ip("::1"), "::1")
        self.assertEqual(sanitize_ip("fe80::1"), "fe80::1")

    def test_ipv6_cidr(self):
        """Test IPv6 CIDR notation."""
        result = sanitize_ip("2001:db8::/32")
        self.assertIn("/", result)
        self.assertIn(":", result)

    def test_invalid_ips(self):
        """Test invalid IP addresses return empty string."""
        self.assertEqual(sanitize_ip(""), "")
        self.assertEqual(sanitize_ip("not.an.ip"), "")
        self.assertEqual(sanitize_ip("256.1.1.1"), "")
        self.assertEqual(sanitize_ip("malicious'; DROP TABLE--"), "")
        self.assertEqual(sanitize_ip("../../etc/passwd"), "")


class TestValidateIP(unittest.TestCase):
    """Test validate_ip function."""

    def test_loopback_blocked(self):
        """Test that loopback addresses are blocked."""
        is_valid, error = validate_ip("127.0.0.1")
        self.assertFalse(is_valid)
        self.assertIn("loopback", error.lower())

    def test_multicast_blocked(self):
        """Test that multicast addresses are blocked."""
        is_valid, error = validate_ip("224.0.0.1")
        self.assertFalse(is_valid)
        self.assertIn("multicast", error.lower())

    def test_valid_public_ip(self):
        """Test that valid public IPs pass."""
        is_valid, error = validate_ip("8.8.4.4")
        self.assertTrue(is_valid)
        self.assertIsNone(error)


class TestValidateFirewallRule(unittest.TestCase):
    """Test validate_firewall_rule function."""

    def test_critical_ip_blocked(self):
        """Test that critical infrastructure IPs are blocked."""
        is_valid, error = validate_firewall_rule("8.8.8.8")
        self.assertFalse(is_valid)
        self.assertIn("critical", error.lower())

    def test_gateway_warning(self):
        """Test that potential gateway IPs trigger warning."""
        is_valid, warning = validate_firewall_rule("192.168.1.1")
        self.assertTrue(is_valid)
        self.assertIsNotNone(warning)
        self.assertIn("gateway", warning.lower())


if __name__ == '__main__':
    unittest.main()
