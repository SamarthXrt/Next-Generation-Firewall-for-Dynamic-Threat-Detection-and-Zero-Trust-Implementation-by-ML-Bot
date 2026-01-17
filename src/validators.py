"""
Input Validation Module
Validates IPs, ports, protocols before firewall operations.
Supports IPv4, IPv6, and CIDR notation.
"""

import ipaddress
import re
from typing import Optional, Tuple, Union


def validate_ip(ip: str) -> Tuple[bool, Optional[str]]:
    """
    Validate IP address (IPv4, IPv6, or CIDR).
    
    Returns:
        (is_valid, error_message)
    """
    if not ip or not isinstance(ip, str):
        return False, "IP address cannot be empty"
    
    # Remove whitespace
    ip = ip.strip()
    
    try:
        # Try parsing as network (CIDR) first
        if '/' in ip:
            net = ipaddress.ip_network(ip, strict=False)
            # For CIDR, check the network address
            ip_obj = net.network_address
        else:
            # Parse as single IP (IPv4 or IPv6)
            ip_obj = ipaddress.ip_address(ip)
        
        # Check for reserved/special IPs
        if ip_obj.is_loopback:
            return False, f"Cannot block loopback address: {ip}"
        
        if ip_obj.is_multicast:
            return False, f"Cannot block multicast address: {ip}"
        
        if ip_obj.is_reserved and not ip_obj.is_private:
            return False, f"Cannot block reserved address: {ip}"
        
        if ip_obj.is_unspecified:
            return False, f"Cannot block unspecified address: {ip}"
        
        return True, None
        
    except ValueError as e:
        return False, f"Invalid IP address: {ip} ({str(e)})"


def validate_port(port: Union[int, str]) -> Tuple[bool, Optional[str]]:
    """
    Validate port number.
    
    Returns:
        (is_valid, error_message)
    """
    if not isinstance(port, int):
        try:
            port = int(port)
        except (ValueError, TypeError):
            return False, f"Port must be an integer: {port}"
    
    if port < 0 or port > 65535:
        return False, f"Port must be between 0 and 65535: {port}"
    
    return True, None


def validate_protocol(protocol: Union[int, str]) -> Tuple[bool, Optional[str]]:
    """
    Validate protocol number.
    
    Returns:
        (is_valid, error_message)
    """
    if not isinstance(protocol, int):
        try:
            protocol = int(protocol)
        except (ValueError, TypeError):
            return False, f"Protocol must be an integer: {protocol}"
    
    if protocol < 0 or protocol > 255:
        return False, f"Protocol must be between 0 and 255: {protocol}"
    
    return True, None


def validate_ip_list(ip_list: list) -> Tuple[list, list]:
    """
    Validate a list of IP addresses.
    
    Returns:
        (valid_ips, invalid_ips_with_errors)
    """
    valid = []
    invalid = []
    
    for ip in ip_list:
        is_valid, error = validate_ip(ip)
        if is_valid:
            valid.append(ip)
        else:
            invalid.append((ip, error))
    
    return valid, invalid


def is_safe_to_block(ip: str) -> Tuple[bool, Optional[str]]:
    """
    Check if it's safe to block an IP (additional safety checks).
    
    Returns:
        (is_safe, warning_message)
    """
    # First validate the IP
    is_valid, error = validate_ip(ip)
    if not is_valid:
        return False, error
    
    ip_clean = ip.strip()
    
    # Handle CIDR notation
    if '/' in ip_clean:
        try:
            net = ipaddress.ip_network(ip_clean, strict=False)
            ip_obj = net.network_address
        except ValueError:
            return False, f"Invalid CIDR: {ip}"
    else:
        try:
            ip_obj = ipaddress.ip_address(ip_clean)
        except ValueError:
            return False, f"Invalid IP: {ip}"
    
    # Critical safety checks
    CRITICAL_IPS = {
        "8.8.8.8", "8.8.4.4",      # Google DNS
        "1.1.1.1", "1.0.0.1",      # Cloudflare DNS
        "208.67.222.222",          # OpenDNS
        "9.9.9.9",                 # Quad9
    }
    
    if ip_clean in CRITICAL_IPS:
        return False, f"Cannot block critical infrastructure IP: {ip}"
    
    # Check if it's a gateway (common gateway IPs)
    ip_str = str(ip_obj)
    if ip_str.endswith('.1') or ip_str.endswith('.254'):
        return True, f"Warning: {ip} might be a gateway"
    
    # Check if it's in private range
    if ip_obj.is_private:
        return True, f"Warning: {ip} is a private IP"
    
    return True, None


def sanitize_ip(ip: str) -> str:
    """
    Sanitize IP address string (supports IPv4, IPv6, and CIDR notation).
    
    Returns:
        Cleaned and validated IP address, or empty string if invalid
    """
    if not ip:
        return ""
    
    # Remove whitespace
    ip = ip.strip()
    
    # Don't use regex - validate with ipaddress module instead
    try:
        # Try parsing as IPv4/IPv6 network (handles CIDR like 192.168.1.0/24)
        net = ipaddress.ip_network(ip, strict=False)
        return str(net)
    except ValueError:
        pass
    
    try:
        # Try parsing as plain IPv4/IPv6 address
        addr = ipaddress.ip_address(ip)
        return str(addr)
    except ValueError:
        pass
    
    # If all parsing fails, return empty string
    return ""


def validate_firewall_rule(ip: str, port: Optional[int] = None, 
                          protocol: Optional[int] = None) -> Tuple[bool, Optional[str]]:
    """
    Validate complete firewall rule parameters.
    
    Returns:
        (is_valid, error_message)
    """
    # Validate IP
    is_valid, error = validate_ip(ip)
    if not is_valid:
        return False, f"IP validation failed: {error}"
    
    # Check if safe to block
    is_safe, warning = is_safe_to_block(ip)
    if not is_safe:
        return False, warning
    
    # Validate port if provided
    if port is not None:
        is_valid, error = validate_port(port)
        if not is_valid:
            return False, f"Port validation failed: {error}"
    
    # Validate protocol if provided
    if protocol is not None:
        is_valid, error = validate_protocol(protocol)
        if not is_valid:
            return False, f"Protocol validation failed: {error}"
    
    return True, warning


# Convenience functions
def is_valid_ip(ip: str) -> bool:
    """Quick check if IP is valid."""
    is_valid, _ = validate_ip(ip)
    return is_valid


def is_valid_port(port: int) -> bool:
    """Quick check if port is valid."""
    is_valid, _ = validate_port(port)
    return is_valid


def is_valid_protocol(protocol: int) -> bool:
    """Quick check if protocol is valid."""
    is_valid, _ = validate_protocol(protocol)
    return is_valid


def get_safe_rule_name(ip: str) -> str:
    """
    Generate a safe firewall rule name from IP (handles IPv6/CIDR).
    
    Returns:
        Safe rule name string
    """
    # Replace characters that are invalid in rule names
    safe_name = ip.replace(':', '_').replace('/', '_').replace('.', '_')
    return safe_name


if __name__ == "__main__":
    # Quick tests
    print("Testing validators...")
    test_ips = [
        "192.168.1.1",
        "10.0.0.0/8",
        "2001:db8::1",
        "fe80::1%eth0",
        "invalid",
        "8.8.8.8",
    ]
    for ip in test_ips:
        valid, err = validate_ip(ip)
        safe, warn = is_safe_to_block(ip) if valid else (False, err)
        print(f"{ip:30s} valid={valid} safe={safe} msg={warn or err or 'OK'}")
