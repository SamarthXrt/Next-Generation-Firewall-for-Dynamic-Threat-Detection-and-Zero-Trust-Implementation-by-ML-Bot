"""
Auto-Block Module for Firewall ML System
Provides IP blocking/unblocking functionality for Windows and Linux.

WARNING: Requires administrator/root privileges to function.
"""

import os
import platform
import subprocess
from validators import validate_firewall_rule, sanitize_ip
from logger import firewall_logger


def is_admin():
    """Check if running with admin/root privileges."""
    try:
        if platform.system() == 'Windows':
            # Use list form to avoid shell=True
            subprocess.check_output(['net', 'session'], stderr=subprocess.STDOUT)
            return True
        else:  # Unix-like (Linux, macOS, etc.)
            return (os.geteuid() == 0)
    except Exception:
        return False


def block_ip(ip):
    """Block an IP address using OS firewall."""
    # Sanitize and validate IP
    ip = sanitize_ip(ip)

    # Explicit check for empty result from sanitization
    if not ip:
        firewall_logger.error("Block failed - IP sanitization returned empty string")
        print("❌ Cannot block: Invalid IP format")
        return False

    is_valid, error = validate_firewall_rule(ip)

    if not is_valid:
        firewall_logger.error(f"Block failed - validation error: {error} for IP {ip}")
        print(f"❌ Cannot block {ip}: {error}")
        return False

    if error:  # Warning message
        firewall_logger.warning(f"Blocking {ip}: {error}")

    system = platform.system()
    try:
        if system == 'Windows':
            # Generate safe rule name for IPv6/CIDR
            safe_name = ip.replace(':', '-').replace('/', '_').replace('.', '_')
            rule_name = f"Blocked_{safe_name}"

            # Use list form - NO shell=True
            cmd = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={rule_name}',
                'dir=in',
                'action=block',
                f'remoteip={ip}'
            ]
            firewall_logger.info(f"Blocking IP: {ip}")
            result = subprocess.call(
                cmd, timeout=10,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            ) == 0
            if result:
                firewall_logger.info(f"Successfully blocked: {ip}")
            else:
                firewall_logger.error(f"Failed to block: {ip}")
            return result

        elif system == 'Linux':
            cmd = ['iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP']
            firewall_logger.info(f"Blocking IP: {ip}")
            result = subprocess.call(
                cmd, timeout=10,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            ) == 0
            if result:
                firewall_logger.info(f"Successfully blocked: {ip}")
            else:
                firewall_logger.error(f"Failed to block: {ip}")
            return result

        elif system == 'Darwin':  # macOS
            cmd = ['pfctl', '-t', 'blocklist', '-T', 'add', ip]
            firewall_logger.info(f"Blocking IP on macOS: {ip}")
            result = subprocess.call(
                cmd, timeout=10,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            ) == 0
            if result:
                firewall_logger.info(f"Successfully blocked: {ip}")
            else:
                firewall_logger.error(f"Failed to block: {ip}")
            return result

        else:
            raise NotImplementedError(f"Auto-block not supported on {system}")

    except subprocess.TimeoutExpired:
        firewall_logger.error(f"Timeout blocking IP: {ip}")
        return False
    except Exception as e:
        firewall_logger.error(f"Exception blocking {ip}: {e}")
        return False


def unblock_ip(ip):
    """Unblock an IP address using OS firewall."""
    ip = sanitize_ip(ip)

    # Explicit check for empty result
    if not ip:
        firewall_logger.error("Unblock failed - IP sanitization returned empty string")
        print("❌ Cannot unblock: Invalid IP format")
        return False

    system = platform.system()

    try:
        if system == 'Windows':
            # Generate safe rule name for IPv6/CIDR
            safe_name = ip.replace(':', '-').replace('/', '_').replace('.', '_')
            rule_name = f"Blocked_{safe_name}"

            # Use list form - NO shell=True
            cmd = [
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name={rule_name}',
                f'remoteip={ip}'
            ]
            firewall_logger.info(f"Unblocking IP: {ip}")
            result = subprocess.call(
                cmd, timeout=10,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            ) == 0
            if result:
                firewall_logger.info(f"Successfully unblocked: {ip}")
            return result

        elif system == 'Linux':
            cmd = ['iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP']
            firewall_logger.info(f"Unblocking IP: {ip}")
            result = subprocess.call(
                cmd, timeout=10,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            ) == 0
            if result:
                firewall_logger.info(f"Successfully unblocked: {ip}")
            return result

        elif system == 'Darwin':  # macOS
            cmd = ['pfctl', '-t', 'blocklist', '-T', 'delete', ip]
            firewall_logger.info(f"Unblocking IP on macOS: {ip}")
            result = subprocess.call(
                cmd, timeout=10,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            ) == 0
            if result:
                firewall_logger.info(f"Successfully unblocked: {ip}")
            return result

        else:
            raise NotImplementedError(f"Auto-unblock not supported on {system}")

    except subprocess.TimeoutExpired:
        firewall_logger.error(f"Timeout unblocking IP: {ip}")
        return False
    except Exception as e:
        firewall_logger.error(f"Exception unblocking {ip}: {e}")
        return False


if __name__ == '__main__':
    print("This module provides block_ip(ip) and unblock_ip(ip).")
    print("Do not run blindly without admin privileges.")
