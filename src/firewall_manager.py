"""
Windows Firewall Manager for Firewall ML System
Provides functions to add, remove, list, and ensure firewall rules using netsh.
This centralizes enforcement for Option A (manage Windows Firewall rules).

Notes:
- Requires Administrator privileges to add/remove rules.
- Rules created by this app will be prefixed with APP_PREFIX for easy management.
- Includes rollback functionality for failed operations.
"""

import subprocess
import platform
import ctypes
import sys
import json
import os
from typing import List, Dict, Optional
from datetime import datetime
from validators import validate_firewall_rule, sanitize_ip, is_safe_to_block

# Try to get prefix from config, fallback to default
try:
    import config
    APP_PREFIX = getattr(config, 'FIREWALL_RULE_PREFIX', "FWML_")
except ImportError:
    APP_PREFIX = "FWML_"  # Fallback default
ROLLBACK_LOG = "firewall_rollback.json"  # Log file for rollback operations


def _is_windows() -> bool:
    return platform.system() == 'Windows'


def is_admin() -> bool:
    """Check if the script is running with administrator privileges."""
    if not _is_windows():
        # On Unix-like systems, check if running as root
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def require_admin() -> bool:
    """Check for admin privileges and return True if admin, False otherwise."""
    if not is_admin():
        print("❌ ERROR: Administrator privileges required!")
        print("   Please run this application as Administrator.")
        return False
    return True


def log_firewall_change(action: str, ip: str, success: bool, error: Optional[str] = None):
    """Log firewall rule changes for rollback capability."""
    try:
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'action': action,
            'ip': ip,
            'success': success,
            'error': error
        }
        
        # Load existing log
        log_data = []
        if os.path.exists(ROLLBACK_LOG):
            try:
                with open(ROLLBACK_LOG, 'r') as f:
                    log_data = json.load(f)
            except:
                log_data = []
        
        # Append new entry
        log_data.append(log_entry)
        
        # Keep only last 1000 entries
        if len(log_data) > 1000:
            log_data = log_data[-1000:]
        
        # Save log
        with open(ROLLBACK_LOG, 'w') as f:
            json.dump(log_data, f, indent=2)
    except Exception as e:
        print(f"⚠️  Warning: Could not log firewall change: {e}")


def _get_safe_rule_name(ip: str) -> str:
    """Generate a safe firewall rule name (handles IPv6/CIDR)."""
    # Normalize IP first to ensure consistent naming
    normalized = sanitize_ip(ip)
    if not normalized:
        normalized = ip  # Fallback to original if sanitization fails
    
    # Remove /32 suffix for single IPv4 addresses to keep names consistent
    # This prevents duplicate rules like FWML_BlockIP_192_168_1_111 and FWML_BlockIP_192_168_1_111_32
    if normalized.endswith('/32') and ':' not in normalized:
        normalized = normalized[:-3]  # Remove /32
    if normalized.endswith('/128') and ':' in normalized:
        normalized = normalized[:-4]  # Remove /128 for IPv6
    
    # Replace characters invalid in rule names
    safe = normalized.replace(':', '-').replace('/', '_').replace('.', '_')
    return f"{APP_PREFIX}BlockIP_{safe}"


def add_block_ip_rule(ip: str) -> bool:
    """Add an inbound block rule for a remote IP. Returns True if success or already exists."""
    # Sanitize IP
    ip = sanitize_ip(ip)
    if not ip:
        print(f"❌ Invalid IP after sanitization")
        return False
    
    # Use safe rule name for IPv6/CIDR compatibility
    name = _get_safe_rule_name(ip)
    
    # CHECK IF RULE ALREADY EXISTS - prevent duplicates
    if rule_exists(name):
        return True  # Already blocked, no need to add again
    
    # Validate IP and check if safe to block
    is_valid, error = validate_firewall_rule(ip)
    if not is_valid:
        print(f"❌ Validation failed: {error}")
        log_firewall_change('block', ip, False, f'Validation failed: {error}')
        return False
    
    # Show warning if any
    if error:  # error contains warning message if validation passed
        print(f"⚠️  {error}")
    
    # Check admin privileges
    if not require_admin():
        log_firewall_change('block', ip, False, 'No admin privileges')
        return False
    
    if not _is_windows():
        log_firewall_change('block', ip, False, 'Not Windows OS')
        return False
    
    # Build command as list (no shell=True for security)
    cmd = [
        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
        f'name={name}', 'dir=in', 'action=block', f'remoteip={ip}'
    ]
    
    try:
        result = subprocess.call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        success = result == 0 or rule_exists(name)
        
        if success:
            log_firewall_change('block', ip, True)
            print(f"✅ Firewall rule added: Blocked {ip}")
        else:
            log_firewall_change('block', ip, False, f'netsh returned {result}')
            print(f"❌ Failed to add firewall rule for {ip}")
        
        return success
    except Exception as e:
        log_firewall_change('block', ip, False, str(e))
        print(f"❌ Exception adding firewall rule: {e}")
        return False


def remove_block_ip_rule(ip: str) -> bool:
    """Remove the inbound block rule for a remote IP. Returns True if success or not present."""
    # Sanitize IP
    ip = sanitize_ip(ip)
    if not ip:
        print(f"❌ Invalid IP after sanitization")
        return False
    
    # Basic IP validation (less strict for unblocking)
    is_safe, error = is_safe_to_block(ip)
    if not is_safe and error and "loopback" in str(error).lower():
        print(f"❌ Cannot unblock system IP: {ip}")
        return False
    
    # Check admin privileges
    if not require_admin():
        log_firewall_change('unblock', ip, False, 'No admin privileges')
        return False
    
    if not _is_windows():
        log_firewall_change('unblock', ip, False, 'Not Windows OS')
        return False
    
    # Use safe rule name for IPv6/CIDR compatibility
    name = _get_safe_rule_name(ip)
    
    # Build command as list (no shell=True for security)
    cmd = [
        'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
        f'name={name}', f'remoteip={ip}'
    ]
    
    try:
        result = subprocess.call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        success = result == 0 or not rule_exists(name)
        
        if success:
            log_firewall_change('unblock', ip, True)
            print(f"✅ Firewall rule removed: Unblocked {ip}")
        else:
            log_firewall_change('unblock', ip, False, f'netsh returned {result}')
            print(f"❌ Failed to remove firewall rule for {ip}")
        
        return success
    except Exception as e:
        log_firewall_change('unblock', ip, False, str(e))
        print(f"❌ Exception removing firewall rule: {e}")
        return False


def rule_exists(name: str) -> bool:
    if not _is_windows():
        return False
    try:
        # Use list form to avoid shell=True
        cmd = ['netsh', 'advfirewall', 'firewall', 'show', 'rule', f'name={name}']
        out = subprocess.check_output(
            cmd,
            stderr=subprocess.STDOUT,
            timeout=10
        ).decode(errors='ignore')
        return name in out and 'Enabled' in out
    except subprocess.CalledProcessError:
        return False
    except subprocess.TimeoutExpired:
        print(f"⚠️  Timeout checking rule: {name}")
        return False
    except OSError as e:
        print(f"⚠️  OS error checking rule {name}: {e}")
        return False


def list_app_rules() -> List[Dict[str, str]]:
    """List rules created by this application (prefix match)."""
    if not _is_windows():
        return []
    try:
        # Use list form to avoid shell=True
        cmd = ['netsh', 'advfirewall', 'firewall', 'show', 'rule', 'name=all']
        out = subprocess.check_output(
            cmd,
            stderr=subprocess.STDOUT,
            timeout=30
        ).decode(errors='ignore')
    except subprocess.CalledProcessError:
        return []
    except subprocess.TimeoutExpired:
        print("⚠️  Timeout listing firewall rules")
        return []
    except OSError as e:
        print(f"⚠️  OS error listing rules: {e}")
        return []

    rules: List[Dict[str, str]] = []
    current: Dict[str, str] = {}
    for line in out.splitlines():
        line = line.strip()
        if not line:
            # blank line separates rules
            # Check both 'Name' and 'Rule Name' keys
            rule_name = current.get('Name', '') or current.get('Rule Name', '')
            if current and rule_name.startswith(APP_PREFIX):
                current['Name'] = rule_name  # Normalize to 'Name' key
                rules.append(current)
            current = {}
            continue
        if ':' in line:
            key, val = [p.strip() for p in line.split(':', 1)]
            current[key] = val
    # Don't forget the last rule if no trailing blank line
    rule_name = current.get('Name', '') or current.get('Rule Name', '')
    if current and rule_name.startswith(APP_PREFIX):
        current['Name'] = rule_name
        rules.append(current)
    return rules


def ensure_block_ip(ip: str) -> bool:
    """Idempotently ensure a block rule for the given IP exists."""
    name = _get_safe_rule_name(ip)
    if rule_exists(name):
        return True
    return add_block_ip_rule(ip)


def ensure_unblock_ip(ip: str) -> bool:
    """Idempotently ensure a block rule for the given IP is removed."""
    name = _get_safe_rule_name(ip)
    if not rule_exists(name):
        return True
    return remove_block_ip_rule(ip)


def rollback_last_changes(count: int = 10) -> Dict[str, int]:
    """
    Rollback the last N firewall changes.
    Returns dict with success/failure counts.
    """
    if not require_admin():
        return {'error': 'No admin privileges'}
    
    try:
        if not os.path.exists(ROLLBACK_LOG):
            print("ℹ️  No rollback log found")
            return {'rolled_back': 0, 'failed': 0}
        
        with open(ROLLBACK_LOG, 'r') as f:
            log_data = json.load(f)
        
        # Get last N successful changes
        recent_changes = [entry for entry in log_data if entry.get('success', False)][-count:]
        
        rolled_back = 0
        failed = 0
        
        print(f"\n🔄 Rolling back last {len(recent_changes)} firewall changes...")
        
        for entry in reversed(recent_changes):
            action = entry.get('action')
            ip = entry.get('ip')
            
            # Reverse the action
            if action == 'block':
                # Was blocked, now unblock
                if remove_block_ip_rule(ip):
                    rolled_back += 1
                    print(f"  ✅ Rolled back: Unblocked {ip}")
                else:
                    failed += 1
                    print(f"  ❌ Failed to rollback: {ip}")
            elif action == 'unblock':
                # Was unblocked, now block
                if add_block_ip_rule(ip):
                    rolled_back += 1
                    print(f"  ✅ Rolled back: Blocked {ip}")
                else:
                    failed += 1
                    print(f"  ❌ Failed to rollback: {ip}")
        
        print(f"\n📊 Rollback complete: {rolled_back} succeeded, {failed} failed")
        return {'rolled_back': rolled_back, 'failed': failed}
        
    except Exception as e:
        print(f"❌ Rollback error: {e}")
        return {'error': str(e)}


def clear_all_app_rules() -> int:
    """
    Remove ALL firewall rules created by this application.
    Returns count of rules removed.
    """
    if not require_admin():
        print("❌ Admin privileges required to clear rules")
        return 0
    
    rules = list_app_rules()
    removed = 0
    
    print(f"\n🧹 Clearing {len(rules)} firewall rules...")
    
    for rule in rules:
        name = rule.get('Name', '')
        if name.startswith(APP_PREFIX):
            try:
                # Use list form - NO shell=True for security
                cmd = [
                    'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                    f'name={name}'
                ]
                result = subprocess.call(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                if result == 0:
                    removed += 1
                    print(f"  ✅ Removed: {name}")
                else:
                    print(f"  ❌ Failed to remove: {name}")
            except Exception as e:
                print(f"  ❌ Error removing {name}: {e}")
    
    print(f"\n📊 Cleared {removed}/{len(rules)} rules")
    return removed
