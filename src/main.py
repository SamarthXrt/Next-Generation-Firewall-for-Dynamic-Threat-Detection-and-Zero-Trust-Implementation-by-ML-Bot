"""
Firewall ML IDS - Real-Time Network Monitoring and Feature Extraction
Main GUI application with:
- Real-time network traffic monitoring
- Feature extraction for ML models
- Known attack detection (supervised learning)
- Unknown attack detection (anomaly detection)
- Attack logging and database storage
"""

import warnings
from sklearn.exceptions import InconsistentVersionWarning
warnings.filterwarnings("ignore", category=InconsistentVersionWarning)

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import pandas as pd
import os
import joblib
import pickle
import numpy as np
import threading
from datetime import datetime
import subprocess
import scapy.all as scapy
import ipaddress
import time
from collections import defaultdict
import csv
import socket
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import config               
from attack_logger import AttackLogger
import auto_block
import firewall_manager
import notifier
from gui import FirewallMLGUI
from logger import detection_logger, firewall_logger, error_logger
from validators import validate_ip, is_safe_to_block

# Payload inspection engine (for deep packet inspection when threat >= threshold)
try:
    from payload_engine import PayloadEngine, get_payload_engine, inspect_packet_payload
    PAYLOAD_ENGINE_AVAILABLE = True
except ImportError:
    PAYLOAD_ENGINE_AVAILABLE = False
    print("Warning: payload_engine not available. Deep packet inspection disabled.")

# Alert Bot for intelligent notifications
try:
    from bot.alert_bot import get_alert_bot, AlertBot
    ALERT_BOT_AVAILABLE = True
except ImportError:
    ALERT_BOT_AVAILABLE = False
    print("Warning: alert_bot not available. Alert notifications disabled.")

# Lightweight fallback for BooleanVar when running headless (no Tk root)
class SimpleBoolVar:
    def __init__(self, value=False):
        self._v = bool(value)
    def get(self):
        return bool(self._v)
    def set(self, v):
        self._v = bool(v)


class RateLimiter:
    """Simple rate limiter to prevent log spam."""
    def __init__(self, max_per_second: int = 10):
        self.max_per_second = max_per_second
        self.timestamps = []
        self.lock = threading.Lock()
    
    def allow(self) -> bool:
        """Return True if action is allowed, False if rate limited."""
        now = time.time()
        with self.lock:
            # Remove timestamps older than 1 second
            self.timestamps = [t for t in self.timestamps if now - t < 1.0]
            if len(self.timestamps) < self.max_per_second:
                self.timestamps.append(now)
                return True
            return False


class PacketQueue:
    """Thread-safe packet queue for async processing to prevent drops."""
    def __init__(self, maxsize: int = 1000):
        import queue
        self.queue = queue.Queue(maxsize=maxsize)
        self.dropped = 0
        self.processed = 0
        self.lock = threading.Lock()
    
    def put(self, packet) -> bool:
        """Add packet to queue. Returns False if queue is full (packet dropped)."""
        try:
            self.queue.put_nowait(packet)
            return True
        except Exception:
            with self.lock:
                self.dropped += 1
            return False
    
    def get(self, timeout: float = 0.1):
        """Get packet from queue. Returns None if empty."""
        try:
            pkt = self.queue.get(timeout=timeout)
            with self.lock:
                self.processed += 1
            return pkt
        except Exception:
            return None
    
    def stats(self) -> dict:
        """Get queue statistics."""
        with self.lock:
            return {
                'queued': self.queue.qsize(),
                'processed': self.processed,
                'dropped': self.dropped
            }


class FirewallMLApp:
    """Core application logic for Firewall ML IDS."""

    def __init__(self, result_text, autoblock_var=None):
        self.logger = AttackLogger(config.DATABASE_FILE)
        self.config = config
        self.monitoring = False
        self.result_text = result_text  # Initialize result_text (can be a Tk Text or a headless stub)
        try:
            self.autoblock_var = autoblock_var if autoblock_var is not None else tk.BooleanVar(value=False)
        except Exception:
            # Fallback when Tk root is not available
            self.autoblock_var = autoblock_var if autoblock_var is not None else SimpleBoolVar(False)
        self.models = None
        self.flow_table = {}
        self.portscan_tracker = defaultdict(dict)
        self.src_window = defaultdict(lambda: {'ports': {}, 'dsts': {}, 'events': []})
        # Live counters and UI hook
        self.total_packets = 0
        self.benign_packets = 0
        self.threats_detected = 0
        self.blocked_ips_count = 0
        self.gui_update_counters = None  # set to gui.update_counters by main
        self._last_ui_update = 0.0
        self.gui_add_packet_row = None  # set to gui.add_packet_row by main
        self.gui_add_payload_event = None  # set to gui.add_payload_inspection_event by main
        # Feature export state
        self.export_features = False
        self.export_path = None
        self.export_header_written = False
        self.export_header = None
        self.export_lock = threading.Lock()
        self.export_buffer = []  # Buffer for batched CSV writes
        self.export_buffer_size = 100  # Flush every N rows
        # Rate limiter for logging (prevents log spam)
        max_log_rate = int(getattr(config, 'MAX_LOG_RATE', 10))
        self.log_rate_limiter = RateLimiter(max_per_second=max_log_rate)
        # Packet processing queue for async processing (prevents drops)
        queue_size = int(getattr(config, 'PACKET_QUEUE_SIZE', 1000))
        self.packet_queue = PacketQueue(maxsize=queue_size)
        self.use_async_processing = True  # Enable async packet processing
        self.load_models()
        self._load_payload_model()  # Load payload model for deep packet inspection
        self._sniffers = []
        # Flow aggregation (windowed)
        self.flow_agg = {}
        self.flow_lock = threading.Lock()
        self.local_ips = set()
        try:
            self._refresh_local_ips()
        except Exception as e:
            error_logger.error(f"Failed to refresh local IPs: {e}")
        self.trusted_networks = []
        try:
            for cidr in getattr(self.config, 'TRUSTED_NETWORKS', []) or []:
                try:
                    self.trusted_networks.append(ipaddress.ip_network(cidr, strict=False))
                except Exception as e:
                    error_logger.warning(f"Invalid CIDR in TRUSTED_NETWORKS: {cidr} - {e}")
                    continue
        except Exception as e:
            error_logger.error(f"Failed to load trusted networks: {e}")

        # Initialize Alert Bot for intelligent notifications
        self.alert_bot = None
        if ALERT_BOT_AVAILABLE:
            try:
                self.alert_bot = get_alert_bot(config, self.logger)
                if self.alert_bot:
                    self.alert_bot.start()
                    detection_logger.info("Alert Bot initialized and started")
            except Exception as e:
                error_logger.warning(f"Failed to initialize Alert Bot: {e}")

    def _refresh_local_ips(self):
        """Populate local IP addresses for forward/backward inference."""
        ips = set()
        try:
            for iface in scapy.get_if_list():
                try:
                    addr = scapy.get_if_addr(iface)
                    if addr and addr != '0.0.0.0':
                        ips.add(addr)
                except Exception as e:
                    error_logger.debug(f"Failed to get address for interface {iface}: {e}")
                    continue
        except Exception as e:
            error_logger.warning(f"Failed to enumerate network interfaces: {e}")
        try:
            hostname = socket.gethostname()
            for a in socket.gethostbyname_ex(hostname)[2]:
                ips.add(a)
        except Exception as e:
            error_logger.warning(f"Failed to resolve local hostname IPs: {e}")
        if ips:
            self.local_ips = ips

    def _is_trusted_ip(self, ip_str: str) -> bool:
        """Check if IP is trusted (only loopback and local machine IPs).
        
        NOTE: Private IPs from OTHER devices on LAN are NOT trusted,
        so attacks from LAN devices will be detected.
        """
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            # Only trust loopback (127.x.x.x) - NOT all private IPs!
            if ip_obj.is_loopback:
                return True
            # Trust only THIS machine's IPs (not all LAN devices)
            if ip_str in self.local_ips:
                return True
            # Link-local (169.254.x.x) is auto-config, usually safe
            if ip_obj.is_link_local:
                return True
        except Exception as e:
            error_logger.warning(f"Failed to parse IP {ip_str}: {e}")
            return False
        return False

    def _flush_export_buffer(self):
        """Flush buffered CSV rows to disk. Call with export_lock held."""
        if not self.export_buffer or not self.export_path:
            return
        
        try:
            # Establish header on first write
            if not self.export_header:
                if self.export_buffer:
                    self.export_header = list(self.export_buffer[0].keys())
            
            write_header = not self.export_header_written
            with open(self.export_path, 'a', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=self.export_header)
                if write_header:
                    writer.writeheader()
                    self.export_header_written = True
                writer.writerows(self.export_buffer)
            
            self.export_buffer.clear()
        except Exception as e:
            error_logger.error(f"CSV export flush error: {e}")

    def _ui_insert(self, text: str, tag: str = "info"):
        try:
            if self.result_text is None:
                return
            if hasattr(self.result_text, 'after'):
                self.result_text.after(0, lambda t=text, g=tag: (self.result_text.insert(tk.END, t, g), getattr(self.result_text, 'see', lambda *_: None)(tk.END)))
            else:
                self.result_text.insert(tk.END, text, tag)
                try:
                    self.result_text.see(tk.END)
                except Exception as e:
                    # This is expected in some GUI states, only log at debug level
                    error_logger.debug(f"Failed to scroll to end: {e}")
        except Exception as e:
            error_logger.error(f"Failed to insert text to UI: {e}")

    def _prune_dicts(self):
        now = time.time()
        # Prune flow_table
        for k in list(self.flow_table.keys()):
            if now - self.flow_table[k].get('last_update', now) > 60:  # 1 min
                del self.flow_table[k]
        # Prune portscan_tracker
        for k in list(self.portscan_tracker.keys()):
            if not self.portscan_tracker[k] or (now - max(self.portscan_tracker[k].values(), default=now)) > 60:
                del self.portscan_tracker[k]
        # Prune src_window
        for k in list(self.src_window.keys()):
            if not self.src_window[k]['events'] or (now - self.src_window[k]['events'][-1][0]) > 60:
                del self.src_window[k]
        # Prune flow_agg (already handled in _flow_inference_loop)

    def start_monitoring(self):
        """Start monitoring logic."""
        print("Monitoring started...")
        try:
            self.monitoring = True
            threading.Thread(target=self.monitor_network, daemon=True).start()
        except Exception as e:
            print(f"Failed to start monitoring: {e}")

    def stop_monitoring(self):
        """Stop monitoring logic."""
        print("Monitoring stopped...")
        self.monitoring = False
        try:
            for sn in getattr(self, '_sniffers', []) or []:
                try:
                    sn.stop()
                except Exception as e:
                    error_logger.warning(f"Failed to stop sniffer: {e}")
        except Exception as e:
            error_logger.error(f"Error stopping sniffers: {e}")

    def load_models(self):
        """Load ML models with backward compatibility for key names."""
        try:
            if os.path.exists(self.config.MODEL_FILE):
                bundle = joblib.load(self.config.MODEL_FILE)
                if isinstance(bundle, dict):
                    # ====================================================
                    # BACKWARD COMPATIBILITY FIX
                    # Handle both 'supervised' and 'supervised_model' keys
                    # ====================================================
                    # Normalize supervised model key
                    if 'supervised_model' in bundle and 'supervised' not in bundle:
                        bundle['supervised'] = bundle['supervised_model']
                    elif 'supervised' in bundle and 'supervised_model' not in bundle:
                        bundle['supervised_model'] = bundle['supervised']
                    
                    # Normalize unsupervised model key
                    if 'unsupervised_model' in bundle and 'unsupervised' not in bundle:
                        bundle['unsupervised'] = bundle['unsupervised_model']
                    elif 'unsupervised' in bundle and 'unsupervised_model' not in bundle:
                        bundle['unsupervised_model'] = bundle['unsupervised']
                    
                    # Check for required keys (using new naming convention)
                    required = ['scaler', 'supervised', 'unsupervised', 'label_encoder']
                    if all(k in bundle for k in required):
                        # Model integrity check
                        expected_features = getattr(self.config, 'FLOW_MODEL_EXPECTED_FEATURES', 17)
                        actual_features = len(bundle.get('feature_columns', []))
                        if actual_features > 0 and actual_features != expected_features:
                            if self.result_text:
                                self.result_text.insert(tk.END, f"⚠️ Model feature mismatch: expected {expected_features}, got {actual_features}\n", "warning")
                        
                        self.models = bundle
                        if self.result_text:
                            self.result_text.insert(tk.END, "✅ Models loaded successfully.\n", "info")
                            # Display model info
                            try:
                                classes = list(self.models['label_encoder'].classes_)
                                self.result_text.insert(tk.END, f"   Attack types: {len(classes)} ({', '.join(classes[:5])}...)\n", "info")
                                self.result_text.insert(tk.END, f"   Features: {actual_features or expected_features}\n", "info")
                            except Exception as e:
                                error_logger.debug(f"Failed to display model info: {e}")
                    else:
                        self.models = None
                        if self.result_text:
                            missing = [k for k in required if k not in bundle]
                            self.result_text.insert(tk.END, f"❌ Model file missing components: {missing}. Detection disabled.\n", "info")
                else:
                    self.models = None
                    if self.result_text:
                        self.result_text.insert(tk.END, "❌ Invalid model file format. Detection disabled.\n", "info")
            else:
                self.models = None
                if self.result_text:
                    self.result_text.insert(tk.END, f"❌ Model file not found: {self.config.MODEL_FILE}\n", "info")
        except Exception as e:
            self.models = None
            if self.result_text:
                self.result_text.insert(tk.END, f"❌ Error loading models: {e}\n", "info")
            print(f"Model loading error: {e}")

    def _load_payload_model(self):
        """Load payload model for deep packet inspection."""
        if not PAYLOAD_ENGINE_AVAILABLE:
            if self.result_text:
                try:
                    self.result_text.insert(tk.END, "⚠️ Payload engine not available. Deep inspection disabled.\n", "info")
                except:
                    pass
            return
        
        enable_payload = getattr(self.config, 'ENABLE_PAYLOAD_INSPECTION', True)
        if not enable_payload:
            if self.result_text:
                try:
                    self.result_text.insert(tk.END, "ℹ️ Payload inspection disabled in config.\n", "info")
                except:
                    pass
            return
        
        try:
            payload_engine = get_payload_engine()
            payload_model_path = getattr(self.config, 'PAYLOAD_MODEL_FILE', None)
            
            if payload_model_path and os.path.exists(payload_model_path):
                if payload_engine.load_model():
                    if self.result_text:
                        try:
                            info = payload_engine.get_model_info()
                            self.result_text.insert(tk.END, "✅ Payload model loaded for deep inspection.\n", "info")
                            self.result_text.insert(tk.END, f"   Payload attack types: {len(info.get('attack_types', []))}\n", "info")
                            threshold = getattr(self.config, 'PAYLOAD_INSPECTION_THRESHOLD', 20)
                            self.result_text.insert(tk.END, f"   Triggers when threat level ≥ {threshold}\n", "info")
                        except:
                            pass
                else:
                    if self.result_text:
                        try:
                            self.result_text.insert(tk.END, "⚠️ Failed to load payload model.\n", "info")
                        except:
                            pass
            else:
                if self.result_text:
                    try:
                        self.result_text.insert(tk.END, f"ℹ️ Payload model not found. Train with: python train_payload_model.py\n", "info")
                    except:
                        pass
        except Exception as e:
            print(f"Payload model loading error: {e}")
            if self.result_text:
                try:
                    self.result_text.insert(tk.END, f"⚠️ Payload model error: {e}\n", "info")
                except:
                    pass

    def _show_df_window(self, title: str, df: pd.DataFrame):
        """Show DataFrame in a themed popup window."""
        try:
            # Get parent window and theme
            parent = None
            theme = {'bg_primary': '#0a0e1a', 'bg_secondary': '#1a1f2e', 'bg_tertiary': '#2a3441',
                    'accent_primary': '#00ff88', 'text_primary': '#e0e6ed'}
            
            try:
                if self.result_text is not None:
                    parent = self.result_text.winfo_toplevel()
            except Exception as e:
                error_logger.debug(f"Failed to get parent window: {e}")
            
            # Create themed window
            win = tk.Toplevel(master=parent) if parent else tk.Toplevel()
            win.title(f"🛡️ {title}")
            win.geometry("1000x600")
            win.configure(bg=theme['bg_primary'])
            
            try:
                win.lift()
                win.focus_force()
            except Exception as e:
                error_logger.debug(f"Failed to focus window: {e}")
            
            # Header
            header = tk.Frame(win, bg=theme['bg_secondary'], height=60)
            header.pack(fill=tk.X, padx=10, pady=10)
            header.pack_propagate(False)
            
            tk.Label(header, text=f"📊 {title}", font=("Orbitron", 16, "bold"),
                    fg=theme['accent_primary'], bg=theme['bg_secondary']).pack(pady=15)
            
            # Content frame
            content = tk.Frame(win, bg=theme['bg_primary'])
            content.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
            
            # Table frame with border
            table_frame = tk.Frame(content, bg=theme['bg_tertiary'], relief='solid', bd=2)
            table_frame.pack(fill=tk.BOTH, expand=True)
            
            # Treeview
            cols = list(df.columns) if df is not None and not df.empty else ["Info"]
            tree = ttk.Treeview(table_frame, columns=cols, show="headings", style="Cyber.Treeview")
            
            for c in cols:
                tree.heading(c, text=c)
                width = 150 if len(cols) < 8 else 120
                tree.column(c, width=width, anchor='w')
            
            # Scrollbars
            vsb = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview)
            hsb = ttk.Scrollbar(table_frame, orient="horizontal", command=tree.xview)
            tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
            
            tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=2, pady=2)
            vsb.pack(side=tk.RIGHT, fill=tk.Y)
            hsb.pack(side=tk.BOTTOM, fill=tk.X)
            
            # Populate data
            try:
                max_rows = 500
                if df is not None and not df.empty:
                    for _, row in df.head(max_rows).iterrows():
                        vals = [str(row.get(c, "")) for c in cols]
                        tree.insert('', tk.END, values=vals)
                else:
                    tree.insert('', tk.END, values=["No data to display."])
            except Exception as e:
                error_logger.debug(f"Failed to populate data window: {e}")
            
            # Footer with close button
            footer = tk.Frame(win, bg=theme['bg_primary'])
            footer.pack(fill=tk.X, padx=10, pady=(0, 10))
            
            close_btn = tk.Button(footer, text="✖ Close", command=win.destroy,
                                 bg=theme['accent_primary'], fg=theme['bg_primary'],
                                 font=("Consolas", 10, "bold"), relief='solid', bd=2,
                                 width=15, cursor='hand2')
            close_btn.pack(side=tk.RIGHT)
            
        except Exception as e:
            self._ui_insert(f"Error showing window: {e}\n", "info")

    def monitor_network(self):
        """Monitor network traffic in real-time - FLOW-BASED DETECTION."""
        def process_packet(packet):
            if not self.monitoring:
                return False  # Stop sniffing

            try:
                # Only process IPv4 packets; skip others (e.g., ARP, IPv6) to avoid N/A values
                if scapy.IP not in packet:
                    return

                # Extract packet details (guaranteed IP)
                src_ip = packet[scapy.IP].src
                dst_ip = packet[scapy.IP].dst
                protocol = int(packet[scapy.IP].proto)
                pkt_size = len(packet)
                internal_comm = False
                try:
                    internal_comm = self._is_trusted_ip(src_ip) and self._is_trusted_ip(dst_ip)
                except Exception:
                    internal_comm = False

                # Precompute ports if present
                sport = None
                dport = None
                if protocol == 6 and scapy.TCP in packet:
                    sport = int(packet[scapy.TCP].sport)
                    dport = int(packet[scapy.TCP].dport)
                elif protocol == 17 and scapy.UDP in packet:
                    sport = int(packet[scapy.UDP].sport)
                    dport = int(packet[scapy.UDP].dport)
                # Protocol name for display
                try:
                    proto_name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(protocol, str(protocol))
                except Exception:
                    proto_name = str(protocol)

                if not self.models:
                    if self.log_rate_limiter.allow():
                        self._ui_insert("Detection disabled: models not loaded.\n", "info")
                        self._ui_insert(f"Packet: {src_ip}{':' + str(sport) if sport is not None else ''} -> {dst_ip}{':' + str(dport) if dport is not None else ''} | Protocol: {proto_name} | Size: {pkt_size} bytes\n", "info")
                    self.total_packets += 1
                    try:
                        if self.result_text and hasattr(self.result_text, 'after'):
                            ts = datetime.now().strftime('%H:%M:%S')
                            si = str(sport) if sport is not None else ""
                            di = str(dport) if dport is not None else ""
                            if self.gui_add_packet_row:
                                self.result_text.after(0, lambda: self.gui_add_packet_row(ts, src_ip, dst_ip, proto_name, pkt_size, si, di, "DISABLED", "monitoring"))
                            if hasattr(self, 'gui_add_packet_row_live') and callable(self.gui_add_packet_row_live):
                                self.result_text.after(0, lambda: self.gui_add_packet_row_live(ts, src_ip, dst_ip, proto_name, pkt_size, si, di, "DISABLED", "monitoring"))
                    except Exception as e:
                        error_logger.debug(f"GUI packet row update failed: {e}")
                    now_ts = time.time()
                    try:
                        if (now_ts - self._last_ui_update) > 0.5 and self.gui_update_counters and self.result_text:
                            total = int(self.total_packets)
                            benign = int(self.benign_packets)
                            threats = int(self.threats_detected)
                            blocked = int(self.blocked_ips_count)
                            if hasattr(self.result_text, 'after'):
                                self.result_text.after(0, lambda t=total, b=benign, th=threats, bl=blocked: self.gui_update_counters(t, b, th, bl))
                            else:
                                self.gui_update_counters(total, benign, threats, blocked)
                            self._last_ui_update = now_ts
                    except Exception as e:
                        error_logger.debug(f"GUI counter update failed: {e}")
                    return

                try:
                    dst_addr = ipaddress.ip_address(dst_ip)
                    if dst_addr.is_multicast or str(dst_addr) == "255.255.255.255" or dst_ip.endswith(".255") or dst_ip == "224.0.0.251":
                        if self.log_rate_limiter.allow():
                            self._ui_insert(f"Packet: {src_ip}{':' + str(sport) if sport is not None else ''} -> {dst_ip}{':' + str(dport) if dport is not None else ''} | Protocol: {proto_name} | Size: {pkt_size} bytes\n", "info")
                        return
                except Exception as e:
                    error_logger.debug(f"Failed to check multicast/broadcast: {e}")

                # Display packet details in the GUI (rate-limited to prevent spam)
                try:
                    if self.log_rate_limiter.allow():
                        self._ui_insert(f"Packet: {src_ip}{':' + str(sport) if sport is not None else ''} -> {dst_ip}{':' + str(dport) if dport is not None else ''} | Protocol: {proto_name} | Size: {pkt_size} bytes\n", "info")
                except Exception as e:
                    error_logger.debug(f"Failed to display packet info: {e}")
                # Update counters
                self.total_packets += 1

                now = time.time()
                # sport/dport already computed

                flow_key = (src_ip, dst_ip, sport, dport, protocol)
                if flow_key not in self.flow_table:
                    self.flow_table[flow_key] = {
                        'start': now,
                        'last_update': now,  # Track last packet time
                        'orig': src_ip,
                        'tot_fwd_pkts': 0,
                        'tot_bwd_pkts': 0,
                        'totlen_fwd_pkts': 0,
                        'totlen_bwd_pkts': 0,
                        # Timing/IAT tracking
                        'last_fwd_ts': None,
                        'last_bwd_ts': None,
                        'fwd_iat_count': 0,
                        'fwd_iat_mean': 0.0,
                        'fwd_iat_M2': 0.0,
                        'bwd_iat_count': 0,
                        'bwd_iat_mean': 0.0,
                        'bwd_iat_M2': 0.0,
                        # TCP flags
                        'syn_count': 0,
                        'synack_count': 0,
                        'rst_count': 0,
                        'fin_count': 0,
                        # TTL aggregates
                        'ttl_sum': 0.0,
                        'ttl_count': 0,
                        # DNS/ICMP counters
                        'dns_query_count': 0,
                        'dns_qtype_1_A': 0,
                        'dns_qtype_28_AAAA': 0,
                        'dns_qtype_16_TXT': 0,
                        'icmp_type_8': 0,
                        'icmp_type_3': 0,
                    }
                flow = self.flow_table[flow_key]
                flow['last_update'] = now  # Update on every packet
                if src_ip == flow['orig']:
                    flow['tot_fwd_pkts'] += 1
                    flow['totlen_fwd_pkts'] += pkt_size
                    # IAT update (forward)
                    if flow['last_fwd_ts'] is not None:
                        dt = max(0.0, now - flow['last_fwd_ts'])
                        flow['fwd_iat_count'] += 1
                        # Welford's online algorithm for mean/std
                        delta = dt - flow['fwd_iat_mean']
                        flow['fwd_iat_mean'] += delta * (1.0 / flow['fwd_iat_count'])
                        delta2 = dt - flow['fwd_iat_mean']
                        flow['fwd_iat_M2'] += delta * delta2
                    flow['last_fwd_ts'] = now
                else:
                    flow['tot_bwd_pkts'] += 1
                    flow['totlen_bwd_pkts'] += pkt_size
                    # IAT update (backward)
                    if flow['last_bwd_ts'] is not None:
                        dt = max(0.0, now - flow['last_bwd_ts'])
                        flow['bwd_iat_count'] += 1
                        delta = dt - flow['bwd_iat_mean']
                        flow['bwd_iat_mean'] += delta * (1.0 / flow['bwd_iat_count'])
                        delta2 = dt - flow['bwd_iat_mean']
                        flow['bwd_iat_M2'] += delta * delta2
                    flow['last_bwd_ts'] = now
                flow_duration = max(1.0, now - flow['start'])

                # TCP flags and TTL
                if scapy.IP in packet:
                    ttl_val = getattr(packet[scapy.IP], 'ttl', None)
                    if ttl_val is not None:
                        flow['ttl_sum'] += float(ttl_val)
                        flow['ttl_count'] += 1
                if scapy.TCP in packet:
                    flags = int(packet[scapy.TCP].flags)
                    syn = (flags & 0x02) != 0
                    ack = (flags & 0x10) != 0
                    rst = (flags & 0x04) != 0
                    fin = (flags & 0x01) != 0
                    if syn and not ack:
                        flow['syn_count'] += 1
                    if syn and ack:
                        flow['synack_count'] += 1
                    if rst:
                        flow['rst_count'] += 1
                    if fin:
                        flow['fin_count'] += 1

                # DNS counters (queries, simple qtype counts)
                try:
                    if scapy.DNS in packet:
                        dns_layer = packet[scapy.DNS]
                        if getattr(dns_layer, 'qr', 0) == 0:  # query
                            flow['dns_query_count'] += 1
                            qd = getattr(dns_layer, 'qd', None)
                            if qd is not None:
                                qtype = int(getattr(qd, 'qtype', 0))
                                if qtype == 1:
                                    flow['dns_qtype_1_A'] += 1
                                elif qtype == 28:
                                    flow['dns_qtype_28_AAAA'] += 1
                                elif qtype == 16:
                                    flow['dns_qtype_16_TXT'] += 1
                except Exception as e:
                    error_logger.debug(f"DNS parsing error: {e}")

                # ICMP counters
                try:
                    if scapy.ICMP in packet:
                        icmp_t = int(getattr(packet[scapy.ICMP], 'type', 0))
                        if icmp_t == 8:
                            flow['icmp_type_8'] += 1
                        elif icmp_t == 3:
                            flow['icmp_type_3'] += 1
                except Exception as e:
                    error_logger.debug(f"ICMP parsing error: {e}")

                # Per-source sliding window stats (unique dst ports/ips and per-src rates)
                try:
                    window = int(getattr(self.config, 'PORTSCAN_WINDOW_SECONDS', 20))
                    src_stats = self.src_window[src_ip]
                    # Update ports and destinations timestamps
                    if dport is not None:
                        src_stats['ports'][dport] = now
                    src_stats['dsts'][dst_ip] = now
                    # Update packet events list (timestamp, bytes)
                    src_stats['events'].append((now, pkt_size))
                    # Prune old entries
                    cutoff = now - window
                    # prune ports
                    to_del_p = [p for p, t in src_stats['ports'].items() if t < cutoff]
                    for p in to_del_p:
                        del src_stats['ports'][p]
                    # prune dsts
                    to_del_d = [d for d, t in src_stats['dsts'].items() if t < cutoff]
                    for d in to_del_d:
                        del src_stats['dsts'][d]
                    # prune events
                    while src_stats['events'] and src_stats['events'][0][0] < cutoff:
                        src_stats['events'].pop(0)
                    # Compute per-source derived stats
                    src_unique_ports = len(src_stats['ports'])
                    src_unique_dsts = len(src_stats['dsts'])
                    ev_count = len(src_stats['events'])
                    ev_bytes = sum(b for _, b in src_stats['events'])
                    src_pkts_per_s = float(ev_count) / max(1e-3, window)
                    src_bytes_per_s = float(ev_bytes) / max(1e-3, window)
                    scan_rate = float(src_unique_ports) / max(1e-3, window)
                    fanout = float(src_unique_dsts) / max(1e-3, window)
                except Exception as e:
                    error_logger.debug(f"Per-source stats error: {e}")
                    src_unique_ports = 0
                    src_unique_dsts = 0
                    src_pkts_per_s = 0.0
                    src_bytes_per_s = 0.0
                    scan_rate = 0.0
                    fanout = 0.0

                # Compute derived features (minimal upgrade set)
                dur_s = max(1e-3, flow_duration)
                fwd_pkts_per_s = float(flow['tot_fwd_pkts']) / dur_s
                bwd_pkts_per_s = float(flow['tot_bwd_pkts']) / dur_s
                fwd_bytes_per_s = float(flow['totlen_fwd_pkts']) / dur_s
                bwd_bytes_per_s = float(flow['totlen_bwd_pkts']) / dur_s
                avg_fwd_pkt_size = float(flow['totlen_fwd_pkts']) / max(1, flow['tot_fwd_pkts'])
                avg_bwd_pkt_size = float(flow['totlen_bwd_pkts']) / max(1, flow['tot_bwd_pkts'])
                pkt_ratio = (float(flow['tot_fwd_pkts']) + 1.0) / (float(flow['tot_bwd_pkts']) + 1.0)
                byte_ratio = (float(flow['totlen_fwd_pkts']) + 1.0) / (float(flow['totlen_bwd_pkts']) + 1.0)
                fwd_iat_std = 0.0
                if flow['fwd_iat_count'] > 1:
                    fwd_iat_std = float((flow['fwd_iat_M2'] / (flow['fwd_iat_count'] - 1)) ** 0.5)
                bwd_iat_std = 0.0
                if flow['bwd_iat_count'] > 1:
                    bwd_iat_std = float((flow['bwd_iat_M2'] / (flow['bwd_iat_count'] - 1)) ** 0.5)
                ttl_mean = float(flow['ttl_sum'] / flow['ttl_count']) if flow['ttl_count'] > 0 else 0.0

                # Handshake failure proxy: SYN without SYN-ACK ratio
                failed_handshake_rate = 0.0
                if flow['syn_count'] > 0:
                    failed_handshake_rate = max(0.0, float(flow['syn_count'] - flow['synack_count'])) / float(flow['syn_count'])

                feature_dict = {
                    'flow_duration': float(flow_duration * 1000.0),
                    'tot_fwd_pkts': float(flow['tot_fwd_pkts']),
                    'tot_bwd_pkts': float(flow['tot_bwd_pkts']),
                    'totlen_fwd_pkts': float(flow['totlen_fwd_pkts']),
                    'totlen_bwd_pkts': float(flow['totlen_bwd_pkts']),
                    'protocol': float(protocol),
                    # Derived minimal set
                    'fwd_pkts_per_s': float(fwd_pkts_per_s),
                    'bwd_pkts_per_s': float(bwd_pkts_per_s),
                    'fwd_bytes_per_s': float(fwd_bytes_per_s),
                    'bwd_bytes_per_s': float(bwd_bytes_per_s),
                    'avg_fwd_pkt_size': float(avg_fwd_pkt_size),
                    'avg_bwd_pkt_size': float(avg_bwd_pkt_size),
                    'pkt_ratio': float(pkt_ratio),
                    'byte_ratio': float(byte_ratio),
                    # IATs
                    'fwd_iat_mean': float(flow['fwd_iat_mean']),
                    'fwd_iat_std': float(fwd_iat_std),
                    'bwd_iat_mean': float(flow['bwd_iat_mean']),
                    'bwd_iat_std': float(bwd_iat_std),
                    # TCP flags
                    'syn_count': float(flow['syn_count']),
                    'synack_count': float(flow['synack_count']),
                    'rst_count': float(flow['rst_count']),
                    'fin_count': float(flow['fin_count']),
                    'failed_handshake_rate': float(failed_handshake_rate),
                    # TTL
                    'ttl_mean': float(ttl_mean),
                    # Per-source sliding window
                    'src_unique_dst_ports': float(src_unique_ports),
                    'src_unique_dst_ips': float(src_unique_dsts),
                    'src_scan_rate': float(scan_rate),
                    'src_fanout': float(fanout),
                    'src_pkts_per_s': float(src_pkts_per_s),
                    'src_bytes_per_s': float(src_bytes_per_s),
                    # DNS
                    'dns_query_count': float(flow['dns_query_count']),
                    'dns_qtype_A_count': float(flow['dns_qtype_1_A']),
                    'dns_qtype_AAAA_count': float(flow['dns_qtype_28_AAAA']),
                    'dns_qtype_TXT_count': float(flow['dns_qtype_16_TXT']),
                    # ICMP
                    'icmp_type_8_count': float(flow['icmp_type_8']),
                    'icmp_type_3_count': float(flow['icmp_type_3']),
                }

                # Select features based on model's expected columns for compatibility
                desired_cols = None
                try:
                    if self.models and 'feature_columns' in self.models:
                        desired_cols = list(self.models['feature_columns'])
                except Exception:
                    desired_cols = None
                if not desired_cols:
                    # Fallback to the 17 features the pretrained model expects
                    desired_cols = ['flow_duration', 'tot_fwd_pkts', 'tot_bwd_pkts', 'totlen_fwd_pkts', 'totlen_bwd_pkts',
                                   'fwd_pkts_per_s', 'bwd_pkts_per_s', 'avg_fwd_pkt_size', 'avg_bwd_pkt_size',
                                   'fwd_iat_mean', 'fwd_iat_std', 'bwd_iat_mean', 'bwd_iat_std',
                                   'syn_count', 'synack_count', 'rst_count', 'fin_count']

                features = np.array([float(feature_dict.get(k, 0.0)) for k in desired_cols], dtype=float).reshape(1, -1)

                # Inline per-packet inference (kept for immediate UI feedback)
                scaled_features = self.models['scaler'].transform(features)
                supervised_model = self.models['supervised']
                supervised_pred = supervised_model.predict(scaled_features)
                supervised_label = self.models['label_encoder'].inverse_transform(supervised_pred)[0]
                pred_conf = 1.0
                try:
                    if hasattr(supervised_model, 'predict_proba'):
                        proba = supervised_model.predict_proba(scaled_features)[0]
                        pred_conf = float(np.max(proba))
                except Exception:
                    pred_conf = 0.5

                anomaly_score = self.models['unsupervised'].decision_function(scaled_features)
                try:
                    anomaly_score = float(anomaly_score if np.isscalar(anomaly_score) else anomaly_score[0])
                except Exception:
                    anomaly_score = 0.0
                # IsolationForest: negative scores = anomalies, positive = normal
                # Only flag as anomaly if score crosses configured threshold
                thr = float(getattr(self.config, 'UNKNOWN_ATTACK_THRESHOLD', -0.1))
                is_anomalous = bool(getattr(self.config, 'ENABLE_ANOMALY_DETECTION', True)) and anomaly_score < thr

                # Apply gating logic with confidence threshold
                min_conf = float(getattr(self.config, 'MIN_PREDICTION_CONFIDENCE', 0.4))
                
                # Check if there's a strong attack prediction even if BENIGN is top
                if supervised_label == "BENIGN" and hasattr(supervised_model, 'predict_proba'):
                    proba = supervised_model.predict_proba(scaled_features)[0]
                    # Get top 2 predictions
                    top_2_idx = np.argsort(proba)[-2:][::-1]
                    top_1_class = self.models['label_encoder'].classes_[top_2_idx[0]]
                    top_2_class = self.models['label_encoder'].classes_[top_2_idx[1]]
                    top_1_conf = proba[top_2_idx[0]]
                    top_2_conf = proba[top_2_idx[1]]
                    
                    # Only use second prediction if BENIGN confidence is low and attack confidence is strong
                    # Tightened to reduce false positives (e.g., normal traffic flagged as brute-force)
                    min_attack_conf = max(0.5, float(getattr(self.config, 'MIN_ATTACK_CONFIDENCE', 0.5)))
                    if top_1_class == "BENIGN" and top_1_conf < 0.7 and top_2_conf > min_attack_conf:
                        supervised_label = top_2_class
                        pred_conf = top_2_conf
                
                if supervised_label != "BENIGN" and pred_conf >= min_conf:
                    final_label = supervised_label
                elif is_anomalous:
                    final_label = "UNKNOWN"
                else:
                    final_label = "BENIGN"

                # Class-specific tightening for Brute Force to reduce false positives
                try:
                    norm_final = str(final_label).replace(" ", "").lower()
                    norm_sup = str(supervised_label).replace(" ", "").lower()
                    bf_conf_req = float(getattr(self.config, 'BRUTE_FORCE_MIN_CONFIDENCE', 0.75))
                    bf_fail_req = float(getattr(self.config, 'BRUTE_FORCE_MIN_FAILED_HANDSHAKE', 0.40))
                    if norm_final == 'bruteforce' or norm_sup == 'bruteforce':
                        if pred_conf < bf_conf_req or failed_handshake_rate < bf_fail_req:
                            # Downgrade if requirements not met
                            final_label = 'UNKNOWN' if is_anomalous else 'BENIGN'
                    dos_conf_req = float(getattr(self.config, 'DOS_MIN_CONFIDENCE', 0.80))
                    dos_rate_req = float(getattr(self.config, 'DOS_MIN_TRAFFIC_RATE', 50.0))
                    dos_syn_req = int(getattr(self.config, 'DOS_MIN_SYN_COUNT', 5))
                    if 'dos' in norm_final or 'dos' in norm_sup:
                        observed_rate = max(float(fwd_pkts_per_s), float(src_pkts_per_s))
                        syns = int(flow.get('syn_count', 0)) if isinstance(flow, dict) else 0
                        if pred_conf < dos_conf_req or (observed_rate < dos_rate_req and syns < dos_syn_req):
                            final_label = 'UNKNOWN' if is_anomalous else 'BENIGN'
                except Exception as e:
                    error_logger.debug(f"Attack-specific validation error: {e}")

                # Only suppress alerts for truly internal communication (both IPs are this machine)
                # This allows detecting attacks from OTHER devices on the same LAN
                try:
                    enable_internal = bool(getattr(self.config, 'ENABLE_INTERNAL_ALERTS', True))
                    if internal_comm and not enable_internal:
                        final_label = "BENIGN"
                except Exception as e:
                    error_logger.debug(f"Internal comm check error: {e}")

                # ================================================================
                # HEURISTIC PORT SCAN DETECTION (independent of ML model)
                # Detects port scans based on behavioral patterns even if ML says BENIGN
                # ================================================================
                try:
                    # Detect port scans for TCP traffic (protocol 6)
                    if final_label == "BENIGN" and protocol == 6 and dport is not None:
                        ps_min_ports = int(getattr(self.config, 'PORTSCAN_MIN_UNIQUE_PORTS', 3))
                        
                        # Get SYN counts from flow
                        syn_count = flow.get('syn_count', 0)
                        synack_count = flow.get('synack_count', 0)
                        
                        # Debug: Always log port scan stats for TCP traffic from external IPs
                        if src_unique_ports >= 1 and not self._is_trusted_ip(src_ip):
                            print(f"[PORTSCAN_CHECK] {src_ip}: unique_ports={src_unique_ports} rate={scan_rate:.2f}/s SYN={syn_count} SYNACK={synack_count}")
                        
                        # DETECTION LOGIC:
                        # 1. Multiple unique ports being accessed from same source
                        # 2. OR high SYN count with low SYN-ACK (failed connections)
                        is_portscan = False
                        
                        # Method 1: Multiple unique destination ports
                        if src_unique_ports >= ps_min_ports:
                            is_portscan = True
                        
                        # Method 2: High SYN with low response (connection attempts failing)
                        if syn_count >= 5 and synack_count <= 1:
                            is_portscan = True
                        
                        # Method 3: Very high SYN count regardless of ports
                        if syn_count >= 10:
                            is_portscan = True
                        
                        if is_portscan and not self._is_trusted_ip(src_ip):
                            final_label = "PortScan"
                            pred_conf = min(0.90, 0.5 + (src_unique_ports / 15.0) + (syn_count / 50.0))
                            detection_logger.info(
                                f"[HEURISTIC] PortScan detected: {src_ip} -> {dst_ip} | "
                                f"Unique ports: {src_unique_ports} | SYN: {syn_count} | SYN-ACK: {synack_count}"
                            )
                            print(f"*** PORTSCAN DETECTED: {src_ip} -> {dst_ip} | ports={src_unique_ports} SYN={syn_count} ***")
                except Exception as e:
                    error_logger.debug(f"Heuristic port scan detection error: {e}")

                # Debug logging - always log attacks for troubleshooting
                try:
                    if bool(getattr(self.config, 'DEBUG_DETECTION', False)) or final_label != "BENIGN":
                        debug_msg = f"[DBG] {src_ip}->{dst_ip} sup={supervised_label} conf={pred_conf:.3f} anom={anomaly_score:.3f} final={final_label} internal={internal_comm}"
                        print(debug_msg)
                        with open("detection_debug.log", "a") as f:
                            f.write(f"{datetime.now().isoformat()} {debug_msg}\n")
                except Exception as e:
                    error_logger.debug(f"Debug logging error: {e}")

                if final_label == "PortScan" and dport is not None:
                    window = int(getattr(self.config, 'PORTSCAN_WINDOW_SECONDS', 20))
                    min_ports = int(getattr(self.config, 'PORTSCAN_MIN_UNIQUE_PORTS', 10))
                    min_rate = float(getattr(self.config, 'PORTSCAN_MIN_RATE_PORTS_PER_S', 0.5))
                    require_tcp = bool(getattr(self.config, 'PORTSCAN_REQUIRE_TCP', True))
                    excluded = set(getattr(self.config, 'PORTSCAN_EXCLUDED_PORTS', []) or [])
                    # Require TCP if configured
                    if require_tcp and protocol != 6:
                        final_label = "BENIGN"
                    else:
                        src_map = self.portscan_tracker[src_ip]
                        # Track only non-excluded ports
                        if dport not in excluded:
                            src_map[dport] = now
                        # Prune old
                        to_del = [p for p, t in src_map.items() if now - t > window]
                        for p in to_del:
                            del src_map[p]
                        unique_ports = len(src_map)
                        scan_rate_now = float(unique_ports) / max(1e-3, window)
                        # Require both minimum unique count and minimum scan rate
                        if unique_ports < min_ports or scan_rate_now < min_rate:
                            final_label = "BENIGN"

                # Optional: write features to CSV if export enabled (buffered for performance)
                try:
                    if self.export_features and self.export_path:
                        # Build row (fast, no I/O)
                        row = {
                            'timestamp': datetime.now().isoformat(),
                            'src_ip': src_ip,
                            'dst_ip': dst_ip,
                            'sport': sport if sport is not None else '',
                            'dport': dport if dport is not None else '',
                            'protocol': protocol,
                            'supervised_label': supervised_label,
                            'final_label': final_label,
                            'prediction_confidence': float(pred_conf),
                            'anomaly_score': float(anomaly_score if np.isscalar(anomaly_score) else anomaly_score[0])
                        }
                        # Add feature columns
                        for k, v in feature_dict.items():
                            row[k] = v
                        
                        # Add to buffer (thread-safe)
                        with self.export_lock:
                            self.export_buffer.append(row)
                            # Flush buffer when full
                            if len(self.export_buffer) >= self.export_buffer_size:
                                self._flush_export_buffer()
                except Exception as e:
                    if self.log_rate_limiter.allow():
                        self._ui_insert(f"Feature export error: {e}\n", "info")

                # Log and block if necessary
                action_taken = ""
                if final_label != "BENIGN" and (final_label == "UNKNOWN" or pred_conf >= min_conf):
                    try:
                        self._ui_insert(f" Detected Threat: {final_label} | Source: {src_ip} | Destination: {dst_ip}\n", "blocked")
                    except Exception as e:
                        error_logger.debug(f"Failed to display threat alert: {e}")
                    self.threats_detected += 1
                    self.logger.log_attack({
                        'attack_type': final_label,
                        'is_known': final_label != "UNKNOWN",
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'protocol': protocol,
                        'flow_duration': float(flow_duration * 1000.0),
                        'tot_fwd_pkts': int(flow['tot_fwd_pkts']),
                        'tot_bwd_pkts': int(flow['tot_bwd_pkts']),
                        'totlen_fwd_pkts': int(flow['totlen_fwd_pkts']),
                        'totlen_bwd_pkts': int(flow['totlen_bwd_pkts']),
                        'anomaly_score': anomaly_score,
                        'prediction_confidence': float(pred_conf),
                        'action_taken': 'blocked' if self.autoblock_var.get() else 'logged'
                    })

                    # Submit to Alert Bot for intelligent notifications
                    if self.alert_bot:
                        try:
                            self.alert_bot.submit_threat({
                                'attack_type': final_label,
                                'src_ip': src_ip,
                                'dst_ip': dst_ip,
                                'protocol': protocol,
                                'sport': sport,
                                'dport': dport,
                                'prediction_confidence': float(pred_conf),
                                'threat_level': self.logger.get_ip_threat_level(src_ip) or 0,
                                'anomaly_score': float(anomaly_score) if np.isscalar(anomaly_score) else float(anomaly_score[0]),
                                'tot_fwd_pkts': int(flow['tot_fwd_pkts']),
                                'tot_bwd_pkts': int(flow['tot_bwd_pkts']),
                                'totlen_fwd_pkts': int(flow['totlen_fwd_pkts']),
                                'totlen_bwd_pkts': int(flow['totlen_bwd_pkts']),
                                'flow_duration': float(flow_duration * 1000.0)
                            })
                        except Exception as e:
                            error_logger.debug(f"Alert bot submission error: {e}")

                    # Auto-block malicious IPs
                    # Compute threat level: historical + immediate (based on current prediction)
                    historical_threat = 0
                    try:
                        historical_threat = self.logger.get_ip_threat_level(src_ip) or 0
                    except Exception:
                        historical_threat = 0
                    
                    # Calculate immediate threat based on prediction confidence
                    threat_multiplier = float(getattr(self.config, 'THREAT_MULTIPLIER', 30))
                    immediate_threat = int(pred_conf * threat_multiplier) if final_label != "BENIGN" else 0
                    threat_level = historical_threat + immediate_threat
                    
                    # ================================================================
                    # PAYLOAD INSPECTION: Trigger when threat_level >= threshold
                    # OR when immediate threat is high enough (for first-time attackers)
                    # ================================================================
                    payload_inspection_threshold = getattr(self.config, 'PAYLOAD_INSPECTION_THRESHOLD', 20)
                    min_immediate_for_payload = getattr(self.config, 'MIN_IMMEDIATE_THREAT_FOR_PAYLOAD', 15)
                    enable_payload_inspection = getattr(self.config, 'ENABLE_PAYLOAD_INSPECTION', True)
                    
                    should_inspect_payload = (
                        enable_payload_inspection and 
                        PAYLOAD_ENGINE_AVAILABLE and 
                        (threat_level >= payload_inspection_threshold or immediate_threat >= min_immediate_for_payload)
                    )
                    
                    if should_inspect_payload:
                        try:
                            # Perform deep packet inspection
                            payload_result = inspect_packet_payload(
                                packet, 
                                min_confidence=getattr(self.config, 'PAYLOAD_MIN_CONFIDENCE', 0.40)
                            )
                            
                            # Extract payload inspection results
                            payload_label = payload_result.get('label', 'UNKNOWN')
                            payload_conf = payload_result.get('confidence', 0.0)
                            signature_matches = payload_result.get('signature_matches', [])
                            is_encrypted = payload_result.get('is_encrypted', False)
                            decision_reason = payload_result.get('decision_reason', 'N/A')
                            
                            # Add to GUI payload inspection panel
                            try:
                                if hasattr(self, 'gui_add_payload_event') and self.gui_add_payload_event:
                                    payload_details = {
                                        'time': datetime.now().strftime('%H:%M:%S'),
                                        'src_ip': src_ip,
                                        'dst_ip': dst_ip,
                                        'attack_type': payload_label,
                                        'confidence': payload_conf,
                                        'is_encrypted': is_encrypted,
                                        'signatures': signature_matches,
                                        'reason': decision_reason
                                    }
                                    if self.result_text and hasattr(self.result_text, 'after'):
                                        self.result_text.after(0, lambda d=payload_details: self.gui_add_payload_event(d))
                            except Exception as e:
                                error_logger.debug(f"Failed to update payload GUI: {e}")
                            
                            if payload_result.get('is_attack', False):
                                # Payload inspection confirmed attack
                                # Build display message
                                if signature_matches:
                                    sig_info = f" | Signatures: {len(signature_matches)}"
                                    for sig in signature_matches[:2]:  # Show first 2
                                        sig_info += f" [{sig['type']}]"
                                else:
                                    sig_info = ""
                                
                                enc_info = " [ENCRYPTED]" if is_encrypted else ""
                                
                                self._ui_insert(
                                    f"🔍 PAYLOAD INSPECTION | {payload_label} | Conf: {payload_conf:.2%} | "
                                    f"Threat: {threat_level}{sig_info}{enc_info} | {src_ip} -> {dst_ip}\n",
                                    "warning"
                                )
                                
                                # Update final label if payload detection is more specific
                                if payload_label != 'UNKNOWN' and payload_conf > pred_conf:
                                    final_label = f"{final_label} [PAYLOAD: {payload_label}]"
                                    pred_conf = max(pred_conf, payload_conf)
                                
                                # Log payload inspection result
                                detection_logger.info(
                                    f"[PAYLOAD] {payload_label} | Conf:{payload_conf:.3f} | "
                                    f"Threat:{threat_level} | Encrypted:{is_encrypted} | "
                                    f"Signatures:{len(signature_matches)} | {src_ip} -> {dst_ip} | "
                                    f"Reason: {decision_reason}"
                                )
                            else:
                                # Payload inspection did not confirm attack
                                self._ui_insert(
                                    f"🔍 Payload inspection: No attack confirmed (threat={threat_level})\n",
                                    "info"
                                )
                        except Exception as e:
                            error_logger.error(f"Payload inspection error: {e}")
                    # ================================================================
                    
                    high_level = getattr(self.config, 'HIGH_THREAT_LEVEL', 3)
                    autoblock_enabled = bool(self.autoblock_var.get())
                    force_block_high = (threat_level is not None and threat_level >= high_level)
                    should_attempt_block = autoblock_enabled or force_block_high
                    if should_attempt_block:
                        try:
                            if src_ip and src_ip != "N/A":
                                ip_obj = ipaddress.ip_address(src_ip)
                                is_private_or_local = (ip_obj.is_private or ip_obj.is_loopback)
                                min_level = getattr(self.config, 'MIN_THREAT_LEVEL_FOR_BLOCK', 3)

                                # Block if public IP OR if threat_level meets minimum threshold (includes high-level)
                                should_block = (not is_private_or_local) or ((threat_level or 0) >= min_level)

                                if should_block:
                                    success = firewall_manager.ensure_block_ip(src_ip)
                                    if success:
                                        self.logger.mark_ip_blocked(src_ip)
                                        # Optional email notification
                                        try:
                                            if getattr(self.config, 'NOTIFY_ON_BLOCK', False) and threat_level >= getattr(self.config, 'HIGH_THREAT_LEVEL', 3):
                                                notifier.notify_ip_blocked(src_ip, {
                                                    'threat_level': threat_level,
                                                    'attack_type': final_label,
                                                    'prediction_confidence': float(pred_conf),
                                                    'anomaly_score': float(anomaly_score if np.isscalar(anomaly_score) else anomaly_score[0]) if anomaly_score is not None else None,
                                                    'src_ip': src_ip,
                                                    'dst_ip': dst_ip,
                                                    'protocol': protocol,
                                                })
                                        except Exception as e:
                                            error_logger.debug(f"Notification error: {e}")
                                        try:
                                            self._ui_insert(f"Blocked IP: {src_ip}\n", "blocked")
                                        except Exception as e:
                                            error_logger.debug(f"Failed to display block message: {e}")
                                        self.blocked_ips_count += 1
                                        action_taken = "blocked"
                                        # Immediate UI counters refresh
                                        try:
                                            total = int(self.total_packets)
                                            benign = int(self.benign_packets)
                                            threats = int(self.threats_detected)
                                            blocked = int(self.blocked_ips_count)
                                            if self.gui_update_counters and self.result_text and hasattr(self.result_text, 'after'):
                                                self.result_text.after(0, lambda t=total,b=benign,th=threats,bl=blocked: self.gui_update_counters(t,b,th,bl))
                                        except Exception as e:
                                            error_logger.debug(f"Counter update error: {e}")
                                    else:
                                        try:
                                            self._ui_insert(f"Failed to block IP: {src_ip}\n", "info")
                                        except Exception as e:
                                            error_logger.debug(f"Failed to display block failure: {e}")
                                else:
                                    try:
                                        self._ui_insert(f"Auto-block deferred (legit/local IP or low threat): {src_ip} (threat={threat_level})\n", "info")
                                    except Exception as e:
                                        error_logger.debug(f"Failed to display deferred message: {e}")
                        except Exception as e:
                            error_logger.error(f"Auto-block error: {e}", exc_info=True)
                            try:
                                self._ui_insert(f"Auto-block error: {e}\n", "info")
                            except Exception as e2:
                                error_logger.debug(f"Failed to display auto-block error: {e2}")
                    else:
                        action_taken = "logged"

                    # Add ALL threats to Low Risk Threats panel
                    try:
                        threat_level_popup = None
                        try:
                            threat_level_popup = self.logger.get_ip_threat_level(src_ip)
                        except Exception:
                            threat_level_popup = None
                        
                        # Add to Low Risk Threats panel
                        try:
                            if hasattr(self, 'gui_add_low_risk_event') and callable(self.gui_add_low_risk_event):
                                ts = datetime.now().strftime('%H:%M:%S')
                                self.gui_add_low_risk_event({
                                    'time': ts,
                                    'src_ip': src_ip,
                                    'dst_ip': dst_ip,
                                    'attack_type': final_label,
                                    'threat_level': threat_level_popup if threat_level_popup is not None else 0,
                                    'prediction_confidence': float(pred_conf),
                                    'action_taken': action_taken if action_taken else 'logged',
                                })
                        except Exception as e:
                            error_logger.debug(f"Failed to add low risk event: {e}")
                        
                        # Show popup and log for high-risk alerts (threat level >= 3)
                        high_level = getattr(self.config, 'HIGH_THREAT_LEVEL', 3)
                        if threat_level_popup is not None and threat_level_popup >= high_level:
                            try:
                                # Log to UI
                                self._ui_insert(
                                    f"High Threat Detected | Type: {final_label} | Source: {src_ip} | Destination: {dst_ip} | Threat level: {threat_level_popup} | Action: {action_taken if action_taken else 'logged'}\n",
                                    "warning"
                                )
                            except Exception as e:
                                error_logger.debug(f"Failed to display high threat alert: {e}")
                    except Exception as e:
                        error_logger.error(f"Threat logging error: {e}", exc_info=True)
                else:
                    # Count benign predictions
                    self.benign_packets += 1
                    action_taken = "allowed"

                try:
                    if self.result_text and hasattr(self.result_text, 'after'):
                        ts = datetime.now().strftime('%H:%M:%S')
                        si = str(sport) if sport is not None else ""
                        di = str(dport) if dport is not None else ""
                        act = action_taken if action_taken else ""
                        if self.gui_add_packet_row:
                            self.result_text.after(0, lambda: self.gui_add_packet_row(ts, src_ip, dst_ip, proto_name, pkt_size, si, di, str(final_label), act))
                        if hasattr(self, 'gui_add_packet_row_live') and callable(self.gui_add_packet_row_live):
                            self.result_text.after(0, lambda: self.gui_add_packet_row_live(ts, src_ip, dst_ip, proto_name, pkt_size, si, di, str(final_label), act))
                except Exception as e:
                    error_logger.debug(f"Failed to update packet row: {e}")

                # Update flow aggregator (windowed features by (src,dst,proto)) using local IP for fwd/bwd
                try:
                    key = (src_ip, dst_ip, protocol)
                    rev_key = (dst_ip, src_ip, protocol)
                    is_fwd = src_ip in self.local_ips
                    now_ts2 = time.time()
                    with self.flow_lock:
                        rec = self.flow_agg.get(key)
                        if rec is None:
                            # Consider reverse to merge bi-directional into canonical order local->remote if possible
                            if is_fwd:
                                canon = key
                            elif dst_ip in self.local_ips:
                                canon = rev_key
                            else:
                                canon = key
                            rec = self.flow_agg.get(canon)
                        if rec is None:
                            rec = {
                                'start': now_ts2,
                                'last': now_ts2,
                                'src': src_ip,
                                'dst': dst_ip,
                                'proto': protocol,
                                'tot_fwd_pkts': 0,
                                'tot_bwd_pkts': 0,
                                'totlen_fwd_pkts': 0,
                                'totlen_bwd_pkts': 0,
                            }
                            self.flow_agg[(rec['src'], rec['dst'], rec['proto'])] = rec
                        # update
                        rec['last'] = now_ts2
                        if is_fwd:
                            rec['tot_fwd_pkts'] += 1
                            rec['totlen_fwd_pkts'] += pkt_size
                        else:
                            rec['tot_bwd_pkts'] += 1
                            rec['totlen_bwd_pkts'] += pkt_size
                except Exception as e:
                    error_logger.debug(f"Flow aggregation error: {e}")

                # Throttle UI counter updates to ~2Hz
                try:
                    now_ts = time.time()
                    if (now_ts - self._last_ui_update) > 0.5 and self.gui_update_counters and self.result_text:
                        total = int(self.total_packets)
                        benign = int(self.benign_packets)
                        threats = int(self.threats_detected)
                        blocked = int(self.blocked_ips_count)
                        try:
                            if hasattr(self.result_text, 'after'):
                                self.result_text.after(0, lambda t=total, b=benign, th=threats, bl=blocked: self.gui_update_counters(t, b, th, bl))
                            else:
                                # headless: call directly
                                self.gui_update_counters(total, benign, threats, blocked)
                        except Exception as e:
                            error_logger.debug(f"Counter update callback error: {e}")
                        self._last_ui_update = now_ts
                except Exception as e:
                    error_logger.debug(f"UI counter throttle error: {e}")

            except Exception as e:
                error_logger.error(f"Error processing packet: {e}", exc_info=True)
                try:
                    self._ui_insert(f"Error processing packet: {e}\n", "info")
                except Exception as e2:
                    error_logger.debug(f"Failed to display packet error: {e2}")

        # Start Scapy sniffer and keep it running while monitoring is enabled
        try:
            iface = getattr(self.config, 'CAPTURE_INTERFACE', None)
            if iface:
                sniffer = scapy.AsyncSniffer(prn=process_packet, store=False, iface=iface)
            else:
                sniffer = scapy.AsyncSniffer(prn=process_packet, store=False)
            self._sniffers.append(sniffer)
            sniffer.start()
        except Exception as e:
            self._ui_insert(f"Failed to start packet sniffer: {e}\n", "info")
            return

        # Kick off periodic flow inference thread
        threading.Thread(target=self._flow_inference_loop, daemon=True).start()

        # Keep the method alive until stop is requested, then stop sniffer
        try:
            while self.monitoring:
                time.sleep(0.2)
        finally:
            try:
                sniffer.stop()
                sniffer.join(timeout=2)
                del sniffer
            except Exception as e:
                error_logger.debug(f"Error stopping sniffer: {e}")

    def _flow_inference_loop(self):
        """Periodically run model inference on completed flows over a time window and update GUI/logs."""
        window = int(getattr(self.config, 'FLOW_WINDOW_SECONDS', 5))
        min_conf = float(getattr(self.config, 'MIN_PREDICTION_CONFIDENCE', 0.7))
        while self.monitoring:
            now_ts = time.time()
            to_process = []
            try:
                with self.flow_lock:
                    for k, rec in list(self.flow_agg.items()):
                        if (now_ts - rec.get('last', now_ts)) >= window:
                            to_process.append((k, rec))
                            del self.flow_agg[k]
            except Exception:
                to_process = []

            for _, rec in to_process:
                try:
                    duration = max(1e-3, rec['last'] - rec['start'])
                    feats = {
                        'flow_duration': float(duration * 1000.0),
                        'tot_fwd_pkts': float(rec['tot_fwd_pkts']),
                        'tot_bwd_pkts': float(rec['tot_bwd_pkts']),
                        'totlen_fwd_pkts': float(rec['totlen_fwd_pkts']),
                        'totlen_bwd_pkts': float(rec['totlen_bwd_pkts']),
                        'protocol': float(rec['proto']),
                    }
                    # Build features per model expectation
                    desired_cols = None
                    try:
                        if self.models and 'feature_columns' in self.models:
                            desired_cols = list(self.models['feature_columns'])
                    except Exception:
                        desired_cols = None
                    if not desired_cols:
                        # Fallback to the 17 features the pretrained model expects
                        desired_cols = ['flow_duration', 'tot_fwd_pkts', 'tot_bwd_pkts', 'totlen_fwd_pkts', 'totlen_bwd_pkts',
                                       'fwd_pkts_per_s', 'bwd_pkts_per_s', 'avg_fwd_pkt_size', 'avg_bwd_pkt_size',
                                       'fwd_iat_mean', 'fwd_iat_std', 'bwd_iat_mean', 'bwd_iat_std',
                                       'syn_count', 'synack_count', 'rst_count', 'fin_count']
                    X = np.array([float(feats.get(c, 0.0)) for c in desired_cols], dtype=float).reshape(1, -1)
                    scaled = self.models['scaler'].transform(X)
                    sup = self.models['supervised']
                    pred = sup.predict(scaled)
                    label = self.models['label_encoder'].inverse_transform(pred)[0]
                    conf = 1.0
                    try:
                        if hasattr(sup, 'predict_proba'):
                            conf = float(np.max(sup.predict_proba(scaled)[0]))
                    except Exception as e:
                        error_logger.debug(f"Failed to get prediction probability: {e}")
                    anom = self.models['unsupervised'].decision_function(scaled)
                    is_anom = anom < self.config.UNKNOWN_ATTACK_THRESHOLD
                    if label != 'BENIGN':
                        final = label
                    elif is_anom:
                        final = 'UNKNOWN'
                    else:
                        final = 'BENIGN'

                    action_taken = ''
                    src_ip = rec['src']
                    dst_ip = rec['dst']
                    proto_name = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(int(rec['proto']), str(rec['proto']))

                    if final != 'BENIGN' and (final == 'UNKNOWN' or conf >= min_conf):
                        self.threats_detected += 1
                        self.logger.log_attack({
                            'attack_type': final,
                            'is_known': final != 'UNKNOWN',
                            'src_ip': src_ip,
                            'dst_ip': dst_ip,
                            'protocol': int(rec['proto']),
                            'flow_duration': float(duration * 1000.0),
                            'tot_fwd_pkts': int(rec['tot_fwd_pkts']),
                            'tot_bwd_pkts': int(rec['tot_bwd_pkts']),
                            'totlen_fwd_pkts': int(rec['tot_fwd_pkts']),
                            'totlen_bwd_pkts': int(rec['totlen_bwd_pkts']),
                            'anomaly_score': anom,
                            'prediction_confidence': float(conf),
                            'action_taken': 'blocked' if self.autoblock_var.get() else 'logged'
                        })
                        # Auto-block malicious IPs in flow path
                        threat_level = None
                        try:
                            threat_level = self.logger.get_ip_threat_level(src_ip)
                        except Exception:
                            threat_level = None
                        
                        # ================================================================
                        # PAYLOAD INSPECTION (Flow path): Trigger when threat >= threshold
                        # Note: In flow path we don't have the original packet, so we log
                        # that payload inspection would be triggered for manual review
                        # ================================================================
                        payload_inspection_threshold = getattr(self.config, 'PAYLOAD_INSPECTION_THRESHOLD', 20)
                        enable_payload_inspection = getattr(self.config, 'ENABLE_PAYLOAD_INSPECTION', True)
                        
                        if (enable_payload_inspection and 
                            threat_level is not None and 
                            threat_level >= payload_inspection_threshold):
                            self._ui_insert(
                                f"🔍 High threat ({threat_level}) - Payload inspection recommended for {src_ip}\n",
                                "warning"
                            )
                            detection_logger.info(
                                f"[PAYLOAD_TRIGGER] Threat:{threat_level} >= {payload_inspection_threshold} | "
                                f"{src_ip} -> {dst_ip} | Attack: {final} | Conf: {conf:.3f}"
                            )
                        # ================================================================
                        
                        high_level = getattr(self.config, 'HIGH_THREAT_LEVEL', 3)
                        autoblock_enabled = bool(self.autoblock_var.get())
                        force_block_high = (threat_level is not None and threat_level >= high_level)
                        should_attempt_block = autoblock_enabled or force_block_high
                        if should_attempt_block:
                            try:
                                ip_obj = ipaddress.ip_address(src_ip)
                                is_private_or_local = (ip_obj.is_private or ip_obj.is_loopback)
                                min_level = getattr(self.config, 'MIN_THREAT_LEVEL_FOR_BLOCK', 3)
                                should_block = (not is_private_or_local) or ((threat_level or 0) >= min_level)
                                if should_block:
                                    if firewall_manager.ensure_block_ip(src_ip):
                                        self.logger.mark_ip_blocked(src_ip)
                                        # Optional email notification
                                        try:
                                            if getattr(self.config, 'NOTIFY_ON_BLOCK', False) and threat_level >= getattr(self.config, 'HIGH_THREAT_LEVEL', 3):
                                                notifier.notify_ip_blocked(src_ip, {
                                                    'threat_level': threat_level,
                                                    'attack_type': final,
                                                    'prediction_confidence': float(conf),
                                                    'anomaly_score': float(anom if np.isscalar(anom) else anom[0]) if anom is not None else None,
                                                    'src_ip': src_ip,
                                                    'dst_ip': dst_ip,
                                                    'protocol': int(rec['proto']),
                                                })
                                        except Exception as e:
                                            error_logger.debug(f"Flow notification error: {e}")
                                        # Increment and refresh counters immediately
                                        self.blocked_ips_count += 1
                                        action_taken = 'blocked'
                                        try:
                                            total = int(self.total_packets)
                                            benign = int(self.benign_packets)
                                            threats = int(self.threats_detected)
                                            blocked = int(self.blocked_ips_count)
                                            if self.gui_update_counters and self.result_text and hasattr(self.result_text, 'after'):
                                                self.result_text.after(0, lambda t=total,b=benign,th=threats,bl=blocked: self.gui_update_counters(t,b,th,bl))
                                        except Exception as e:
                                            error_logger.debug(f"Flow counter update error: {e}")
                                    else:
                                        self._ui_insert(f"Failed to block IP: {src_ip}\n", 'info')
                                else:
                                    self._ui_insert(f"Auto-block deferred: {src_ip} (threat={threat_level})\n", 'info')
                            except Exception as e:
                                self._ui_insert(f"Auto-block error: {e}\n", 'info')
                        else:
                            action_taken = 'logged'

                        # Unified high-threat popup notification regardless of auto-block setting
                        try:
                            threat_level_popup = None
                            try:
                                threat_level_popup = self.logger.get_ip_threat_level(src_ip)
                            except Exception:
                                threat_level_popup = None
                            high_level = getattr(self.config, 'HIGH_THREAT_LEVEL', 3)
                            if threat_level_popup is not None and threat_level_popup >= high_level:
                                # No popup: log high-risk alert to UI instead
                                try:
                                    self._ui_insert(
                                        f"High Threat Detected | Type: {final} | Source: {src_ip} | Destination: {dst_ip} | Threat level: {threat_level_popup} | Action: {action_taken if action_taken else 'logged'}\n",
                                        "warning"
                                    )
                                except Exception as e:
                                    error_logger.debug(f"Failed to display flow high threat: {e}")
                            else:
                                # For low/medium threats: add to Low Risk Threats center
                                try:
                                    if hasattr(self, 'gui_add_low_risk_event') and callable(self.gui_add_low_risk_event):
                                        ts = datetime.now().strftime('%H:%M:%S')
                                        self.gui_add_low_risk_event({
                                            'time': ts,
                                            'src_ip': src_ip,
                                            'dst_ip': dst_ip,
                                            'attack_type': final,
                                            'threat_level': threat_level_popup if threat_level_popup is not None else 0,
                                            'prediction_confidence': float(conf),
                                            'action_taken': action_taken if action_taken else 'logged',
                                        })
                                except Exception as e:
                                    error_logger.debug(f"Failed to add flow low risk event: {e}")
                        except Exception as e:
                            error_logger.debug(f"Flow threat popup error: {e}")
                    else:
                        self.benign_packets += 1
                        action_taken = 'allowed'

                    # GUI row per flow
                    try:
                        if self.result_text and hasattr(self.result_text, 'after'):
                            ts = datetime.now().strftime('%H:%M:%S')
                            size_flow = int(rec.get('pkt_bytes', 0))
                            sp = str(rec.get('sport', ''))
                            dp = str(rec.get('dport', ''))
                            lab = str(final)
                            act2 = action_taken if action_taken else ''
                            if self.gui_add_packet_row:
                                self.result_text.after(0, lambda: self.gui_add_packet_row(ts, src_ip, dst_ip, proto_name, size_flow, sp, dp, lab, act2))
                            if hasattr(self, 'gui_add_packet_row_live') and callable(self.gui_add_packet_row_live):
                                self.result_text.after(0, lambda: self.gui_add_packet_row_live(ts, src_ip, dst_ip, proto_name, size_flow, sp, dp, lab, act2))
                    except Exception as e:
                        error_logger.debug(f"Failed to update flow GUI row: {e}")

                    # Update counters UI throttle
                    try:
                        total = int(self.total_packets)
                        benign = int(self.benign_packets)
                        threats = int(self.threats_detected)
                        blocked = int(self.blocked_ips_count)
                        if self.gui_update_counters and self.result_text and hasattr(self.result_text, 'after'):
                            self.result_text.after(0, lambda t=total,b=benign,th=threats,bl=blocked: self.gui_update_counters(t,b,th,bl))
                    except Exception as e:
                        error_logger.debug(f"Flow counter UI update error: {e}")
                except Exception as e:
                    self._ui_insert(f"Flow inference error: {e}\n", 'info')

            # sleep a bit
            time.sleep(0.5)

    def show_attack_history(self):
        """Show attack history."""
        try:
            df = self.logger.get_attack_history(limit=200)
            if df is None or df.empty:
                df = pd.DataFrame({"Info": ["No attack history found."]})
            self._show_df_window("Attack History", df)
        except Exception as e:
            self._ui_insert(f"History error: {e}\n", "info")

    def show_unknown_attacks(self):
        """Show unknown attacks."""
        try:
            df = self.logger.get_unknown_attacks(limit=200)
            if df is None or df.empty:
                df = pd.DataFrame({"Info": ["No unknown attacks found."]})
            self._show_df_window("Unknown Attacks", df)
        except Exception as e:
            self._ui_insert(f"Unknown view error: {e}\n", "info")

    def show_statistics(self):
        """Show overall detection statistics."""
        try:
            stats = self.logger.get_statistics()
            self._ui_insert("\n=== Statistics ===\n", "info")
            self._ui_insert(f"Total attacks: {stats.get('total_attacks', 0)}\n", "info")
            self._ui_insert(f"Known attacks: {stats.get('known_attacks', 0)}\n", "info")
            self._ui_insert(f"Unknown attacks: {stats.get('unknown_attacks', 0)}\n", "info")
            atk_types = stats.get('attack_types', {}) or {}
            if atk_types:
                self._ui_insert("Attack types:\n", "info")
                for k, v in atk_types.items():
                    self._ui_insert(f"  - {k}: {v}\n", "info")
            self._ui_insert(f"Malicious IPs (threat>=2): {stats.get('malicious_ips', 0)}\n", "info")
        except Exception as e:
            self._ui_insert(f"Statistics error: {e}\n", "info")

    def show_threat_ips(self):
        """Show threat IPs."""
        try:
            df = self.logger.get_malicious_ips(min_threat_level=2)
            if df is None or df.empty:
                df = pd.DataFrame({"Info": ["No threat IPs above threshold."]})
            self._show_df_window("Threat IPs", df)
        except Exception as e:
            self._ui_insert(f"Threat IPs error: {e}\n", "info")

    def start_feature_export(self, path: str):
        """Enable live feature export to CSV at given path."""
        try:
            with self.export_lock:
                self.export_path = path
                self.export_features = True
                self.export_header_written = False
                self.export_header = None
            if self.result_text:
                self.result_text.insert(tk.END, f"Feature export ON -> {path}\n", "info")
        except Exception as e:
            if self.result_text:
                self.result_text.insert(tk.END, f"Feature export error: {e}\n", "info")

    def stop_feature_export(self):
        """Disable live feature export."""
        with self.export_lock:
            self.export_features = False
            self.export_path = None
            self.export_header_written = False
            self.export_header = None
        if self.result_text:
            self.result_text.insert(tk.END, "Feature export OFF\n", "info")


def launch_main_application():
    """Launch the main Firewall ML IDS application after bot activation."""
    # Step 1: Create the FirewallMLGUI instance with None as the app_logic parameter
    gui = FirewallMLGUI(None)
    
    # Step 2: After the result_text widget is initialized, create the FirewallMLApp instance
    app_logic = FirewallMLApp(gui.result_text)
    
    # Step 3: Assign the FirewallMLApp instance back to the FirewallMLGUI instance
    app_logic.autoblock_var = gui.autoblock_var
    try:
        gui.attach_app_logic(app_logic)
    except Exception:
        gui.app_logic = app_logic
    # Provide GUI counters updater to app logic
    app_logic.gui_update_counters = gui.update_counters
    # Provide packet table row adder to app logic
    app_logic.gui_add_packet_row = gui.add_packet_row
    # Provide low-risk events appender to app logic
    app_logic.gui_add_low_risk_event = gui.add_low_risk_event
    # Provide Live Monitor packet row appender to app logic
    app_logic.gui_add_packet_row_live = gui.add_packet_row_live
    # Provide payload inspection event appender to app logic
    app_logic.gui_add_payload_event = gui.add_payload_inspection_event
    
    # Run the GUI
    gui.run()


if __name__ == "__main__":
    # Show Bot Launcher first
    try:
        from bot.launcher import show_launcher
        show_launcher(on_activate_callback=launch_main_application)
    except ImportError:
        # Fallback: launch directly if launcher not available
        print("Bot launcher not available, starting directly...")
        launch_main_application()





























#  NAGESH       &      SAMARTH      #









