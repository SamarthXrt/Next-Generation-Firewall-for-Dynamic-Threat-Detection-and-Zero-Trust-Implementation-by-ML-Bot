"""
Enhanced GUI Module for Firewall ML IDS
Handles all GUI-related functionality with cybersecurity theme.
"""

import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk, filedialog
import threading
import firewall_manager
import auto_block


class CyberSecurityTheme:
    """Cybersecurity theme color palette and styling."""
    
    # Dark Cybersecurity Theme
    DARK = {
        'bg_primary': '#0a0e1a',      # Deep dark blue
        'bg_secondary': '#1a1f2e',    # Slightly lighter dark blue
        'bg_tertiary': '#2a3441',     # Card backgrounds
        'accent_primary': '#00ff88',   # Bright green (matrix style)
        'accent_secondary': '#ff0040', # Bright red (alert)
        'accent_warning': '#ffaa00',   # Orange (warning)
        'accent_info': '#00aaff',      # Blue (info)
        'text_primary': '#e0e6ed',     # Light text
        'text_secondary': '#9ca3af',   # Muted text
        'text_success': '#00ff88',     # Success text
        'text_danger': '#ff4757',      # Danger text
        'text_warning': '#ffa502',     # Warning text
        'border': '#3c4043',           # Borders
        'hover': '#2d3748',            # Hover states
        'shadow': '#000000',           # Shadows
    }
    
    # Light Cybersecurity Theme
    LIGHT = {
        'bg_primary': '#f8fafc',
        'bg_secondary': '#ffffff',
        'bg_tertiary': '#e2e8f0',
        'accent_primary': '#059669',
        'accent_secondary': '#dc2626',
        'accent_warning': '#d97706',
        'accent_info': '#2563eb',
        'text_primary': '#1f2937',
        'text_secondary': '#6b7280',
        'text_success': '#059669',
        'text_danger': '#dc2626',
        'text_warning': '#d97706',
        'border': '#d1d5db',
        'hover': '#f3f4f6',
        'shadow': '#00000020',
    }


class FirewallMLGUI:
    """Enhanced GUI class for Firewall ML IDS with cybersecurity theme."""

    def __init__(self, app_logic):
        """Initialize the enhanced GUI."""
        self.app_logic = app_logic
        self.app = tk.Tk()

        # Theme management
        self.theme_mode = 'dark'
        self.theme = CyberSecurityTheme.DARK
        
        # Use default values if app_logic is None
        title = self.app_logic.config.GUI_TITLE if self.app_logic else "🛡️ NG-FIREWALL"
        width = self.app_logic.config.GUI_WIDTH if self.app_logic else 1400
        height = self.app_logic.config.GUI_HEIGHT if self.app_logic else 800

        self.app.title(title)
        self.app.geometry(f"{width}x{height}")
        self.app.config(bg=self.theme['bg_primary'])
        self.app.resizable(True, True)
        
        # Ensure window is visible and focused
        self.app.deiconify()
        self.app.lift()
        self.app.attributes('-topmost', False)

        # Initialize GUI components
        self.stats_var = tk.StringVar(value="🔍 System Ready - No threats detected")
        self.result_text = None
        self.autoblock_var = tk.BooleanVar(value=False)
        self.monitoring_status = tk.StringVar(value="⏸️ OFFLINE")

        # Animation variables
        self.blink_state = False
        self.threat_level = 0  # 0=safe, 1=low, 2=medium, 3=high

        # Build the enhanced GUI
        self.build_enhanced_gui()
        self.start_animations()

    def build_enhanced_gui(self):
        """Build the enhanced cybersecurity GUI interface."""
        self.setup_styles()
        self.create_header()
        self.create_main_layout()
        self.create_sidebar()
        self.create_dashboard()
        self.create_status_bar()
        self.setup_keybindings()

    def setup_styles(self):
        """Setup custom styles for ttk widgets."""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure treeview style
        style.configure("Cyber.Treeview", 
                       background=self.theme['bg_tertiary'],
                       foreground=self.theme['text_primary'],
                       fieldbackground=self.theme['bg_tertiary'],
                       borderwidth=1,
                       relief="solid")
        style.configure("Cyber.Treeview.Heading",
                       background=self.theme['bg_secondary'],
                       foreground=self.theme['accent_primary'],
                       font=('Consolas', 10, 'bold'))

    def create_header(self):
        """Create the enhanced header with threat level indicator."""
        header_frame = tk.Frame(self.app, bg=self.theme['bg_primary'], height=80)
        header_frame.pack(fill=tk.X, padx=10, pady=(10, 0))
        header_frame.pack_propagate(False)

        # Left side - Title and status
        left_frame = tk.Frame(header_frame, bg=self.theme['bg_primary'])
        left_frame.pack(side=tk.LEFT, fill=tk.Y)

        title_label = tk.Label(
            left_frame,
            text="🛡️ NG-FIREWALL Monitoring",
            font=("Orbitron", 24, "bold"),
            fg=self.theme['accent_primary'],
            bg=self.theme['bg_primary']
        )
        title_label.pack(anchor='w')

        self.status_label = tk.Label(
            left_frame,
            textvariable=self.monitoring_status,
            font=("Consolas", 12, "bold"),
            fg=self.theme['text_secondary'],
            bg=self.theme['bg_primary']
        )
        self.status_label.pack(anchor='w')

        # Right side - Threat level indicator
        right_frame = tk.Frame(header_frame, bg=self.theme['bg_primary'])
        right_frame.pack(side=tk.RIGHT, fill=tk.Y)

        threat_frame = tk.Frame(right_frame, bg=self.theme['bg_secondary'], 
                               relief='solid', bd=2)
        threat_frame.pack(pady=10, padx=20)

        tk.Label(threat_frame, text="THREAT LEVEL", 
                font=("Consolas", 10, "bold"),
                fg=self.theme['text_secondary'],
                bg=self.theme['bg_secondary']).pack(pady=(5, 0))

        self.threat_indicator = tk.Label(
            threat_frame,
            text="🟢 SECURE",
            font=("Consolas", 14, "bold"),
            fg=self.theme['text_success'],
            bg=self.theme['bg_secondary']
        )
        self.threat_indicator.pack(pady=(0, 5), padx=10)

    def create_main_layout(self):
        """Create the main layout container."""
        self.main_container = tk.Frame(self.app, bg=self.theme['bg_primary'])
        self.main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    def create_sidebar(self):
        """Create the enhanced sidebar with cybersecurity styling."""
        self.sidebar = tk.Frame(
            self.main_container, 
            width=280, 
            bg=self.theme['bg_secondary'],
            relief='solid',
            bd=1
        )
        self.sidebar.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        self.sidebar.pack_propagate(False)

        # Sidebar header
        sidebar_header = tk.Frame(self.sidebar, bg=self.theme['bg_secondary'])
        sidebar_header.pack(fill=tk.X, pady=10)

        tk.Label(
            sidebar_header,
            text="🔒 NG-FIREWALL CENTER",
            font=("Orbitron", 14, "bold"),
            fg=self.theme['accent_primary'],
            bg=self.theme['bg_secondary']
        ).pack()

        # Navigation buttons
        nav_frame = tk.Frame(self.sidebar, bg=self.theme['bg_secondary'])
        nav_frame.pack(fill=tk.X, padx=10, pady=10)

        nav_buttons = [
            ("🏠 Dashboard", lambda: self._show_view("dashboard")),
            ("⚡ Live Monitor", self.open_live_monitor_window),
            ("🚨 Attack History", lambda: self.app_logic and self.app_logic.show_attack_history()),
            ("🔴 Critical Threats", self.show_critical_threats),
            ("📊 Model Statistics", self.show_model_statistics),
            ("❓ Unknown Threats", lambda: self.app_logic and self.app_logic.show_unknown_attacks()),
            ("🎯 Threat IPs", lambda: self.app_logic and self.app_logic.show_threat_ips()),
        ]

        for text, command in nav_buttons:
            btn = self.create_cyber_button(nav_frame, text, command, width=25)
            btn.pack(fill=tk.X, pady=2)

        # Control panel
        control_panel = tk.LabelFrame(
            self.sidebar,
            text="🎛️ CONTROL PANEL",
            font=("Consolas", 10, "bold"),
            fg=self.theme['accent_primary'],
            bg=self.theme['bg_secondary'],
            bd=2,
            relief='solid'
        )
        control_panel.pack(fill=tk.X, padx=10, pady=20)

        # Start/Stop buttons
        self.start_btn = self.create_cyber_button(
            control_panel, "🚀 START MONITORING", self.start_monitoring,
            bg_color=self.theme['text_success'], width=22
        )
        self.start_btn.pack(pady=5, padx=5)

        self.stop_btn = self.create_cyber_button(
            control_panel, "⏹️ STOP MONITORING", self.stop_monitoring,
            bg_color=self.theme['text_danger'], width=22
        )
        self.stop_btn.pack(pady=5, padx=5)

        # Auto-block toggle
        autoblock_frame = tk.Frame(control_panel, bg=self.theme['bg_secondary'])
        autoblock_frame.pack(pady=10, padx=5)

        self.autoblock_check = tk.Checkbutton(
            autoblock_frame,
            text="🔒 Auto-Block Threats",
            variable=self.autoblock_var,
            bg=self.theme['bg_secondary'],
            fg=self.theme['text_primary'],
            selectcolor=self.theme['bg_tertiary'],
            font=("Consolas", 9, "bold"),
            command=self._sync_autoblock
        )
        self.autoblock_check.pack()

        # Theme toggle
        theme_frame = tk.Frame(self.sidebar, bg=self.theme['bg_secondary'])
        theme_frame.pack(side=tk.BOTTOM, fill=tk.X, pady=10)

        theme_btn = self.create_cyber_button(
            theme_frame, 
            f"🌙 {'Light' if self.theme_mode == 'dark' else 'Dark'} Mode",
            lambda: self.toggle_theme(),
            width=22
        )
        theme_btn.pack(padx=10)

    def create_dashboard(self):
        """Create the enhanced dashboard."""
        # Content area
        self.content = tk.Frame(self.main_container, bg=self.theme['bg_primary'])
        self.content.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        # Views
        self.views = {}
        self.views['dashboard'] = tk.Frame(self.content, bg=self.theme['bg_primary'])
        self.views['monitor'] = tk.Frame(self.content, bg=self.theme['bg_primary'])
        self.views['rules'] = tk.Frame(self.content, bg=self.theme['bg_primary'])

        for v in self.views.values():
            v.pack_forget()
        self.views['dashboard'].pack(fill=tk.BOTH, expand=True)

        # Dashboard content
        self.create_metrics_panel()
        self.create_packet_monitor()
        self.create_payload_inspection_panel()
        self.create_low_risk_center()
        self.create_log_viewer()

    def create_metrics_panel(self):
        """Create the enhanced metrics panel."""
        metrics_frame = tk.LabelFrame(
            self.views['dashboard'],
            text="📊 REAL-TIME METRICS",
            font=("Orbitron", 12, "bold"),
            fg=self.theme['accent_primary'],
            bg=self.theme['bg_primary'],
            bd=2,
            relief='solid'
        )
        metrics_frame.pack(fill=tk.X, pady=(0, 10))

        # Metrics row
        metrics_row = tk.Frame(metrics_frame, bg=self.theme['bg_primary'])
        metrics_row.pack(fill=tk.X, padx=10, pady=10)

        # Create metric cards
        self.metric_total = self.create_metric_card(metrics_row, "📦 TOTAL PACKETS", "0", self.theme['accent_info'])
        self.metric_benign = self.create_metric_card(metrics_row, "✅ BENIGN TRAFFIC", "0", self.theme['text_success'])
        self.metric_threats = self.create_metric_card(metrics_row, "🚨 THREATS DETECTED", "0", self.theme['text_danger'])
        self.metric_blocked = self.create_metric_card(metrics_row, "🛡️ BLOCKED IPs", "0", self.theme['text_warning'])

    def create_metric_card(self, parent, title, value, color):
        """Create an enhanced metric card."""
        card = tk.Frame(
            parent, 
            bg=self.theme['bg_secondary'],
            relief='solid',
            bd=2,
            padx=10,
            pady=10
        )
        card.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)

        title_label = tk.Label(
            card,
            text=title,
            font=("Consolas", 9, "bold"),
            fg=self.theme['text_secondary'],
            bg=self.theme['bg_secondary']
        )
        title_label.pack()

        value_label = tk.Label(
            card,
            text=value,
            font=("Orbitron", 18, "bold"),
            fg=color,
            bg=self.theme['bg_secondary']
        )
        value_label.pack()

        return value_label

    def create_packet_monitor(self):
        """Create the enhanced packet monitoring section."""
        monitor_frame = tk.LabelFrame(
            self.views['dashboard'],
            text="🔍 LIVE PACKET MONITOR",
            font=("Orbitron", 12, "bold"),
            fg=self.theme['accent_primary'],
            bg=self.theme['bg_primary'],
            bd=2,
            relief='solid'
        )
        monitor_frame.pack(fill=tk.BOTH, expand=False, pady=(0, 10))

        # Packet table
        table_frame = tk.Frame(monitor_frame, bg=self.theme['bg_primary'])
        table_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        columns = ("⏰ Time", "📡 Source", "🎯 Destination", "🔌 Protocol", 
                  "📏 Size", "🚪 SPort", "🚪 DPort", "🏷️ Label", "⚡ Action")
        
        self.packet_tree = ttk.Treeview(
            table_frame, 
            columns=columns, 
            show="headings", 
            height=8,
            style="Cyber.Treeview"
        )
        
        for col in columns:
            self.packet_tree.heading(col, text=col)
            width = 120 if col in ("📡 Source", "🎯 Destination") else 90
            self.packet_tree.column(col, width=width, anchor='center')

        # Scrollbar
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.packet_tree.yview)
        self.packet_tree.configure(yscrollcommand=scrollbar.set)
        
        self.packet_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Control buttons
        btn_frame = tk.Frame(monitor_frame, bg=self.theme['bg_primary'])
        btn_frame.pack(fill=tk.X, padx=10, pady=(0, 10))

        clear_btn = self.create_cyber_button(
            btn_frame, "🗑️ Clear Table", self._clear_packet_table,
            bg_color=self.theme['text_danger']
        )
        clear_btn.pack(side=tk.RIGHT, padx=5)

    # --- Live Monitor window ---
    def open_live_monitor_window(self):
        """Open or focus the Live Monitor window that shows packet information in real time."""
        try:
            # If window exists and not destroyed, focus it
            if hasattr(self, 'live_win') and self.live_win and tk.Toplevel.winfo_exists(self.live_win):
                try:
                    self.live_win.lift()
                    self.live_win.focus_force()
                except Exception:
                    pass
                return
        except Exception:
            pass

        # Create new window
        self.live_win = tk.Toplevel(self.app)
        self.live_win.title("⚡ Live Monitor - Packets")
        self.live_win.geometry("900x500")

        container = tk.Frame(self.live_win, bg=self.theme['bg_primary'])
        container.pack(fill=tk.BOTH, expand=True)

        columns = ("⏰ Time", "📡 Source", "🎯 Destination", "🔌 Protocol",
                   "📏 Size", "🚪 SPort", "🚪 DPort", "🏷️ Label", "⚡ Action")
        self.live_tree = ttk.Treeview(
            container,
            columns=columns,
            show="headings",
            height=16,
            style="Cyber.Treeview"
        )
        for col in columns:
            self.live_tree.heading(col, text=col)
            width = 120 if col in ("📡 Source", "🎯 Destination") else 90
            self.live_tree.column(col, width=width, anchor='center')

        scrollbar = ttk.Scrollbar(container, orient="vertical", command=self.live_tree.yview)
        self.live_tree.configure(yscrollcommand=scrollbar.set)
        self.live_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def add_packet_row_live(self, ts: str, src: str, dst: str, proto: str, size: int, sport: str, dport: str, label: str, action: str):
        """Append a packet row to the Live Monitor window if open."""
        try:
            tree = getattr(self, 'live_tree', None)
            if not tree:
                return

            # Add emoji indicators similar to dashboard
            if label and isinstance(label, str):
                low = label.lower()
                if low == 'benign':
                    label = f"✅ {label}"
                elif 'dos' in low:
                    label = f"🚨 {label}"
                elif 'attack' in low:
                    label = f"⚠️ {label}"

            if action and isinstance(action, str):
                lowa = action.lower()
                if lowa == 'blocked':
                    action = f"🛡️ {action}"
                elif lowa == 'allowed':
                    action = f"✅ {action}"

            iid = tree.insert('', tk.END, values=(ts, src, dst, proto, size, sport, dport, label, action))
            try:
                tree.see(iid)
            except Exception:
                pass
            # Trim
            max_rows = 2000
            children = tree.get_children()
            excess = len(children) - max_rows
            if excess > 0:
                for rid in children[:excess]:
                    tree.delete(rid)
        except Exception:
            pass

    def create_low_risk_center(self):
        """Create the Low Risk Threats center panel."""
        center = tk.LabelFrame(
            self.views['dashboard'],
            text="🟡 LOW RISK THREATS",
            font=("Orbitron", 12, "bold"),
            fg=self.theme['text_warning'],
            bg=self.theme['bg_primary'],
            bd=2,
            relief='solid'
        )
        center.pack(fill=tk.BOTH, expand=False, pady=(0, 10))

        frame = tk.Frame(center, bg=self.theme['bg_primary'])
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        columns = ("⏰ Time", "📡 Source", "🎯 Destination", "🏷️ Type", "🔥 Level", "✅ Conf", "⚡ Action")
        self.low_risk_tree = ttk.Treeview(
            frame,
            columns=columns,
            show="headings",
            height=6,
            style="Cyber.Treeview"
        )
        for col in columns:
            self.low_risk_tree.heading(col, text=col)
            width = 120 if col in ("📡 Source", "🎯 Destination") else 90
            self.low_risk_tree.column(col, width=width, anchor='center')

        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.low_risk_tree.yview)
        self.low_risk_tree.configure(yscrollcommand=scrollbar.set)
        self.low_risk_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def create_payload_inspection_panel(self):
        """Create the Payload Inspection panel to show deep packet inspection results."""
        panel = tk.LabelFrame(
            self.views['dashboard'],
            text="🔬 PAYLOAD INSPECTION",
            font=("Orbitron", 12, "bold"),
            fg=self.theme['accent_info'],
            bg=self.theme['bg_primary'],
            bd=2,
            relief='solid'
        )
        panel.pack(fill=tk.BOTH, expand=False, pady=(0, 10))

        frame = tk.Frame(panel, bg=self.theme['bg_primary'])
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        columns = ("⏰ Time", "📡 Source", "🎯 Dest", "🏷️ Attack", "✅ Conf", 
                   "🔐 Encrypted", "📝 Signatures", "💡 Reason")
        self.payload_tree = ttk.Treeview(
            frame,
            columns=columns,
            show="headings",
            height=5,
            style="Cyber.Treeview"
        )
        for col in columns:
            self.payload_tree.heading(col, text=col)
            if col in ("📡 Source", "🎯 Dest"):
                width = 110
            elif col == "💡 Reason":
                width = 180
            else:
                width = 80
            self.payload_tree.column(col, width=width, anchor='center')

        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.payload_tree.yview)
        self.payload_tree.configure(yscrollcommand=scrollbar.set)
        self.payload_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def add_payload_inspection_event(self, details: dict):
        """Add a payload inspection result to the panel.
        
        Args:
            details: dict with keys:
                - time: timestamp string
                - src_ip: source IP
                - dst_ip: destination IP
                - attack_type: detected attack type
                - confidence: prediction confidence
                - is_encrypted: bool
                - signatures: list of signature matches
                - reason: decision reason
        """
        try:
            tree = getattr(self, 'payload_tree', None)
            if not tree:
                return
            
            ts = details.get('time', '')
            src = details.get('src_ip', '')
            dst = details.get('dst_ip', '')
            attack = details.get('attack_type', 'UNKNOWN')
            conf = details.get('confidence', 0.0)
            encrypted = "🔒 Yes" if details.get('is_encrypted', False) else "🔓 No"
            
            # Format signatures
            sigs = details.get('signatures', [])
            if sigs:
                sig_str = f"{len(sigs)} found"
            else:
                sig_str = "None"
            
            reason = details.get('reason', '')[:40]  # Truncate long reasons
            
            # Format confidence
            conf_str = f"{conf:.1%}" if isinstance(conf, float) else str(conf)
            
            # Add attack type emoji
            if attack.upper() != 'BENIGN' and attack.upper() != 'UNKNOWN':
                attack = f"⚠️ {attack}"
            
            iid = tree.insert('', tk.END, values=(
                ts, src, dst, attack, conf_str, encrypted, sig_str, reason
            ))
            
            try:
                tree.see(iid)
            except Exception:
                pass
            
            # Keep max rows
            max_rows = 200
            children = tree.get_children()
            excess = len(children) - max_rows
            if excess > 0:
                for rid in children[:excess]:
                    tree.delete(rid)
        except Exception:
            pass

    def create_log_viewer(self):
        """Create the enhanced log viewer."""
        log_frame = tk.LabelFrame(
            self.views['dashboard'],
            text="📋 SECURITY LOGS",
            font=("Orbitron", 12, "bold"),
            fg=self.theme['accent_primary'],
            bg=self.theme['bg_primary'],
            bd=2,
            relief='solid'
        )
        log_frame.pack(fill=tk.BOTH, expand=True)

        # Log text area
        self.result_text = scrolledtext.ScrolledText(
            log_frame,
            font=("Consolas", 10),
            bg=self.theme['bg_tertiary'],
            fg=self.theme['text_primary'],
            insertbackground=self.theme['accent_primary'],
            selectbackground=self.theme['hover'],
            wrap=tk.WORD
        )
        self.result_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Configure text tags for enhanced coloring
        self.setup_log_tags()

        # Log controls
        log_controls = tk.Frame(log_frame, bg=self.theme['bg_primary'])
        log_controls.pack(fill=tk.X, padx=10, pady=(0, 10))

        export_btn = self.create_cyber_button(
            log_controls, "💾 Export Logs", self._export_logs,
            bg_color=self.theme['accent_info']
        )
        export_btn.pack(side=tk.RIGHT, padx=5)

        clear_btn = self.create_cyber_button(
            log_controls, "🗑️ Clear Logs", self.clear_results,
            bg_color=self.theme['text_danger']
        )
        clear_btn.pack(side=tk.RIGHT, padx=5)

    def setup_log_tags(self):
        """Setup enhanced log text tags."""
        tags = {
            "benign": {"foreground": self.theme['text_success'], "font": ("Consolas", 10)},
            "dos": {"foreground": self.theme['text_danger'], "font": ("Consolas", 10, "bold")},
            "bruteforce": {"foreground": self.theme['text_warning'], "font": ("Consolas", 10, "bold")},
            "portscan": {"foreground": "#ff00ff", "font": ("Consolas", 10, "bold")},
            "unknown": {"foreground": self.theme['text_warning'], "font": ("Consolas", 10, "italic")},
            "blocked": {"foreground": self.theme['text_danger'], "font": ("Consolas", 10, "bold"), "background": "#330000"},
            "info": {"foreground": self.theme['accent_info'], "font": ("Consolas", 10)},
            "success": {"foreground": self.theme['text_success'], "font": ("Consolas", 10, "bold")},
            "warning": {"foreground": self.theme['text_warning'], "font": ("Consolas", 10, "bold")},
        }
        
        for tag, config in tags.items():
            self.result_text.tag_config(tag, **config)

    def create_status_bar(self):
        """Create the enhanced status bar."""
        self.status_bar = tk.Frame(self.app, bg=self.theme['bg_secondary'], height=30)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        self.status_bar.pack_propagate(False)

        # Status text
        self.status_var = tk.StringVar(value="🔒 System Initialized - Ready for monitoring")
        status_label = tk.Label(
            self.status_bar,
            textvariable=self.status_var,
            font=("Consolas", 10),
            fg=self.theme['text_primary'],
            bg=self.theme['bg_secondary'],
            anchor='w'
        )
        status_label.pack(side=tk.LEFT, padx=10, pady=5)

        # Time display
        self.time_var = tk.StringVar()
        time_label = tk.Label(
            self.status_bar,
            textvariable=self.time_var,
            font=("Consolas", 10),
            fg=self.theme['text_secondary'],
            bg=self.theme['bg_secondary']
        )
        time_label.pack(side=tk.RIGHT, padx=10, pady=5)

    def create_cyber_button(self, parent, text, command, bg_color=None, width=15):
        """Create a cybersecurity-styled button."""
        if bg_color is None:
            bg_color = self.theme['accent_primary']
            
        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg_color,
            fg=self.theme['bg_primary'],
            font=("Consolas", 9, "bold"),
            relief='solid',
            bd=2,
            width=width,
            cursor='hand2'
        )
        
        # Hover effects
        def on_enter(e):
            btn.config(bg=self.lighten_color(bg_color))
        
        def on_leave(e):
            btn.config(bg=bg_color)
            
        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)
        
        return btn

    def lighten_color(self, color):
        """Lighten a hex color for hover effects."""
        if color.startswith('#'):
            color = color[1:]
        rgb = tuple(int(color[i:i+2], 16) for i in (0, 2, 4))
        rgb = tuple(min(255, int(c * 1.2)) for c in rgb)
        return f"#{rgb[0]:02x}{rgb[1]:02x}{rgb[2]:02x}"

    def setup_keybindings(self):
        """Setup keyboard shortcuts."""
        self.app.bind('<F1>', lambda e: self.start_monitoring())
        self.app.bind('<F2>', lambda e: self.stop_monitoring())
        self.app.bind('<F5>', lambda e: self._clear_packet_table())
        self.app.bind('<Control-e>', lambda e: self._export_logs())
        self.app.bind('<Control-t>', lambda e: self.toggle_theme())

    def start_animations(self):
        """Start GUI animations."""
        self.update_time()
        self.animate_threat_indicator()

    def update_time(self):
        """Update the time display."""
        import datetime
        current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.time_var.set(f"🕒 {current_time}")
        self.app.after(1000, self.update_time)

    def animate_threat_indicator(self):
        """Animate the threat level indicator."""
        if self.threat_level > 0:
            self.blink_state = not self.blink_state
            if self.blink_state:
                if self.threat_level == 1:
                    self.threat_indicator.config(text="🟡 LOW RISK", fg=self.theme['text_warning'])
                elif self.threat_level == 2:
                    self.threat_indicator.config(text="🟠 MEDIUM RISK", fg=self.theme['text_warning'])
                else:
                    self.threat_indicator.config(text="🔴 HIGH RISK", fg=self.theme['text_danger'])
            else:
                self.threat_indicator.config(fg=self.theme['text_secondary'])
        
        self.app.after(500, self.animate_threat_indicator)

    def toggle_theme(self):
        """Toggle between light and dark themes."""
        self.theme_mode = 'light' if self.theme_mode == 'dark' else 'dark'
        self.theme = CyberSecurityTheme.LIGHT if self.theme_mode == 'light' else CyberSecurityTheme.DARK
        self.rebuild_gui()

    def rebuild_gui(self):
        """Rebuild GUI with new theme."""
        # Store current state
        current_view = None
        for name, view in self.views.items():
            if view.winfo_viewable():
                current_view = name
                break
        
        # Clear and rebuild
        for widget in self.app.winfo_children():
            widget.destroy()
        
        self.build_enhanced_gui()
        
        # Restore state
        if current_view:
            self._show_view(current_view)

    # Core functionality methods
    def start_monitoring(self):
        """Start real-time network monitoring."""
        if self.app_logic:
            self.app_logic.start_monitoring()
            self.monitoring_status.set("🟢 ONLINE")
            self.status_var.set("🚀 Monitoring started - Analyzing network traffic...")
            self._update_run_state(running=True)

    def stop_monitoring(self):
        """Stop real-time network monitoring."""
        if self.app_logic:
            self.app_logic.stop_monitoring()
            self.monitoring_status.set("⏸️ OFFLINE")
            self.status_var.set("⏹️ Monitoring stopped")
            self._update_run_state(running=False)

    def clear_results(self):
        """Clear result text."""
        self.result_text.delete(1.0, tk.END)
        self.status_var.set("🗑️ Logs cleared")

    def update_counters(self, total:int=0, benign:int=0, threats:int=0, blocked:int=0):
        """Update the metrics counters with enhanced styling."""
        try:
            if hasattr(self, 'metric_total'): 
                self.metric_total.config(text=f"{total:,}")
            if hasattr(self, 'metric_benign'): 
                self.metric_benign.config(text=f"{benign:,}")
            if hasattr(self, 'metric_threats'): 
                self.metric_threats.config(text=f"{threats:,}")
            if hasattr(self, 'metric_blocked'): 
                self.metric_blocked.config(text=f"{blocked:,}")
            
            # Update threat level based on threats
            if threats == 0:
                self.threat_level = 0
                self.threat_indicator.config(text="🟢 SECURE", fg=self.theme['text_success'])
            elif threats < 10:
                self.threat_level = 1
            elif threats < 50:
                self.threat_level = 2
            else:
                self.threat_level = 3
            
            summary = f"📊 Packets: {total:,} | ✅ Benign: {benign:,} | 🚨 Threats: {threats:,} | 🛡️ Blocked: {blocked:,}"
            self.stats_var.set(summary)
            
        except Exception:
            pass

    def add_low_risk_event(self, details: dict):
        """Append a low-risk threat event to the Low Risk Threats panel."""
        try:
            tree = getattr(self, 'low_risk_tree', None)
            if not tree:
                return
            ts = details.get('time', '')
            src = details.get('src_ip', '')
            dst = details.get('dst_ip', '')
            atype = details.get('attack_type', '')
            lvl = details.get('threat_level', '')
            conf = details.get('prediction_confidence', '')
            act = details.get('action_taken', '')
            iid = tree.insert('', tk.END, values=(ts, src, dst, atype, lvl, conf, act))
            try:
                tree.see(iid)
            except Exception:
                pass
            # Keep max rows
            max_rows = 500
            children = tree.get_children()
            excess = len(children) - max_rows
            if excess > 0:
                for rid in children[:excess]:
                    tree.delete(rid)
        except Exception:
            pass

    def add_packet_row(self, ts: str, src: str, dst: str, proto: str, size: int, sport: str, dport: str, label: str, action: str):
        """Add a packet row to the enhanced table."""
        try:
            if not hasattr(self, 'packet_tree') or self.packet_tree is None:
                return
            
            # Add emoji indicators based on label
            if label.lower() == 'benign':
                label = f"✅ {label}"
            elif 'dos' in label.lower():
                label = f"🚨 {label}"
            elif 'attack' in label.lower():
                label = f"⚠️ {label}"
            
            if action.lower() == 'blocked':
                action = f"🛡️ {action}"
            elif action.lower() == 'allowed':
                action = f"✅ {action}"
            
            iid = self.packet_tree.insert('', tk.END, values=(ts, src, dst, proto, size, sport, dport, label, action))
            
            try:
                self.packet_tree.see(iid)
            except Exception:
                pass
            
            # Keep max rows to avoid memory growth
            max_rows = 1000
            children = self.packet_tree.get_children()
            excess = len(children) - max_rows
            if excess > 0:
                for iid in children[:excess]:
                    self.packet_tree.delete(iid)
        except Exception:
            pass

    def _clear_packet_table(self):
        """Clear the packet table."""
        try:
            for iid in self.packet_tree.get_children():
                self.packet_tree.delete(iid)
            self.status_var.set("🗑️ Packet table cleared")
        except Exception:
            pass

    def _show_view(self, name: str):
        """Show a specific view."""
        for key, frame in self.views.items():
            if key == name:
                frame.pack(fill=tk.BOTH, expand=True)
            else:
                frame.pack_forget()

    def _export_logs(self):
        """Export logs with enhanced feedback."""
        try:
            content = self.result_text.get(1.0, tk.END)
            if not content.strip():
                messagebox.showinfo("💾 Export Logs", "No logs to export.")
                return
            
            path = filedialog.asksaveasfilename(
                defaultextension=".txt", 
                filetypes=[("Text Files", "*.txt"), ("Log Files", "*.log")], 
                title="Save security logs as"
            )
            if not path:
                return
            
            with open(path, 'w', encoding='utf-8') as f:
                f.write(f"# NG-FIREWALL Security Logs\n")
                f.write(f"# Exported: {self.time_var.get()}\n")
                f.write(f"# {'='*50}\n\n")
                f.write(content)
            
            messagebox.showinfo("💾 Export Logs", f"✅ Logs exported successfully to:\n{path}")
            self.status_var.set(f"💾 Logs exported to {path}")
        except Exception as e:
            messagebox.showerror("💾 Export Logs", f"❌ Failed to export logs:\n{e}")

    def _update_run_state(self, running: bool):
        """Update the running state with enhanced styling."""
        try:
            if running:
                self.start_btn.config(state=tk.DISABLED, bg=self.theme['text_secondary'])
                self.stop_btn.config(state=tk.NORMAL, bg=self.theme['text_danger'])
            else:
                self.start_btn.config(state=tk.NORMAL, bg=self.theme['text_success'])
                self.stop_btn.config(state=tk.DISABLED, bg=self.theme['text_secondary'])
        except Exception:
            pass

    def _sync_autoblock(self):
        """Sync autoblock setting."""
        try:
            if self.app_logic and hasattr(self.app_logic, 'autoblock_var'):
                self.app_logic.autoblock_var.set(bool(self.autoblock_var.get()))
                status = "enabled" if self.autoblock_var.get() else "disabled"
                self.status_var.set(f"🔒 Auto-block {status}")
        except Exception:
            pass

    def show_critical_threats(self):
        """Show critical threats with level >= 10."""
        try:
            if not self.app_logic:
                messagebox.showwarning("Critical Threats", "⚠️ App logic not loaded.")
                return
            
            # Get critical threats from database
            try:
                query = """
                    SELECT timestamp, attack_type, src_ip, dst_ip, protocol, 
                           anomaly_score, prediction_confidence, action_taken
                    FROM attacks 
                    WHERE src_ip IN (
                        SELECT src_ip FROM attacks 
                        GROUP BY src_ip 
                        HAVING COUNT(*) >= 10
                    )
                    ORDER BY timestamp DESC 
                    LIMIT 500
                """
                import sqlite3
                conn = sqlite3.connect(self.app_logic.config.DATABASE_FILE)
                cursor = conn.cursor()
                cursor.execute(query)
                rows = cursor.fetchall()
                conn.close()
                
                if not rows:
                    messagebox.showinfo("Critical Threats", "✅ No critical threats detected (level < 10)")
                    return
                
                # Create themed window
                theme = self.theme
                win = tk.Toplevel(self.app)
                win.title("🔴 Critical Threats (Level ≥ 10)")
                win.geometry("1100x700")
                win.configure(bg=theme['bg_primary'])
                
                # Header
                header = tk.Frame(win, bg=theme['bg_secondary'], height=60)
                header.pack(fill=tk.X, padx=10, pady=10)
                header.pack_propagate(False)
                
                tk.Label(header, text="🔴 CRITICAL THREATS (Level ≥ 10)", 
                        font=("Orbitron", 16, "bold"),
                        fg=theme['text_danger'], 
                        bg=theme['bg_secondary']).pack(pady=15)
                
                # Info label
                info_frame = tk.Frame(win, bg=theme['bg_primary'])
                info_frame.pack(fill=tk.X, padx=20, pady=(0, 10))
                
                tk.Label(info_frame, 
                        text=f"⚠️ Showing IPs with 10+ attacks | Total records: {len(rows)}",
                        font=("Consolas", 10, "bold"),
                        fg=theme['text_warning'],
                        bg=theme['bg_primary']).pack(anchor='w')
                
                # Table frame
                table_frame = tk.Frame(win, bg=theme['bg_tertiary'], relief='solid', bd=2)
                table_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 10))
                
                # Treeview
                columns = ("Time", "Attack Type", "Source IP", "Dest IP", "Protocol", 
                          "Anomaly", "Confidence", "Action")
                tree = ttk.Treeview(table_frame, columns=columns, show="headings", 
                                   style="Cyber.Treeview")
                
                for col in columns:
                    tree.heading(col, text=col)
                    width = 150 if col in ("Source IP", "Dest IP") else 120
                    tree.column(col, width=width, anchor='center')
                
                # Scrollbars
                vsb = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview)
                hsb = ttk.Scrollbar(table_frame, orient="horizontal", command=tree.xview)
                tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
                
                tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=2, pady=2)
                vsb.pack(side=tk.RIGHT, fill=tk.Y)
                hsb.pack(side=tk.BOTTOM, fill=tk.X)
                
                # Populate data
                for row in rows:
                    timestamp, attack_type, src_ip, dst_ip, protocol, anom, conf, action = row
                    
                    # Convert bytes to string if needed
                    timestamp = timestamp.decode() if isinstance(timestamp, bytes) else str(timestamp)
                    attack_type = attack_type.decode() if isinstance(attack_type, bytes) else str(attack_type)
                    src_ip = src_ip.decode() if isinstance(src_ip, bytes) else str(src_ip)
                    dst_ip = dst_ip.decode() if isinstance(dst_ip, bytes) else str(dst_ip)
                    action = action.decode() if isinstance(action, bytes) else str(action) if action else "logged"
                    
                    # Format timestamp
                    try:
                        from datetime import datetime
                        dt = datetime.fromisoformat(timestamp)
                        time_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                    except:
                        time_str = timestamp
                    
                    # Format numeric values safely
                    try:
                        anom_str = f"{float(anom):.3f}" if anom is not None else "N/A"
                    except:
                        anom_str = "N/A"
                    
                    try:
                        conf_str = f"{float(conf):.2%}" if conf is not None else "N/A"
                    except:
                        conf_str = "N/A"
                    
                    tree.insert('', tk.END, values=(
                        time_str, attack_type, src_ip, dst_ip, str(protocol),
                        anom_str, conf_str, action
                    ))
                
                # Footer with buttons
                footer = tk.Frame(win, bg=theme['bg_primary'])
                footer.pack(fill=tk.X, padx=20, pady=(0, 10))
                
                # Export button
                def export_critical():
                    try:
                        from tkinter import filedialog
                        path = filedialog.asksaveasfilename(
                            defaultextension=".csv",
                            filetypes=[("CSV Files", "*.csv")],
                            title="Export Critical Threats"
                        )
                        if path:
                            import csv
                            with open(path, 'w', newline='') as f:
                                writer = csv.writer(f)
                                writer.writerow(columns)
                                for row in rows:
                                    writer.writerow(row)
                            messagebox.showinfo("Export", f"✅ Exported {len(rows)} records to:\n{path}")
                    except Exception as e:
                        messagebox.showerror("Export Error", f"Failed to export:\n{e}")
                
                export_btn = tk.Button(footer, text="💾 Export to CSV", command=export_critical,
                                      bg=theme['accent_info'], fg=theme['bg_primary'],
                                      font=("Consolas", 10, "bold"), relief='solid', bd=2,
                                      width=15, cursor='hand2')
                export_btn.pack(side=tk.LEFT, padx=5)
                
                close_btn = tk.Button(footer, text="✖ Close", command=win.destroy,
                                     bg=theme['accent_primary'], fg=theme['bg_primary'],
                                     font=("Consolas", 10, "bold"), relief='solid', bd=2,
                                     width=15, cursor='hand2')
                close_btn.pack(side=tk.RIGHT)
                
                self.status_var.set(f"🔴 Viewing {len(rows)} critical threat records")
                
            except Exception as e:
                messagebox.showerror("Database Error", f"Failed to load critical threats:\n{e}")
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to show critical threats:\n{e}")

    def show_model_statistics(self):
        """Show ML model statistics including accuracy, precision, recall, F1-score AND live detection stats."""
        try:
            # Get model metrics from the loaded model
            if not self.app_logic or not self.app_logic.models:
                messagebox.showwarning("Model Statistics", "⚠️ Model not loaded. Cannot display statistics.")
                return
            
            # Create themed popup window
            theme = self.theme
            win = tk.Toplevel(self.app)
            win.title("🎯 ML Model & Detection Statistics")
            win.geometry("900x700")
            win.configure(bg=theme['bg_primary'])
            
            # Header
            header = tk.Frame(win, bg=theme['bg_secondary'], height=60)
            header.pack(fill=tk.X, padx=10, pady=10)
            header.pack_propagate(False)
            
            tk.Label(header, text="🎯 ML Model Performance & Detection Statistics", 
                    font=("Orbitron", 16, "bold"),
                    fg=theme['accent_primary'], 
                    bg=theme['bg_secondary']).pack(pady=15)
            
            # Scrollable content
            canvas = tk.Canvas(win, bg=theme['bg_primary'], highlightthickness=0)
            scrollbar = ttk.Scrollbar(win, orient="vertical", command=canvas.yview)
            scrollable_frame = tk.Frame(canvas, bg=theme['bg_primary'])
            
            scrollable_frame.bind(
                "<Configure>",
                lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
            )
            
            canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
            canvas.configure(yscrollcommand=scrollbar.set)
            
            canvas.pack(side="left", fill="both", expand=True, padx=10)
            scrollbar.pack(side="right", fill="y")
            
            content = scrollable_frame
            
            # Get metrics from model bundle
            metrics = self.app_logic.models.get('metrics', {})
            
            # ===== SECTION 1: MODEL INFORMATION =====
            info_frame = tk.LabelFrame(content, text="📋 Model Information",
                                      font=("Consolas", 11, "bold"),
                                      fg=theme['accent_primary'],
                                      bg=theme['bg_primary'],
                                      bd=2, relief='solid')
            info_frame.pack(fill=tk.X, pady=10, padx=20)
            
            model_type = type(self.app_logic.models.get('supervised')).__name__
            tk.Label(info_frame, text=f"Supervised Model: {model_type}",
                    font=("Consolas", 10), fg=theme['text_primary'],
                    bg=theme['bg_primary']).pack(anchor='w', padx=10, pady=5)
            
            unsup_type = type(self.app_logic.models.get('unsupervised')).__name__
            tk.Label(info_frame, text=f"Unsupervised Model: {unsup_type}",
                    font=("Consolas", 10), fg=theme['text_primary'],
                    bg=theme['bg_primary']).pack(anchor='w', padx=10, pady=5)
            
            feature_count = len(self.app_logic.models.get('feature_columns', []))
            tk.Label(info_frame, text=f"Features Used: {feature_count}",
                    font=("Consolas", 10), fg=theme['text_primary'],
                    bg=theme['bg_primary']).pack(anchor='w', padx=10, pady=5)
            
            # ===== SECTION 2: MODEL PERFORMANCE METRICS =====
            if metrics:
                perf_frame = tk.LabelFrame(content, text="📊 Model Training Performance",
                                          font=("Consolas", 11, "bold"),
                                          fg=theme['accent_primary'],
                                          bg=theme['bg_primary'],
                                          bd=2, relief='solid')
                perf_frame.pack(fill=tk.X, pady=10, padx=20)
                
                # Create metrics grid
                metrics_grid = tk.Frame(perf_frame, bg=theme['bg_primary'])
                metrics_grid.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
                
                # Display metrics
                row = 0
                metric_names = {
                    'accuracy': '🎯 Accuracy',
                    'precision': '🔍 Precision',
                    'recall': '📡 Recall',
                    'f1_score': '⚖️ F1-Score',
                    'test_accuracy': '✅ Test Accuracy'
                }
                
                for key, label in metric_names.items():
                    if key in metrics:
                        value = metrics[key]
                        
                        # Metric card
                        card = tk.Frame(metrics_grid, bg=theme['bg_secondary'],
                                       relief='solid', bd=2)
                        card.grid(row=row//2, column=row%2, padx=10, pady=10, sticky='ew')
                        
                        tk.Label(card, text=label, font=("Consolas", 10, "bold"),
                                fg=theme['text_secondary'],
                                bg=theme['bg_secondary']).pack(pady=(10, 5))
                        
                        # Color based on value
                        if value >= 0.9:
                            color = theme['text_success']
                        elif value >= 0.7:
                            color = theme['text_warning']
                        else:
                            color = theme['text_danger']
                        
                        tk.Label(card, text=f"{value:.2%}", 
                                font=("Orbitron", 18, "bold"),
                                fg=color, bg=theme['bg_secondary']).pack(pady=(0, 10))
                        
                        row += 1
                
                metrics_grid.columnconfigure(0, weight=1)
                metrics_grid.columnconfigure(1, weight=1)
            
            # ===== SECTION 3: LIVE DETECTION STATISTICS =====
            try:
                stats = self.app_logic.logger.get_statistics()
                
                live_frame = tk.LabelFrame(content, text="🚨 Live Detection Statistics",
                                          font=("Consolas", 11, "bold"),
                                          fg=theme['accent_primary'],
                                          bg=theme['bg_primary'],
                                          bd=2, relief='solid')
                live_frame.pack(fill=tk.X, pady=10, padx=20)
                
                # Detection summary
                summary_grid = tk.Frame(live_frame, bg=theme['bg_primary'])
                summary_grid.pack(fill=tk.X, padx=10, pady=10)
                
                # Total attacks
                total_card = tk.Frame(summary_grid, bg=theme['bg_secondary'], relief='solid', bd=2)
                total_card.grid(row=0, column=0, padx=5, pady=5, sticky='ew')
                tk.Label(total_card, text="📊 Total Attacks", font=("Consolas", 9, "bold"),
                        fg=theme['text_secondary'], bg=theme['bg_secondary']).pack(pady=(5, 0))
                tk.Label(total_card, text=str(stats.get('total_attacks', 0)), 
                        font=("Orbitron", 16, "bold"),
                        fg=theme['text_danger'], bg=theme['bg_secondary']).pack(pady=(0, 5))
                
                # Known attacks
                known_card = tk.Frame(summary_grid, bg=theme['bg_secondary'], relief='solid', bd=2)
                known_card.grid(row=0, column=1, padx=5, pady=5, sticky='ew')
                tk.Label(known_card, text="✅ Known Attacks", font=("Consolas", 9, "bold"),
                        fg=theme['text_secondary'], bg=theme['bg_secondary']).pack(pady=(5, 0))
                tk.Label(known_card, text=str(stats.get('known_attacks', 0)), 
                        font=("Orbitron", 16, "bold"),
                        fg=theme['text_warning'], bg=theme['bg_secondary']).pack(pady=(0, 5))
                
                # Unknown attacks
                unknown_card = tk.Frame(summary_grid, bg=theme['bg_secondary'], relief='solid', bd=2)
                unknown_card.grid(row=0, column=2, padx=5, pady=5, sticky='ew')
                tk.Label(unknown_card, text="❓ Unknown Attacks", font=("Consolas", 9, "bold"),
                        fg=theme['text_secondary'], bg=theme['bg_secondary']).pack(pady=(5, 0))
                tk.Label(unknown_card, text=str(stats.get('unknown_attacks', 0)), 
                        font=("Orbitron", 16, "bold"),
                        fg=theme['accent_info'], bg=theme['bg_secondary']).pack(pady=(0, 5))
                
                # Malicious IPs
                ips_card = tk.Frame(summary_grid, bg=theme['bg_secondary'], relief='solid', bd=2)
                ips_card.grid(row=0, column=3, padx=5, pady=5, sticky='ew')
                tk.Label(ips_card, text="🎯 Malicious IPs", font=("Consolas", 9, "bold"),
                        fg=theme['text_secondary'], bg=theme['bg_secondary']).pack(pady=(5, 0))
                tk.Label(ips_card, text=str(stats.get('malicious_ips', 0)), 
                        font=("Orbitron", 16, "bold"),
                        fg=theme['text_danger'], bg=theme['bg_secondary']).pack(pady=(0, 5))
                
                summary_grid.columnconfigure(0, weight=1)
                summary_grid.columnconfigure(1, weight=1)
                summary_grid.columnconfigure(2, weight=1)
                summary_grid.columnconfigure(3, weight=1)
                
                # Attack types breakdown
                atk_types = stats.get('attack_types', {}) or {}
                if atk_types:
                    types_label = tk.Label(live_frame, text="🔍 Attack Types Breakdown:",
                                          font=("Consolas", 10, "bold"),
                                          fg=theme['text_primary'],
                                          bg=theme['bg_primary'])
                    types_label.pack(anchor='w', padx=10, pady=(10, 5))
                    
                    types_text = tk.Text(live_frame, height=6, wrap=tk.WORD,
                                        font=("Consolas", 9),
                                        bg=theme['bg_tertiary'],
                                        fg=theme['text_primary'],
                                        relief='flat')
                    types_text.pack(fill=tk.X, padx=10, pady=(0, 10))
                    
                    for attack_type, count in sorted(atk_types.items(), key=lambda x: x[1], reverse=True):
                        types_text.insert(tk.END, f"  • {attack_type}: {count}\n")
                    
                    types_text.config(state='disabled')
                
            except Exception as e:
                tk.Label(content, text=f"⚠️ Could not load live statistics: {e}",
                        font=("Consolas", 9), fg=theme['text_warning'],
                        bg=theme['bg_primary']).pack(pady=10, padx=20)
            
            # Close button
            footer = tk.Frame(win, bg=theme['bg_primary'])
            footer.pack(fill=tk.X, padx=20, pady=10)
            
            close_btn = tk.Button(footer, text="✖ Close", command=win.destroy,
                                 bg=theme['accent_primary'], fg=theme['bg_primary'],
                                 font=("Consolas", 10, "bold"), relief='solid', bd=2,
                                 width=15, cursor='hand2')
            close_btn.pack(side=tk.RIGHT)
            
            self.status_var.set("📊 Viewing model & detection statistics")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to show statistics:\n{e}")

    def run(self):
        """Start the enhanced GUI application."""
        # Ensure window is visible, focused, and on top
        self.app.deiconify()
        self.app.lift()
        self.app.focus_force()
        self.app.mainloop()

    # Additional methods for compatibility
    def attach_app_logic(self, app_logic):
        """Attach application logic."""
        self.app_logic = app_logic

    def set_theme(self, mode: str):
        """Set theme mode."""
        if mode in ('light', 'dark'):
            self.theme_mode = mode
            self.toggle_theme()

    # Placeholder methods for missing functionality
    def _add_sidebar_btn(self, label, command):
        """Legacy method for compatibility."""
        return self.create_cyber_button(self.sidebar, label, command)

    def _metric_card(self, parent, title):
        """Legacy method for compatibility."""
        return self.create_metric_card(parent, title, "0", self.theme['accent_primary'])

    def _show_about(self):
        """Show about dialog."""
        messagebox.showinfo("About NG-FIREWALL", 
                           "🛡️ NG-FIREWALL\n"
                           "Next Generation Firewall with ML IDS\n"
                           "Enhanced Cybersecurity Theme\n\n"
                           "Keyboard Shortcuts:\n"
                           "F1 - Start Monitoring\n"
                           "F2 - Stop Monitoring\n"
                           "F5 - Clear Packet Table\n"
                           "Ctrl+E - Export Logs\n"
                           "Ctrl+T - Toggle Theme")

    def _menu_start_export(self):
        """Start feature export."""
        if self.app_logic and hasattr(self.app_logic, 'start_feature_export'):
            path = filedialog.asksaveasfilename(
                defaultextension=".csv", 
                filetypes=[("CSV Files", "*.csv")], 
                title="Export features to CSV"
            )
            if path:
                self.app_logic.start_feature_export(path)
                self.status_var.set(f"📊 Exporting features to {path}")

    def _menu_stop_export(self):
        """Stop feature export."""
        if self.app_logic and hasattr(self.app_logic, 'stop_feature_export'):
            self.app_logic.stop_feature_export()
            self.status_var.set("⏹️ Feature export stopped")


