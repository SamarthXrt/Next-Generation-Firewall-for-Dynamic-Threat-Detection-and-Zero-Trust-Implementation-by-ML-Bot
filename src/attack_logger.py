"""
Attack Logger Module - Records all detected attacks for future reference.
Uses SQLite database to store attack patterns, IP addresses, timestamps, and attack types.
"""

import sqlite3
import os
import pandas as pd
from datetime import datetime
from typing import List, Dict, Optional, Tuple

# Prefer centralized config DATABASE_FILE
try:
    import config
    DATABASE_FILE = getattr(config, 'DATABASE_FILE', None)
    if DATABASE_FILE is None:
        raise AttributeError("DATABASE_FILE not found in config")
except (ImportError, AttributeError):
    # Fallback to project directory if config not available
    PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
    DATABASE_FILE = os.path.join(PROJECT_DIR, 'firewall_attack_log.db')

class AttackLogger:
    """Manages attack logging to SQLite database."""
    
    def __init__(self, db_path: str = DATABASE_FILE):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize SQLite database with required tables."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Attacks table - stores all detected attacks
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                is_known INTEGER NOT NULL,
                src_ip TEXT,
                dst_ip TEXT,
                protocol TEXT,
                flow_duration REAL,
                tot_fwd_pkts INTEGER,
                tot_bwd_pkts INTEGER,
                totlen_fwd_pkts REAL,
                totlen_bwd_pkts REAL,
                anomaly_score REAL,
                prediction_confidence REAL,
                action_taken TEXT,
                notes TEXT
            )
        ''')
        
        # Known attack patterns table - for quick reference
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS known_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attack_type TEXT NOT NULL,
                avg_flow_duration REAL,
                avg_tot_fwd_pkts REAL,
                avg_tot_bwd_pkts REAL,
                avg_totlen_fwd_pkts REAL,
                avg_totlen_bwd_pkts REAL,
                protocol TEXT,
                count INTEGER DEFAULT 1,
                first_seen TEXT,
                last_seen TEXT
            )
        ''')
        
        # IP threat levels table - tracks malicious IPs
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ip_threats (
                ip TEXT PRIMARY KEY,
                threat_level INTEGER DEFAULT 1,
                attack_count INTEGER DEFAULT 1,
                first_seen TEXT,
                last_seen TEXT,
                attack_types TEXT,
                is_blocked INTEGER DEFAULT 0
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def log_attack(self, attack_data: Dict):
        """Log a detected attack to the database.
        
        Args:
            attack_data: Dictionary containing attack information:
                - attack_type: 'BENIGN', 'DoS', 'BruteForce', 'PortScan', 'UNKNOWN', etc.
                - is_known: Boolean indicating if attack type is known
                - src_ip: Source IP address
                - dst_ip: Destination IP address
                - protocol: Network protocol
                - flow_duration, tot_fwd_pkts, etc.: Feature values
                - anomaly_score: Anomaly score for unknown attacks
                - prediction_confidence: Confidence score for known attacks
                - action_taken: What action was taken (e.g., 'blocked', 'logged')
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        timestamp = datetime.now().isoformat()
        
        cursor.execute('''
            INSERT INTO attacks (
                timestamp, attack_type, is_known, src_ip, dst_ip, protocol,
                flow_duration, tot_fwd_pkts, tot_bwd_pkts, totlen_fwd_pkts, totlen_bwd_pkts,
                anomaly_score, prediction_confidence, action_taken, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            timestamp,
            attack_data.get('attack_type', 'UNKNOWN'),
            1 if attack_data.get('is_known', False) else 0,
            attack_data.get('src_ip'),
            attack_data.get('dst_ip'),
            attack_data.get('protocol'),
            attack_data.get('flow_duration'),
            attack_data.get('tot_fwd_pkts'),
            attack_data.get('tot_bwd_pkts'),
            attack_data.get('totlen_fwd_pkts'),
            attack_data.get('totlen_bwd_pkts'),
            attack_data.get('anomaly_score'),
            attack_data.get('prediction_confidence'),
            attack_data.get('action_taken', 'logged'),
            attack_data.get('notes')
        ))
        
        # Update known patterns if it's a known attack type
        if attack_data.get('is_known') and attack_data.get('attack_type') != 'BENIGN':
            self._update_known_pattern(conn, cursor, attack_data, timestamp)
        
        # Update IP threat levels
        if attack_data.get('src_ip'):
            self._update_ip_threat(conn, cursor, attack_data, timestamp)
        
        conn.commit()
        conn.close()
    
    def _update_known_pattern(self, conn, cursor, attack_data: Dict, timestamp: str):
        """Update or insert known attack pattern statistics."""
        attack_type = attack_data.get('attack_type')
        
        cursor.execute('SELECT * FROM known_patterns WHERE attack_type = ?', (attack_type,))
        existing = cursor.fetchone()
        
        if existing:
            # Update existing pattern
            cursor.execute('''
                UPDATE known_patterns
                SET count = count + 1,
                    avg_flow_duration = (avg_flow_duration * count + ?) / (count + 1),
                    avg_tot_fwd_pkts = (avg_tot_fwd_pkts * count + ?) / (count + 1),
                    avg_tot_bwd_pkts = (avg_tot_bwd_pkts * count + ?) / (count + 1),
                    avg_totlen_fwd_pkts = (avg_totlen_fwd_pkts * count + ?) / (count + 1),
                    avg_totlen_bwd_pkts = (avg_totlen_bwd_pkts * count + ?) / (count + 1),
                    last_seen = ?
                WHERE attack_type = ?
            ''', (
                attack_data.get('flow_duration', 0),
                attack_data.get('tot_fwd_pkts', 0),
                attack_data.get('tot_bwd_pkts', 0),
                attack_data.get('totlen_fwd_pkts', 0),
                attack_data.get('totlen_bwd_pkts', 0),
                timestamp,
                attack_type
            ))
        else:
            # Insert new pattern
            cursor.execute('''
                INSERT INTO known_patterns (
                    attack_type, avg_flow_duration, avg_tot_fwd_pkts, avg_tot_bwd_pkts,
                    avg_totlen_fwd_pkts, avg_totlen_bwd_pkts, protocol,
                    count, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ''', (
                attack_type,
                attack_data.get('flow_duration', 0),
                attack_data.get('tot_fwd_pkts', 0),
                attack_data.get('tot_bwd_pkts', 0),
                attack_data.get('totlen_fwd_pkts', 0),
                attack_data.get('totlen_bwd_pkts', 0),
                attack_data.get('protocol'),
                timestamp,
                timestamp
            ))
    
    def _update_ip_threat(self, conn, cursor, attack_data: Dict, timestamp: str):
        """Update IP threat level based on attack history."""
        src_ip = attack_data.get('src_ip')
        attack_type = attack_data.get('attack_type')
        
        cursor.execute('SELECT * FROM ip_threats WHERE ip = ?', (src_ip,))
        existing = cursor.fetchone()
        
        if existing:
            # Update existing IP threat
            cursor.execute('''
                UPDATE ip_threats
                SET attack_count = attack_count + 1,
                    threat_level = threat_level + 1,
                    last_seen = ?,
                    attack_types = CASE
                        WHEN attack_types IS NULL OR attack_types = '' THEN ?
                        WHEN attack_types NOT LIKE '%' || ? || '%' THEN attack_types || ',' || ?
                        ELSE attack_types
                    END
                WHERE ip = ?
            ''', (timestamp, attack_type, attack_type, attack_type, src_ip))
        else:
            # Insert new IP threat
            cursor.execute('''
                INSERT INTO ip_threats (
                    ip, threat_level, attack_count, first_seen, last_seen, attack_types
                ) VALUES (?, 1, 1, ?, ?, ?)
            ''', (src_ip, timestamp, timestamp, attack_type))
    
    def get_attack_history(self, limit: int = 100) -> pd.DataFrame:
        """Get recent attack history as DataFrame."""
        conn = sqlite3.connect(self.db_path)
        df = pd.read_sql_query(
            'SELECT * FROM attacks ORDER BY timestamp DESC LIMIT ?',
            conn,
            params=(limit,)
        )
        conn.close()
        return df
    
    def get_known_patterns(self) -> pd.DataFrame:
        """Get all known attack patterns."""
        conn = sqlite3.connect(self.db_path)
        df = pd.read_sql_query('SELECT * FROM known_patterns ORDER BY count DESC', conn)
        conn.close()
        return df
    
    def get_malicious_ips(self, min_threat_level: int = 2) -> pd.DataFrame:
        """Get IPs with threat level above threshold."""
        conn = sqlite3.connect(self.db_path)
        df = pd.read_sql_query(
            'SELECT * FROM ip_threats WHERE threat_level >= ? ORDER BY threat_level DESC',
            conn,
            params=(min_threat_level,)
        )
        conn.close()
        return df

    def get_ip_threat_level(self, ip: str) -> int:
        """Return current threat level for an IP (0 if not present)."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT threat_level FROM ip_threats WHERE ip = ?', (ip,))
        row = cursor.fetchone()
        conn.close()
        return int(row[0]) if row and row[0] is not None else 0
    
    def get_unknown_attacks(self, limit: int = 100) -> pd.DataFrame:
        """Get all unknown attacks for analysis."""
        conn = sqlite3.connect(self.db_path)
        df = pd.read_sql_query(
            'SELECT * FROM attacks WHERE is_known = 0 ORDER BY timestamp DESC LIMIT ?',
            conn,
            params=(limit,)
        )
        conn.close()
        return df
    
    def mark_ip_blocked(self, ip: str):
        """Mark an IP as blocked."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('UPDATE ip_threats SET is_blocked = 1 WHERE ip = ?', (ip,))
        conn.commit()
        conn.close()
    
    def get_statistics(self) -> Dict:
        """Get overall statistics about attacks."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        stats = {}
        
        # Total attacks
        cursor.execute('SELECT COUNT(*) FROM attacks')
        stats['total_attacks'] = cursor.fetchone()[0]
        
        # Known vs Unknown
        cursor.execute('SELECT COUNT(*) FROM attacks WHERE is_known = 1')
        stats['known_attacks'] = cursor.fetchone()[0]
        cursor.execute('SELECT COUNT(*) FROM attacks WHERE is_known = 0')
        stats['unknown_attacks'] = cursor.fetchone()[0]
        
        # Attack types breakdown
        cursor.execute('''
            SELECT attack_type, COUNT(*) as count 
            FROM attacks 
            WHERE attack_type != 'BENIGN'
            GROUP BY attack_type 
            ORDER BY count DESC
        ''')
        stats['attack_types'] = dict(cursor.fetchall())
        
        # Malicious IPs
        cursor.execute('SELECT COUNT(*) FROM ip_threats WHERE threat_level >= 2')
        stats['malicious_ips'] = cursor.fetchone()[0]
        
        conn.close()
        return stats

