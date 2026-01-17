#!/usr/bin/env python3
import sqlite3
conn = sqlite3.connect('data/firewall_attack_log.db')
cursor = conn.cursor()

# Get table info
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = cursor.fetchall()
print('📊 Database Tables:', [t[0] for t in tables])

for table in tables:
    print(f'\n{table[0]} columns:')
    cursor.execute(f'PRAGMA table_info({table[0]})')
    for col in cursor.fetchall():
        print(f'  - {col[1]} ({col[2]})')
        
# Get attack count
try:
    cursor.execute("SELECT COUNT(*) FROM attacks")
    count = cursor.fetchone()[0]
    print(f'\n✅ Total Attacks Logged: {count}')
    
    # Show recent
    print('\n📋 Recent Detected Attacks:')
    cursor.execute("SELECT * FROM attacks ORDER BY id DESC LIMIT 10")
    cols = [description[0] for description in cursor.description]
    print('  ' + ' | '.join(f'{c:20}' for c in cols[:5]))
    print('  ' + '-' * 100)
    for row in cursor.fetchall():
        vals = [str(v)[:20] for v in row[:5]]
        print('  ' + ' | '.join(f'{v:20}' for v in vals))
except Exception as e:
    print(f'\n❌ Error: {e}')

conn.close()
