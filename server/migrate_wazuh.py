import sqlite3

con = sqlite3.connect("/home/noc/rektorat/crowdsec-monitor/server/data/crowdsec_monitor.db")
cur = con.cursor()
cols = [col[1] for col in cur.execute("PRAGMA table_info(hosts)").fetchall()]
for col_name, col_def in [
    ("wazuh_installed", "BOOLEAN DEFAULT 0"),
    ("wazuh_status", "VARCHAR(30) DEFAULT 'not_installed'"),
    ("wazuh_version", "VARCHAR(50) DEFAULT ''"),
    ("wazuh_manager_ip", "VARCHAR(100) DEFAULT ''"),
    ("wazuh_agent_id", "VARCHAR(50) DEFAULT ''"),
    ("wazuh_last_syscheck", "DATETIME")
]:
    if col_name not in cols:
        cur.execute(f"ALTER TABLE hosts ADD COLUMN {col_name} {col_def}")
        print(f"Added column {col_name}")

cur.execute("""
CREATE TABLE IF NOT EXISTS wazuh_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    rule_id VARCHAR(50),
    level INTEGER DEFAULT 3,
    category VARCHAR(50) DEFAULT 'Host Security',
    description TEXT NOT NULL,
    file_path VARCHAR(255),
    attacker_ip VARCHAR(100),
    full_log TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
)
""")
con.commit()
print("Migration completed successfully.")
con.close()
