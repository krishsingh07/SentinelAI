import sqlite3
import os

db_path = os.path.join(os.path.dirname(__file__), '..', '..', 'backend', 'python', 'sentinel_fastapi.db')
con = sqlite3.connect(db_path)
cur = con.cursor()

# 1. Delete duplicate target 'Basic Scan 2'
cur.execute("DELETE FROM targets WHERE name = 'Basic Scan 2'")

# 2. Ensure demo targets are authorized
cur.execute("UPDATE targets SET authorization_status = 'authorized', authorization_reference = 'SIMULATED-DEMO-AUTH' WHERE is_demo = 1")

# 3. Deduplicate demo vulnerabilities: keep only the latest row for each test_case_id in demo targets
rows = cur.execute("SELECT id, test_case_id, detected_at FROM vulnerabilities WHERE is_demo = 1 ORDER BY detected_at DESC").fetchall()
seen = set()
to_delete = []
for fid, tcid, _ in rows:
    if tcid in seen:
        to_delete.append(fid)
    else:
        seen.add(tcid)

for fid in to_delete:
    cur.execute("DELETE FROM vulnerabilities WHERE id = ?", (fid,))

# 4. Set exact rubric statuses on the seeded demo findings:
# 4 Confirmed, 1 False Positive, 1 Open
statuses = {
    'CSP-001': 'confirmed',
    'XCTO-001': 'confirmed',
    'HSTS-001': 'confirmed',
    'COOKIE-001': 'confirmed',
    'INFO-001': 'false_positive',
    'XFO-001': 'open',
}
for tcid, st in statuses.items():
    cur.execute("UPDATE vulnerabilities SET status = ? WHERE test_case_id = ? AND is_demo = 1", (st, tcid))

con.commit()

# 5. Check status counts
demo_status_counts = cur.execute("SELECT status, count(*) FROM vulnerabilities WHERE is_demo = 1 GROUP BY status").fetchall()
print('Demo status counts:', demo_status_counts)

all_status_counts = cur.execute("SELECT status, count(*) FROM vulnerabilities GROUP BY status").fetchall()
print('All status counts:', all_status_counts)

con.close()
