"""
Print the contents of the lab database (loan_lab.db) in plain text.
Run it from the folder that holds loan_lab.db:  python view_db.py
"""

import sqlite3
from pathlib import Path

DB = Path(__file__).parent / "loan_lab.db"

if not DB.exists():
    print("No loan_lab.db here yet. Run the app once (python app.py) first.")
    raise SystemExit(0)

db = sqlite3.connect(DB)
db.row_factory = sqlite3.Row

print("=== users (the fake accounts) ===")
for r in db.execute("SELECT username, password, role FROM users"):
    print(f"  {r['username']:10}  {r['password']:16}  {r['role']}")

print()
print("=== loans (applications you have created) ===")
rows = list(db.execute("SELECT id, applicant, amount, status FROM loans ORDER BY id"))
if not rows:
    print("  (none yet - submit an application in the app, then run this again)")
for r in rows:
    print(f"  #{r['id']:<3}  {r['applicant']:10}  amount {r['amount']:<8}  {r['status']}")

db.close()
