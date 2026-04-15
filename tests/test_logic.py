# tests/test_logic.py
# Run this to quickly verify the core logic works before launching the app.
# Usage: python tests/test_logic.py

import os
import sys

# Add the parent directory to path so we can import from the root
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir  = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

from classifier import predict_url
from database import is_blacklisted, add_to_blacklist

# ──────────────────────────────────────────────
# TEST 1 – Safe URL
# ──────────────────────────────────────────────
print("=" * 50)
print("TEST 1: Safe URL (https://google.com)")
result, reasons = predict_url("https://google.com")
print(f"  Phishing?  {result}")
for r in reasons:
    print(f"    → {r}")

# ──────────────────────────────────────────────
# TEST 2 – Suspicious URL
# ──────────────────────────────────────────────
print("\nTEST 2: Suspicious URL (http://192.168.1.1/login@paypal)")
result, reasons = predict_url("http://192.168.1.1/login@paypal")
print(f"  Phishing?  {result}")
for r in reasons:
    print(f"    → {r}")

# ──────────────────────────────────────────────
# TEST 3 – Blacklist check
# ──────────────────────────────────────────────
print("\nTEST 3: Blacklist lookup for http://malicious-site.com")
bl = is_blacklisted("http://malicious-site.com")
print(f"  In blacklist? {bl if bl else 'No'}")

print("\n" + "=" * 50)
print("All tests completed.")
