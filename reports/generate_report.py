#!/usr/bin/env python3

LOG_FILE = "/var/ossec/logs/active-responses-custom.log"

blocked = []
allowed = []
whitelisted = []
errors = []

with open(LOG_FILE, "r") as f:
    for line in f:
        if "BLOCKED" in line:
            blocked.append(line.strip())
        elif "ALLOWED" in line:
            allowed.append(line.strip())
        elif "WHITELISTED" in line:
            whitelisted.append(line.strip())
        elif "ERROR" in line:
            errors.append(line.strip())

print("=" * 55)
print("   THREAT RESPONSE PIPELINE — AUDIT REPORT")
print("=" * 55)
print(f"  Total IPs Blocked     : {len(blocked)}")
print(f"  Total IPs Allowed     : {len(allowed)}")
print(f"  Whitelisted (skipped) : {len(whitelisted)}")
print(f"  Errors                : {len(errors)}")
print("=" * 55)

if blocked:
    print("\n[BLOCKED EVENTS]")
    for b in blocked[-10:]:
        print(f"  {b}")

if errors:
    print("\n[ERRORS — last 5]")
    for e in errors[-5:]:
        print(f"  {e}")
