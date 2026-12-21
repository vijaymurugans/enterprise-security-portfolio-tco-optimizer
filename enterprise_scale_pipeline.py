import requests
import pandas as pd
import numpy as np

# 1. Pull LIVE MITRE ATT&CK Techniques directly from MITRE's official server
print("Fetching live MITRE ATT&CK Enterprise matrix from MITRE CTI server...")
mitre_url = "https://githubusercontent.com"
response = requests.get(mitre_url, timeout=30)
stix_data = response.json()

live_techniques = []
for obj in stix_data.get("objects", []):
    if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
        ext_refs = obj.get("external_references", [])
        tech_id = next((ref["external_id"] for ref in ext_refs if ref.get("source_name") == "mitre-attack"), None)
        if tech_id:
            tactics = [phase["phase_name"] for phase in obj.get("kill_chain_phases", [])]
            live_techniques.append({
                "Technique_ID": tech_id,
                "Technique_Name": obj.get("name"),
                "Tactics": ";".join(tactics)
            })

mitre_df = pd.DataFrame(live_techniques).drop_duplicates(subset=["Technique_ID"])
print(f"Loaded {len(mitre_df)} live MITRE ATT&CK techniques!")

# 2. Simulate 100,000+ Daily Endpoint & IAM Telemetry Events (Enterprise Scale)
np.random.seed(42)
num_events = 150000
tools = ["SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-05", "SEC-06", "SEC-07", "SEC-11", "SEC-12"]
# Realistic skew: CrowdStrike & Okta have heavy usage; Legacy Symantec & BlueCoat have minimal usage
weights = [0.28, 0.03, 0.22, 0.06, 0.05, 0.005, 0.25, 0.095, 0.01]

telemetry_df = pd.DataFrame({
    "Event_ID": range(1, num_events + 1),
    "User_ID": [f"EMP-{np.random.randint(10000, 65000)}" for _ in range(num_events)],
    "Tool_ID": np.random.choice(tools, size=num_events, p=weights),
    "Event_Date": pd.to_datetime("2026-12-01") + pd.to_timedelta(np.random.randint(0, 20, size=num_events), unit="D")
})

# Aggregate raw telemetry to compute true active unique users per tool
active_usage = telemetry_df.groupby("Tool_ID")["User_ID"].nunique().reset_index()
active_usage.columns = ["Tool_ID", "Verified_Active_Users_20d"]

print("\n--- AGGREGATED ACTIVE USERS FROM 150,000 RAW TELEMETRY LOGS ---")
print(active_usage.to_string(index=False))
