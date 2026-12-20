import pandas as pd
from datetime import datetime

# 1. Load the enterprise security portfolio dataset
df = pd.read_csv("security_portfolio_data.csv")
reference_date = datetime(2026, 12, 20)

# 2. Calculate Utilization Rate & Shelf-Ware (Unused Entitlement Cost)
df["Utilization_Pct"] = (df["Licenses_Active"] / df["Licenses_Purchased"]) * 100
df["Unused_Licenses"] = df["Licenses_Purchased"] - df["Licenses_Active"]
df["Shelfware_Waste_USD"] = (df["Unused_Licenses"] / df["Licenses_Purchased"]) * df["Annual_Cost_USD"]

# 3. Calculate Days to Contract Renewal
df["Renewal_Date"] = pd.to_datetime(df["Renewal_Date"])
df["Days_To_Renewal"] = (df["Renewal_Date"] - reference_date).dt.days

# 4. Detect True Functional Overlap via MITRE ATT&CK Techniques
def find_overlapping_tools(dataframe):
    overlaps = []
    for i, row_a in dataframe.iterrows():
        tech_a = set(row_a["MITRE_Techniques_Covered"].split(";"))
        for j, row_b in dataframe.iterrows():
            if i != j:
                tech_b = set(row_b["MITRE_Techniques_Covered"].split(";"))
                # Check if Tool B covers 100% of Tool A's techniques at equal or higher maturity
                if tech_a.issubset(tech_b) and row_b["Coverage_Maturity_Score"] >= row_a["Coverage_Maturity_Score"]:
                    overlaps.append({
                        "Decommission_Candidate": row_a["Tool_Name"],
                        "Covered_By_Primary_Tool": row_b["Tool_Name"],
                        "Redundant_Annual_Cost_USD": row_a["Annual_Cost_USD"],
                        "Days_To_Renewal": row_a["Days_To_Renewal"],
                        "CMDB_Status": row_a["CMDB_Status"]
                    })
    return pd.DataFrame(overlaps)

# 5. Flag Urgent Renewal & Shelf-Ware Action Items (<120 Days to Renewal & <50% Utilization)
urgent_candidates = df[(df["Days_To_Renewal"] <= 120) & (df["Utilization_Pct"] < 50.0)].sort_values(by="Days_To_Renewal")
overlap_df = find_overlapping_tools(df)

# 6. Print Executive Portfolio Intelligence Summary
print("=" * 75)
print("EXECUTIVE SECURITY PORTFOLIO INTELLIGENCE & TCO SUMMARY")
print("=" * 75)
print(f"Total Annual Portfolio Spend:      ${df['Annual_Cost_USD'].sum():,.2f}")
print(f"Total Estimated Shelf-Ware Waste:  ${df['Shelfware_Waste_USD'].sum():,.2f}")
print(f"Orphaned CMDB Records Spend:       ${df[df['CMDB_Status'] == 'Orphaned_Record']['Annual_Cost_USD'].sum():,.2f}")
print("\n--- NIST CSF DOMAIN SPEND BREAKDOWN ---")
print(df.groupby("NIST_Domain")[["Annual_Cost_USD", "Shelfware_Waste_USD"]].sum().to_string())

print("\n--- URGENT DECOMMISSION / RIGHT-SIZING CANDIDATES (<120 DAYS TO RENEWAL) ---")
print(urgent_candidates[["Tool_ID", "Tool_Name", "Utilization_Pct", "Annual_Cost_USD", "Shelfware_Waste_USD", "Days_To_Renewal", "CMDB_Status"]].to_string(index=False))

print("\n--- MITRE ATT&CK TRUE FUNCTIONAL OVERLAP (REDUNDANT TOOLS) ---")
print(overlap_df.to_string(index=False))
