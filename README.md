# Enterprise Security Portfolio Intelligence & TCO Optimizer
An analytical portfolio governance engine designed for enterprise **Cyber Architecture & Product Management** teams. It ingests fragmented tool inventory, license entitlement, consumption telemetry, contract renewal dates, ServiceNow CMDB records, and **MITRE ATT&CK / NIST CSF 2.0** coverage mappings to surface unprompted insights, eliminate shelf-ware, and build audit-ready decommissioning business cases.

---

## Business Problem Solved
In large regulated enterprises managing 30+ security platforms under hybrid or **Operate-Transform-Optimize (OTO)** managed service models:
* **License Schedules Hide True Overlap:** Two tools may list similar marketing features on an invoice while covering completely different stages of the attack chain—or vice versa.
* **CMDB & Contract Data Drift:** Tools lose technical owners (`Orphaned_Record` in ServiceNow CMDB) yet continue auto-renewing annually.
* **Missed In-Year Savings:** Identifying a redundant tool *after* its 60-to-90-day renewal notice window passes locks the budget for another year.

---

## Analytical Architecture & Data Lineage

```text
+-----------------------+   +-----------------------+   +-----------------------+

|  Contract & Finance   |   |  ServiceNow CMDB &    |   |  MITRE ATT&CK &       |
|  (Spend, Entitlement, |   |  Telemetry Logs       |   |  NIST CSF 2.0 Matrix  |
|   Renewal Calendar)   |   |  (Active Consumption) |   |  (Technique & Score)  |
+-----------+-----------+   +-----------+-----------+   +-----------+-----------+

            |                           |                           |
            +---------------------------+---------------------------+
                                        |
                                        v
                     +-------------------------------------+

                     |   Reconciliation & Lineage Layer    |
                     |  (Flag Orphaned CMDB & Partial IDs) |
                     +------------------+------------------+
                                        |
                                        v
                     +-------------------------------------+

                     |   Python Portfolio Analytics Engine |
                     |  • Utilization & Shelf-Ware Calc    |
                     |  • Renewal Window Sequencing        |
                     |  • MITRE Set-Subset Overlap Check   |
                     +------------------+------------------+
                                        |
                                        v
                     +-------------------------------------+

                     |  Executive Decision & Power BI Pack |
                     |  (Costed Decommission Option Set)   |
                     +-------------------------------------+
```

---

## Key Executive Findings (Sample 15-Platform Estate)
Running `portfolio_analyzer.py` against `security_portfolio_data.csv` surfaces the following high-impact insights:

| Metric | Value | Executive Takeaway |
| :--- | :--- | :--- |
| **Total Annual Portfolio Spend** | **$11,880,000** | Concentrated heavily in `Protect` ($5.03M) and `Detect` ($2.64M) domains. |
| **Estimated Shelf-Ware Waste** | **$3,471,500 (29.2%)** | Nearly 30% of licensed capacity sits unused across legacy and overlapping tools. |
| **Orphaned CMDB Spend** | **$1,620,000** | 3 legacy platforms (`SEC-06`, `SEC-12`, `SEC-15`) lack verified CMDB owners yet remain on active billing. |
| **Immediate In-Year Savings (<120 Days)** | **$2,590,000** | 5 underutilized/redundant contracts renew within 120 days—requiring immediate notice to capture savings. |

### 1. True MITRE ATT&CK Functional Overlap (Decommission Candidates)
Using mathematical set-subset comparison (`Tool A Techniques ⊆ Tool B Techniques`) paired with a **0–3 Coverage Maturity Score** (`0=None`, `1=Log`, `2=Alert`, `3=Block`):
* **Legacy Symantec EPP (`SEC-02`) -> Covered 100% by CrowdStrike Falcon (`SEC-01`):** CrowdStrike covers all three Symantec techniques (`T1059`, `T1055`, `T1486`) at Maturity Level `3` (Automated Blocking) vs. Symantec's Level `2` (Detection). **Action:** Decommission ahead of `2027-03-15` renewal (**$680K annual savings**).
* **Legacy QRadar SIEM (`SEC-06`) -> Covered 100% by Splunk Enterprise Security (`SEC-05`):** Splunk covers `T1078` and `T1110` at Level `2` vs. QRadar's Level `1`, while QRadar sits at 15% utilization with an `Orphaned_Record` CMDB status. **Action:** Decommission ahead of `2027-02-28` renewal (**$790K annual savings**).
* **Legacy BlueCoat Proxy (`SEC-12`) -> Covered 100% by Zscaler Internet Access (`SEC-11`):** Zscaler covers `T1071` and `T1105` at Level `3` vs. BlueCoat's Level `1` (8.2% utilization). **Action:** Decommission ahead of `2027-02-15` renewal (**$520K annual savings**).
* **Legacy Tape Vaulting (`SEC-15`) -> Covered 100% by Veeam Backup (`SEC-14`):** Veeam covers `T1486` at Level `3` vs. Tape's Level `1` (18% utilization). **Action:** Decommission ahead of `2027-03-01` renewal (**$310K annual savings**).

### 2. Right-Sizing vs. Blind Consolidation (Nuanced Judgment)
* **Microsoft Defender for Office (`SEC-04`) vs. Proofpoint (`SEC-03`):** Both cover `T1566.001` and `T1566.002` (Phishing), but Defender is utilized by 18,000 specific M365 cloud-native users. Rather than full decommissioning, **right-size entitlement from 55,000 to 20,000 seats** ahead of `2027-04-30` (**~$261K savings**).

---

## How to Run Locally
```bash
git clone https://github.com
cd enterprise-security-portfolio-tco-optimizer
pip install pandas
python portfolio_analyzer.py
```
