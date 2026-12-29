SPL Queries - Brute Force Detection & Investigation

Overview
This folder contains SPL (Search Processing Language) queries used in the Splunk SOC lab for Windows authentication monitoring, brute-force detection, and security investigation.

Query List

01. failed_login_events.spl
    Purpose: Identify failed login events (Event ID 4625).

02. successful_login_events.spl
    Purpose: Identify successful login events (Event ID 4624).

03. brute_force_detection.spl
    Purpose: Detect repeated failed login attempts.

04. attacker_ip_analysis.spl
    Purpose: Analyze source IP addresses.

05. targeted_account_analysis.spl
    Purpose: Identify targeted user accounts.

06. latest_failed_logins.spl
    Purpose: Investigate recent failed login events.

07. authentication_summary.spl
    Purpose: Summarize failed and successful logins.

08. failed_account_extraction.spl
    Purpose: Extract account names from failed login events.

09. successful_account_extraction.spl
    Purpose: Extract account names from successful login events.

10. authentication_investigation.spl
    Purpose: Review authentication activity chronologically.

Detection Logic

The primary brute-force detection query:

- Searches for Windows Event ID 4625.
- Filters events for the dedicated lab account and attacker IP.
- Groups events into five-minute intervals.
- Identifies intervals containing three or more matching failed attempts.

Lab Environment

SIEM: Splunk Enterprise
Log Source: Windows Security Logs
Event IDs: 4624 and 4625
Lab Account: SOC_LabUser
Attacker IP: 192.168.20.10

How to Run the Queries

1. Open Splunk Search & Reporting.
2. Open the required .spl file.
3. Copy its query.
4. Paste it into the Splunk search bar.
5. Select the appropriate time range.
6. Run the search and review the results.

Note

These queries are documented for the controlled SOC lab environment. Validate each query in Splunk before using its results as investigation evidence.