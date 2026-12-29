Enterprise Brute Force Detection & Investigation Using Splunk

A Hands-On SOC Home Lab Project

1. Project Overview

This project demonstrates a practical Security Operations Center (SOC) workflow using Splunk Enterprise.

A controlled SMB authentication attack simulation was performed from Kali Linux against a dedicated Windows lab account. Windows Security logs were collected using Splunk Universal Forwarder and analyzed in Splunk Enterprise.

SPL queries were developed to identify repeated failed authentication attempts, investigate suspicious login activity, and generate scheduled alerts.

2. Project Objectives

- Simulate controlled failed SMB authentication attempts.
- Collect Windows Security authentication events.
- Configure centralized log forwarding.
- Detect repeated failed login attempts using SPL.
- Configure scheduled searches and alerts.
- Build a SOC monitoring dashboard.
- Investigate failed and successful authentication events.

3. Lab Environment

| Component | Role | IP Address |
|---|---|---|
| Kali Linux | Attacker Machine | 192.168.20.10 |
| Windows 10 | Victim Machine | 192.168.20.20 |
| Windows Host + Splunk | SIEM Server | 192.168.20.1 |

Virtualization: VMware Workstation  
Network: Custom VMnet2 Host-Only Network  
Subnet: 192.168.20.0/24  
Splunk Receiving Port: TCP 9997  
Splunk Web Port: TCP 8000  

4. Tools & Technologies

- Splunk Enterprise
- Splunk Universal Forwarder
- Kali Linux
- Windows 10
- VMware Workstation
- Windows Event Viewer
- Search Processing Language (SPL)
- SMB Protocol

5. Attack Simulation

A controlled SMB authentication test was performed from Kali Linux against the dedicated Windows lab account `SOC_LabUser`.

The simulation generated failed authentication events, which were collected from Windows Security logs and forwarded to Splunk Enterprise.

The activity was performed in an isolated virtual lab environment.

6 . Windows Event Analysis

The investigation focused on the following Windows Security Event IDs:

| Event ID | Description |
|---|---|
| 4625 | Failed Logon |
| 4624 | Successful Logon |

Important event details observed:

- Target Account: SOC_LabUser
- Source IP Address: 192.168.20.10
- Workstation: KALI
- Logon Type: 3 (Network)
- Authentication Package: NTLM
- Status: 0xC000006D
- SubStatus: 0xC000006A

7. Brute Force Detection Using SPL

A detection query was developed to identify repeated failed authentication attempts within a five-minute interval.

 Detection Query

```spl
index=main EventCode=4625 earliest=-24h
| search "SOC_LabUser" "192.168.20.10"
| bin _time span=5m
| stats count as Failed_Attempts by _time host
| where Failed_Attempts >= 3
| sort - _time
```

 Detection Logic

- Event ID: 4625
- Target Account: SOC_LabUser
- Source IP: 192.168.20.10
- Threshold: 3 or more matching failed attempts
- Time Window: 5 minutes

When the threshold is reached, the search identifies suspicious authentication activity.

8. Splunk SOC Dashboard

A seven-panel monitoring dashboard was created in Splunk Enterprise.

The dashboard includes:

1. Total Failed Login Attempts
2. Failed Login Attempts Over Time
3. Top Attacker IP Addresses
4. Targeted User Accounts
5. Latest Failed Login Events
6. Detected Brute-Force Activity
7. Authentication Event Summary

The dashboard provides visibility into authentication activity and helps an analyst investigate suspicious login patterns.

9. Scheduled Alert Configuration

A scheduled Splunk alert was configured to detect repeated failed authentication attempts.

| Setting | Configuration |
|---|---|
| Alert Name | Brute Force Attack Detection - SOC Lab |
| Schedule | Every 5 Minutes |
| Severity | Medium |
| Trigger Condition | Search Returns Matching Results |
| Detection Threshold | 3 or More Matching Failed Attempts |

The alert was tested through controlled authentication attempts, and triggered alert entries were observed in Splunk.

10. Authentication Investigation

Failed and successful authentication events were analyzed for the dedicated lab account.

The investigation used Windows Event IDs 4625 and 4624 to understand authentication activity.

This helped demonstrate basic SOC investigation skills, including event analysis, account identification, source IP identification, and suspicious login detection.

11. Repository Structure

```text
Splunk-Brute-Force-Detection-Lab/
│
├── screenshots/
│
├── spl-queries/
│
├── architecture/
│
├── documentation/
│
└── README.md
```

12. Key Learning Outcomes

Through this project, I gained practical experience in:

- Windows Security Event Monitoring
- SIEM Log Collection and Forwarding
- Splunk Search Processing Language (SPL)
- Failed Login Analysis
- Brute Force Detection Methodology
- Scheduled Alert Configuration
- SOC Dashboard Development
- Basic Security Incident Investigation

13. Conclusion

This project demonstrates a practical SOC Level 1 workflow, starting with controlled attack simulation and security log collection, followed by detection, alerting, dashboard monitoring, and investigation using Splunk Enterprise.

It helped strengthen my understanding of SIEM operations and the fundamentals of security monitoring and incident investigation.

14. Disclaimer

This project was performed in an isolated virtual lab environment for educational purposes. Only dedicated lab systems and accounts were used.

This is a Splunk-based practical SOC lab project, not a custom-developed software application.
