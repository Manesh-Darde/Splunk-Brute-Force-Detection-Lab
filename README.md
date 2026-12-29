**# Enterprise Brute Force Detection & Investigation Using Splunk

**A Hands-On SOC Home Lab Project**

## Project Overview

This project demonstrates a practical Security Operations Center (SOC) workflow using Splunk Enterprise.

A controlled SMB authentication attack simulation was performed from Kali Linux against a dedicated Windows lab account. Windows Security logs were collected using Splunk Universal Forwarder and analyzed in Splunk Enterprise.

SPL queries were developed to identify repeated failed authentication attempts, investigate suspicious login activity and generate scheduled alerts.

## Project Objectives

- Simulate controlled failed SMB authentication attempts.
- Collect Windows Security authentication events.
- Configure centralized log forwarding.
- Detect repeated failed login attempts using SPL.
- Configure scheduled searches and alerts.
- Build a SOC monitoring dashboard.
- Investigate failed and successful authentication events.

## Lab Architecture

The lab uses three main systems connected through an isolated VMware host-only network.

![SOC Lab Architecture](architecture/SOC_Lab_Architecture.png)

### Lab Components

| Component | Role | IP Address |
|---|---|---|
| Kali Linux | Attacker machine | 192.168.20.10 |
| Windows 10 | Victim machine | 192.168.20.20 |
| Windows Host + Splunk | SIEM server | 192.168.20.1 |

**Network:** VMware Custom VMnet2  
**Subnet:** 192.168.20.0/24  
**Forwarding Port:** TCP 9997  
**Splunk Web Port:** TCP 8000

## Tools & Technologies

- Splunk Enterprise
- Splunk Universal Forwarder
- Kali Linux
- Windows 10
- VMware Workstation
- Windows Event Viewer
- Search Processing Language (SPL)
- SMB

## Attack Simulation

A controlled SMB authentication test was performed from Kali Linux against the dedicated Windows lab account `SOC_LabUser`.

The simulation generated failed authentication events that were collected from Windows Security logs.

### Attack Evidence

![Kali Attack Simulation](screenshots/04_Kali_Attack_Simulation.png)

## Windows Event Analysis

The investigation focused on two Windows Security Event IDs:

| Event ID | Description |
|---|---|
| 4625 | Failed logon |
| 4624 | Successful logon |

The failed logon events included:

- Target account: SOC_LabUser
- Source IP: 192.168.20.10
- Workstation: KALI
- Logon Type: 3 (Network)
- Authentication Package: NTLM
- Status: 0xC000006D
- SubStatus: 0xC000006A

### Windows Event Viewer Evidence

![Windows Event 4625](screenshots/03_Windows_Event_4625.png)

## Brute Force Detection Using SPL

A detection query was created to identify repeated failed login attempts within a five-minute interval.

```spl
index=main EventCode=4625 earliest=-24h
| search "SOC_LabUser" "192.168.20.10"
| bin _time span=5m
| stats count as Failed_Attempts by _time host
| where Failed_Attempts >= 3
| sort - _time
```

**Detection conditions:**

- Event ID: 4625
- Target account: SOC_LabUser
- Source IP: 192.168.20.10
- Threshold: 3 or more matching failed attempts
- Time window: 5 minutes

### Detection Evidence

![Splunk Brute Force Detection](screenshots/05_Splunk_Brute_Force_Detection.png)

## Splunk SOC Dashboard

A seven-panel monitoring dashboard was created to visualize authentication activity.

The dashboard includes:

1. Total Failed Login Attempts
2. Failed Login Attempts Over Time
3. Top Attacker IP Addresses
4. Targeted User Accounts
5. Latest Failed Login Events
6. Detected Brute-Force Activity
7. Authentication Event Summary

### Dashboard Overview

![SOC Dashboard Overview](screenshots/01_SOC_Dashboard_Overview.png)

### Dashboard Monitoring Panels

![SOC Dashboard Panels](screenshots/02_SOC_Dashboard_Panels.png)

## Scheduled Alert Configuration

A scheduled Splunk alert was configured to identify repeated failed authentication attempts.

| Setting | Configuration |
|---|---|
| Alert Name | Brute Force Attack Detection - SOC Lab |
| Schedule | Every 5 minutes |
| Severity | Medium |
| Trigger Condition | Search returns matching results |
| Detection Threshold | 3 or more matching failed attempts |

### Triggered Alert Evidence

![Splunk Triggered Alerts](screenshots/06_Splunk_Triggered_Alerts.png)

## Authentication Investigation

Failed and successful authentication events were analyzed to understand login activity for the dedicated lab account.

The authentication summary dashboard panel compares Event ID 4625 and Event ID 4624.

![Authentication Summary](screenshots/07_Splunk_Authentication_Summary.png)

## Repository Structure

```text
Splunk-Brute-Force-Detection-Lab/
│
├── screenshots/
├── spl-queries/
├── architecture/
├── documentation/
└── README.md
```

## Key Learning Outcomes

- Windows Security event monitoring.
- SIEM log collection and forwarding.
- SPL query development.
- Authentication event investigation.
- Brute-force detection methodology.
- Scheduled alert configuration.
- SOC dashboard development.
- Basic security incident investigation.

## Conclusion

This project demonstrates a practical SOC Level 1 workflow, from controlled attack simulation and security log collection to detection, alerting, dashboard monitoring and investigation using Splunk Enterprise.

## Disclaimer

This project was performed in an isolated virtual lab environment for educational purposes. Only dedicated lab systems and accounts were used.

This is a Splunk-based practical SOC lab project, not a custom-developed software application.**
