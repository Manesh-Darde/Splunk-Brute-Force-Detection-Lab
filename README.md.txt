# Enterprise Brute Force Detection & Investigation Using Splunk

## Project Overview

This project demonstrates a hands-on Security Operations Center (SOC) workflow for detecting and investigating suspicious authentication activity using Splunk Enterprise.

A controlled SMB login attack simulation was performed in an isolated virtual lab. Windows Security logs were collected and forwarded to Splunk, where SPL queries were used to identify repeated failed login attempts and generate alerts.

## Objectives

- Simulate controlled failed login attempts in a lab environment.
- Collect Windows authentication events.
- Forward security logs to Splunk.
- Detect repeated failed login attempts using SPL.
- Configure scheduled searches and alerts.
- Build a SOC monitoring dashboard.
- Investigate failed and successful authentication events.

## Lab Environment

| Component |              Platform             | IP Address    |
|-----------|-----------------------------------|---------------|
| Attacker  | Kali Linux                        | 192.168.20.10 |
| Victim    | Windows 10                        | 192.168.20.20 |
| SIEM      | Splunk Enterprise on Windows Host | 192.168.20.1  |

**Network:** VMware Custom VMnet2 – Host-only network  
**Log Forwarding Port:** TCP 9997  
**Splunk Web Port:** TCP 8000  
**Log Collection:** Splunk Universal Forwarder

## Architecture
![SOC Lab Architecture](architecture/SOC_Lab_Architecture.png)
The lab consists of three main systems:

1. Kali Linux – Performs controlled SMB authentication testing.
2. Windows 10 – Generates Security authentication events.
3. Splunk Enterprise – Collects, searches, detects and visualizes security events.

See the `architecture/` directory for the lab architecture diagram.

## Detection Methodology

Windows Security Event ID 4625 was used to identify failed logon attempts.

The detection logic groups failed login events into five-minute intervals and identifies activity meeting the configured threshold.

### SPL Detection Query

```spl
index=main EventCode=4625 earliest=-24h
| search "SOC_LabUser" "192.168.20.10"
| bin _time span=5m
| stats count as Failed_Attempts by _time host
| where Failed_Attempts >= 3
```

**Detection condition:** Three or more failed login attempts within a five-minute interval, matching the lab account and attacker IP.

## Windows Event IDs Investigated

| Event ID |    Description   |
|----------|------------------|
|   4624   | Successful logon |
|   4625   | Failed logon     |

The investigation also examined authentication details such as source IP, target account, logon type and failure status.

## Splunk Dashboard

The SOC dashboard contains seven monitoring panels:

1. Total Failed Login Attempts
2. Failed Login Attempts Over Time
3. Top Attacker IP Addresses
4. Targeted User Accounts
5. Latest Failed Login Events
6. Detected Brute-Force Activity
7. Authentication Event Summary

## Alert Configuration

A scheduled Splunk alert was configured to identify repeated failed authentication attempts.

- Alert name: Brute Force Attack Detection - SOC Lab
- Schedule: Every 5 minutes
- Detection threshold: 3 or more failed attempts
- Severity: Medium
- Trigger condition: Search returns matching results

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

## Tools & Technologies

- Splunk Enterprise
- Splunk Universal Forwarder
- Kali Linux
- Windows 10
- VMware Workstation
- Windows Event Viewer
- Search Processing Language (SPL)
- SMB
- Windows Security Logs

## Learning Outcomes

- Understanding Windows authentication events.
- SIEM log collection and forwarding.
- Writing SPL detection queries.
- Identifying suspicious authentication patterns.
- Configuring scheduled searches and alerts.
- Building security monitoring dashboards.
- Performing basic SOC alert investigation.

## Disclaimer

This project was performed in an isolated, controlled lab environment for educational purposes. Authentication testing was restricted to a dedicated lab account and authorized virtual machines.

This is a Splunk-based practical lab project, not a custom-developed software application.
