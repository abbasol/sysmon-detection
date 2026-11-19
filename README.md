# Sysmon Behavioral Threat Detection Lab

End-to-end **SOC Detection Engineering** lab focusing on behavioral endpoint monitoring using **Microsoft Sysmon**, **Winlogbeat**, and **Elastic Stack (Elasticsearch & Kibana)** mapped to the **MITRE ATT&CK** framework.

## Lab Architecture

| Component | Role | Details |
| :--- | :--- | :--- |
| **DC01 (Windows Server)** | Target Endpoint | Runs Sysmon (`Microsoft-Windows-Sysmon/Operational`) and forwards telemetry via **Winlogbeat** (`winlogbeat-*`). |
| **Kali Linux** | SOC Workstation | Hosts **Elasticsearch** and **Kibana** via Docker for log ingestion, KQL hunting, and alerting. |

## Detection Rules & MITRE ATT&CK Mapping

All rules are custom Kibana Elasticsearch query rules (`Check every: 1 minute`, `Lookback window: 5 minutes`) mapped to MITRE ATT&CK:

| # | Rule Name & Technique | MITRE ID | Sysmon Event | Detection Query (KQL) |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Encoded PowerShell Execution** | `T1059.001` | Event `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\powershell.exe and winlog.event_data.CommandLine: *EncodedCommand*` |
| **2** | **Scheduled Task Created** | `T1053.005` | Event `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\schtasks.exe and winlog.event_data.CommandLine: *create*` |
| **3** | **Domain Group Discovery** | `T1069.002` | Event `1` | `agent.name: DC01 and event.code: "1" and (winlog.event_data.Image: *\\net.exe or winlog.event_data.Image: *\\net1.exe) and winlog.event_data.CommandLine: *"Domain Admins"*` |
| **4** | **Registry Run Key Persistence** | `T1547.001` | Event `13` | `agent.name: DC01 and event.code: "13" and winlog.event_data.TargetObject: *\\CurrentVersion\\Run\\*` |
| **5** | **System Owner User Discovery** | `T1033` | Event `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\whoami.exe` |

## Screenshots

### Sysmon Threat Hunting Dashboard
![Dashboard](docs/dashboard.png)

### Detection Rules (MITRE Mapped)
![Rules](docs/rules.png)

### Events Collected from DC01 (Discover)
![Discover](docs/discover.png)

## Disclaimer
This lab runs on isolated virtual machines for educational and defensive research purposes only.

## Author
**Abbas Omer** — Focused on SOC Operations & Blue Team Defense  
GitHub: [abbasol](https://github.com/abbasol)
