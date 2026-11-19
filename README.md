# Sysmon Behavioral Threat Detection Lab

End-to-end **SOC Detection Engineering** lab focusing on behavioral endpoint monitoring using **Microsoft Sysmon**, **Winlogbeat**, and **Elastic Stack (Elasticsearch & Kibana)** mapped to the **MITRE ATT&CK** framework.

## Lab Architecture

| Component | Role | Details |
| :--- | :--- | :--- |
| **DC01 (Windows Server)** | Target Endpoint | Runs Sysmon (`Microsoft-Windows-Sysmon/Operational`) and forwards telemetry via **Winlogbeat** (`winlogbeat-*`). |
| **Kali Linux** | SOC Workstation | Hosts **Elasticsearch** and **Kibana** via Docker for log ingestion, KQL hunting, and alerting. |

## Attack Simulations & MITRE ATT&CK Mapping

| # | Attack Technique | MITRE ID | Sysmon Event | Simulated Command / Action | Key Telemetry Indicators |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Encoded PowerShell Execution** | `T1059.001` | Event `1` | `powershell.exe -NoProfile -EncodedCommand <Base64>` | `Image` ends with `powershell.exe` and `CommandLine` contains `-EncodedCommand`. |
| **2** | **Scheduled Task Persistence** | `T1053.005` | Event `1` | `schtasks /create /tn "LabUpdater" /tr "cmd.exe /c echo lab" /sc onlogon /f` | Execution of `schtasks.exe` with `/create` and `/sc onlogon` flags. |
| **3** | **Domain Group Discovery** | `T1069.002` | Event `1` | `net group "Domain Admins" /domain` | Process chain `powershell.exe` -> `net.exe` -> `net1.exe` querying Domain Admins. |
| **4** | **Registry Run Key Persistence** | `T1547.001` | Event `13` | `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v LabUpdater ...` | Modification of `TargetObject` matching `*\CurrentVersion\Run\*`. |
| **5** | **System Owner Discovery** | `T1033` | Event `1` | `whoami /all` | Execution of `whoami.exe` enumerating user privileges and group memberships. |

## Detection Rules (KQL)

| Rule Name | MITRE ID | Event ID | KQL Query |
| :--- | :--- | :--- | :--- |
| **Encoded PowerShell** | `T1059.001` | `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\powershell.exe and winlog.event_data.CommandLine: *EncodedCommand*` |
| **Scheduled Task Created** | `T1053.005` | `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\schtasks.exe and winlog.event_data.CommandLine: *create*` |
| **Domain Group Discovery** | `T1069.002` | `1` | `agent.name: DC01 and event.code: "1" and (winlog.event_data.Image: *\\net.exe or winlog.event_data.Image: *\\net1.exe) and winlog.event_data.CommandLine: *"Domain Admins"*` |
| **Registry Run Key Persistence** | `T1547.001` | `13` | `agent.name: DC01 and event.code: "13" and winlog.event_data.TargetObject: *\\CurrentVersion\\Run\\*` |
| **System Owner User Discovery** | `T1033` | `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\whoami.exe` |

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
Eng. Abbas Omer.

GitHub: abbasol
