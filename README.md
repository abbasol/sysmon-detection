# Sysmon Behavioral Threat Detection Lab

End-to-end **SOC Detection Engineering** lab focusing on behavioral endpoint monitoring using **Microsoft Sysmon**, **Winlogbeat**, and **Elastic Stack (Elasticsearch & Kibana)** mapped to the **MITRE ATT&CK** framework.

## Lab Architecture

| Component | Role | Details |
| :--- | :--- | :--- |
| **DC01 (Windows Server)** | Target Endpoint | Runs Sysmon (`Microsoft-Windows-Sysmon/Operational`) and forwards telemetry via **Winlogbeat** (`winlogbeat-*`). |
| **Kali Linux** | SOC Workstation | Hosts **Elasticsearch** and **Kibana** via Docker for log ingestion, KQL hunting, and alerting. |

## Lab Setup

- **Sysmon** installed on DC01 with the SwiftOnSecurity configuration.
- **Winlogbeat** ships the `Microsoft-Windows-Sysmon/Operational` channel to Elasticsearch.
- **Elasticsearch and Kibana** run in Docker on Kali, bound to the lab interface only.
- **Network:** isolated host-only, no internet access from the Domain Controller.

## Attack Simulations & MITRE ATT&CK Mapping

| # | Attack Technique | MITRE ID | Sysmon Event | Simulated Command / Action | Key Telemetry Indicators |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Encoded PowerShell Execution** | `T1059.001` | Event `1` | `powershell.exe -NoProfile -EncodedCommand <Base64>` | `Image` ends with `powershell.exe` and `CommandLine` contains `-EncodedCommand`. |
| **2** | **Scheduled Task Persistence** | `T1053.005` | Event `1` | `schtasks /create /tn "LabUpdater" /tr "cmd.exe /c echo lab" /sc onlogon /f` | Execution of `schtasks.exe` with `/create` and `/sc onlogon` flags. |
| **3** | **Domain Group Discovery** | `T1069.002` | Event `1` | `net group "Domain Admins" /domain` | `net.exe` spawning `net1.exe` with a `CommandLine` containing `group "Domain Admins" /domain`. |
| **4** | **Registry Run Key Persistence** | `T1547.001` | Event `13` | `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v LabUpdater ...` | Modification of `TargetObject` matching `*\CurrentVersion\Run\*`. |
| **5** | **System Owner Discovery** | `T1033` | Event `1` | `whoami /all` | Execution of `whoami.exe` enumerating user privileges and group memberships. |

## Detection Rules (KQL)

All rules are Kibana **Elasticsearch query** rules on the `winlogbeat-*` index. They run every 1 minute over the last 5 minutes and fire when the match count is above 0.

| Rule Name | MITRE ID | Event ID | KQL Query |
| :--- | :--- | :--- | :--- |
| **Encoded PowerShell** | `T1059.001` | `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\powershell.exe and winlog.event_data.CommandLine: *EncodedCommand*` |
| **Scheduled Task Created** | `T1053.005` | `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\schtasks.exe and winlog.event_data.CommandLine: *create*` |
| **Domain Group Discovery** | `T1069.002` | `1` | `agent.name: DC01 and event.code: "1" and (winlog.event_data.Image: *\\net.exe or winlog.event_data.Image: *\\net1.exe) and winlog.event_data.CommandLine: *"Domain Admins"*` |
| **Registry Run Key Persistence** | `T1547.001` | `13` | `agent.name: DC01 and event.code: "13" and winlog.event_data.TargetObject: *\\CurrentVersion\\Run\\*` |
| **System Owner User Discovery** | `T1033` | `1` | `agent.name: DC01 and event.code: "1" and winlog.event_data.Image: *\\whoami.exe` |

## How I Tested

1. Ran each simulation on DC01 and confirmed the event in Kibana Discover (Event ID, `Image`, `CommandLine`).
2. Built one rule per technique and tested each with a 24 hour window until it turned **Active**.
3. Set every rule back to a 5 minute window for realistic alerting.

## Lessons Learned

- **Know the baseline first.** On a Domain Controller, Event ID 22 (DNS Query) is the most frequent Sysmon event and is mostly noise. Normal processes such as `taskhostw.exe` and `slui.exe` appear constantly. Rules only make sense once you know what normal looks like.
- **Active vs Recovered.** Recovered means no new matching events in the window. It does not mean the attack is over.
- **Wildcard matching is case-sensitive** on keyword fields, so a rule that matches `*create*` can miss `/Create`.

## Limitations

- Single Domain Controller with no real user traffic, so the noise level is much lower than production.
- Rules match on strings in `Image` and `CommandLine`. Renamed binaries or obfuscation can evade them.
- Simulations are simple and known. Rules have no actions (no email or chat notification).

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

GitHub: [abbasol](https://github.com/abbasol)
