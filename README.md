# SOC Tier 1 Hands-On Portfolio

Practical Blue Team / SOC Analyst Tier 1 labs built from scratch to demonstrate end-to-end SIEM deployment, multi-source log ingestion, alert triage, event correlation, detection engineering, incident escalation reporting, and operational automation.

## Portfolio Labs

| Lab | Scope & Core Skills | Status |
|---|---|---|
| **[01 — Mini-SOC SIEM, Triage, Custom Rules & Healthcheck](./01-siem-lab/)** | Wazuh `4.14.12` (Docker), Windows 11 + Sysmon, Ubuntu 22.04 + SSH + Nginx + DVWA, SQLi & SSH Brute-Force triage, Linux CLI verification, MITRE ATT&CK, custom correlation rules (`100101`/`100102`), Python API healthcheck, Incident Report & Playbook | Completed |
| `02 — Windows Endpoint & Malware Triage` | Sysmon Event ID 1/3/11/13, Atomic Red Team, Process Explorer, Autoruns, TCPView | Planned |
| `03 — Mini-SOAR & Threat Intel Enrichment` | Automated IOC lookup (VirusTotal / AbuseIPDB) & alert enrichment workflow | Planned |

## Architecture Overview (Lab 1)

```mermaid
flowchart LR
  Win["Windows 11 Endpoint<br/>Sysmon + Wazuh Agent"] -->|TCP 1514/1515| Manager["Wazuh Manager 4.14.12<br/>Custom Rules + Correlation"]
  Linux["Ubuntu 22.04 Target<br/>SSH + Nginx + Wazuh Agent"] -->|TCP 1514/1515| Manager
  DVWA["DVWA Web App<br/>(Internal Docker Net)"] --- Linux
  Manager --> Indexer["Wazuh Indexer<br/>(OpenSearch)"]
  Indexer --> Dashboard["Wazuh Dashboard<br/>https://localhost"]
  Health["wazuh_healthcheck.py<br/>(Python API Monitor)"] -->|REST API :55000| Manager
```

## Key SOC Tier 1 Competencies Demonstrated

- **SIEM Deployment & Log Ingestion:** Configured multi-OS log collection across Windows Event Logs, Sysmon (`Microsoft-Windows-Sysmon/Operational`), Linux `auth.log`, Nginx access/error logs, CIS SCA benchmarks, and IT Hygiene inventory.
- **Alert Triage & Event Correlation:** Investigated SQL Injection (`Rule 31106`), SSH Brute-Force (`Rule 5710 -> 5712`), and cross-service multi-stage activity from a single source IP using DQL queries, surrounding document context, and Linux CLI checks (`auth.log`, `last`, `ss`).
- **Detection Engineering:** Authored and tested custom PCRE2 and stateful correlation rules (`100101`, `100102`) in `local_rules.xml` mapped to **MITRE ATT&CK (`T1595.003`)**.
- **SOC Documentation & Automation:** Produced a NIST SP 800-61–aligned Tier 2 [Escalation Report](./01-siem-lab/incident-report-IR-2026-001.md), a Tier 1 [Triage Playbook](./01-siem-lab/playbook-ssh-web-triage.md), and a zero-dependency [Python Agent Healthcheck script](./01-siem-lab/wazuh_healthcheck.py).
