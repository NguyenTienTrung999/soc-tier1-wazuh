# Lab 01 — Mini-SOC SIEM Deployment, Alert Triage, Custom Rules & Healthcheck

## Objective
Build a lightweight, realistic SOC Tier 1 lab to practice daily shift operations:
1. Deploy **Wazuh SIEM `v4.14.12`** (Manager, Indexer, Dashboard) on Docker Desktop (WSL2).
2. Ingest multi-source logs from both **Windows 11 (`Sysmon`)** and **Ubuntu 22.04 (`SSH` + `Nginx` + `DVWA`)**.
3. Perform hands-on **alert triage**, **cross-service event correlation**, and **host-level CLI verification**.
4. Author & validate **custom correlation rules** mapped to **MITRE ATT&CK**.
5. Automate **SIEM agent healthcheck** via Python and the Wazuh REST API.

## Lab Artifacts
- **Incident Escalation Report:** [incident-report-IR-2026-001.md](./incident-report-IR-2026-001.md)
- **Tier 1 Triage Playbook:** [playbook-ssh-web-triage.md](./playbook-ssh-web-triage.md)
- **Custom Wazuh Rules:** [local_rules.xml](./local_rules.xml)
- **SIEM Healthcheck Script:** [wazuh_healthcheck.py](./wazuh_healthcheck.py)
- **Reproducible Linux/DVWA Target:** [linux-target/](./linux-target/)

---

## 1. Multi-Source SIEM Setup & Shift Healthcheck

Both Windows (`001 win11-endpoint`) and Linux (`002 linux-web-target`) agents enrolled and reported `active` on Wazuh `v4.14.12`. Host security posture (CIS Ubuntu 22.04 Benchmark SCA) and asset visibility (listening ports `22`, `80`, processes `nginx`/`sshd`, outbound agent telemetry `1514`) were verified via **Endpoints**, **Configuration Assessment**, and **IT Hygiene**.

![Active Windows and Linux Agents](./screenshots/01-endpoints-active.png)

![CIS Ubuntu 22.04 SCA Assessment](./screenshots/03-cis-sca-benchmark.png)

![IT Hygiene Ports and Processes](./screenshots/04-it-hygiene-ports-processes.png)

---

## 2. Alert Triage #1 — Web SQL Injection (`Rule 31106`, MITRE `T1190`)

- **Alert:** `A web attack returned code 200 (success).` (`Rule 31106`, Level 6) from `/var/log/nginx/access.log`.
- **5W1H Analysis:**
  - **Source IP:** `172.19.0.1` (lab attacker host)
  - **Payload (`data.url`):** `/login.php?id=1%27%20UNION%20SELECT%201--` -> clear **SQL Injection** attempt (**True Positive**).
  - **User-Agent:** `WindowsPowerShell/5.1` -> indicates scripted/automated probing rather than a normal browser.
  - **Impact & Context:** Checking **View surrounding documents** showed an immediate follow-up SSH login attempt (`Rule 5710`) from the same IP (`172.19.0.1`) and confirmed the HTTP `200` response size (`1523` bytes) matched a clean `/login.php` response (no database dump confirmed, but active multi-service probing required escalation).

![SQL Injection Rule 31106 Details](./screenshots/07-sqli-31106-details.png)

![Surrounding Document Context Showing Cross-Service Correlation](./screenshots/06-sqli-surrounding-context.png)

---

## 3. Alert Triage #2 — SSH Brute-Force Correlation (`Rule 5710 -> 5712`) & Linux Verification

- Simulated rapid invalid-user SSH login attempts against `linux-web-target:22` (`admin_fake`).
- Wazuh ingested individual failed logins (`Rule 5710`, Level 5) from `/var/log/auth.log` and automatically correlated them into **`Rule 5712` (Level 10 — `sshd: brute force trying to get access to the system. Non existent user.`)**.
- **Host Verification (Linux CLI):** Checked `/var/log/auth.log` (all connections closed at `[preauth]`, no `Accepted password`), `last -n 5` (zero successful sessions), and `ss -tulnp` (only expected listeners on `22`/`80`, no unauthorized backdoor sockets).

![SSH Brute Force Correlation Events](./screenshots/08-ssh-bruteforce-5712-events.png)

![SSH Rule 5710 Document Details](./screenshots/09-ssh-5710-details.png)

![MITRE ATT&CK Framework Coverage](./screenshots/10-mitre-attack-framework.png)

---

## 4. Detection Engineering — Custom Correlation Rules (`100101` & `100102`)

To catch automated web reconnaissance that normally generates low-severity `404` noise (`Rule 31101`), I authored two custom rules in [local_rules.xml](./local_rules.xml) and validated them via `wazuh-logtest` and live web probing:
- **`Rule 100101` (Level 8):** Detects HTTP probing of sensitive paths (`/.env`, `/.git`, `/backup.sql`, `/wp-login.php`, `/phpinfo.php`) using PCRE2 matching.
- **`Rule 100102` (Level 12 — High):** Stateful correlation rule firing when the same source IP triggers `100101` 5+ times within 60 seconds, mapped to **MITRE ATT&CK `T1595.003` (Wordlist Scanning)**.

![Custom local_rules.xml in Wazuh Editor](./screenshots/11-custom-local-rules-editor.png)

![Custom Rule 100101 and High-Severity Correlation Rule 100102 Alerts](./screenshots/12-custom-rule-100102-events.png)

![Custom Rule 100101 Document Details](./screenshots/13-custom-rule-100101-details.png)

---

## 5. SOC Ops Automation — Python SIEM Healthcheck

To automate routine Tier 1 shift healthchecks (monitoring disconnected agents or stale log sources), I wrote [wazuh_healthcheck.py](./wazuh_healthcheck.py) using only the Python standard library. It authenticates against the Wazuh REST API (`:55000`), validates every agent's `status` and `lastKeepAlive` age (threshold: 15 min), and returns exit code `1` if any agent is unhealthy.

```powershell
# Run built-in unit self-check
python .\wazuh_healthcheck.py --self-check

# Run live check against local Wazuh SIEM
$env:WAZUH_API_PASS = "<your-wazuh-api-password>"
python .\wazuh_healthcheck.py
```

![Python SIEM Healthcheck Output](./screenshots/14-python-siem-healthcheck.png)
