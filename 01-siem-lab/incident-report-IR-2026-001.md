# SOC Tier 1 Incident Escalation Report — `IR-2026-001`

| Field | Value |
|---|---|
| **Incident ID** | `IR-2026-001` |
| **Date / Shift** | 2026-12-25 (UTC+7) |
| **Analyst** | SOC Tier 1 Analyst (`NguyenTienTrung`) |
| **Classification** | **True Positive** — Multi-Service Reconnaissance & Brute-Force |
| **Severity** | **High** (Correlated Rule Level 12) |
| **Affected Asset** | `linux-web-target` (Agent ID `002`, IP `172.19.0.6`, Ubuntu 22.04.5 LTS) |
| **Escalation Target** | SOC Tier 2 / Infrastructure Security |
| **Status** | Escalated for Containment & Firewall Blocking |

---

## 1. Executive Summary
Between `20:06:39` and `20:45:35` (UTC+7) on `2026-12-25`, a single source IP (`172.19.0.1`) conducted three distinct hostile activities against the web/SSH server `linux-web-target`:
1. Scripted **SQL Injection** probing against `/login.php`.
2. Rapid **SSH Brute-Force** targeting a non-existent user (`admin_fake`).
3. Automated **sensitive web file scanning** (`/.env`, `/.git/config`, `/backup.sql`, `/wp-login.php`, `/phpinfo.php`).

Host-level verification confirmed **no successful unauthorized login** and **no rogue listening services/backdoors**. However, due to sustained multi-service targeting from a single origin and an HTTP `200` response on the SQLi probe, the incident is escalated to Tier 2 for IP containment and application log review.

---

## 2. Attack Timeline (UTC+7)

| Timestamp | Source Log | Wazuh Rule | Level | Event Summary | MITRE ATT&CK |
|---|---|---|---|---|---|
| `20:06:41.117` | `/var/log/nginx/access.log` | `31106` | 6 (Low/Med) | `GET /login.php?id=1%27%20UNION%20SELECT%201--` returned HTTP `200` (`1523` bytes), UA `WindowsPowerShell/5.1` | `T1190` — Exploit Public-Facing Application |
| `20:06:41.120` | `/var/log/auth.log` | `5710` | 5 (Low) | Invalid SSH user `hacker` from `172.19.0.1:50806` | `T1110.001`, `T1021.004` |
| `20:29:39 – 20:29:40` | `/var/log/auth.log` | `5710` (×10) | 5 (Low) | Repeated invalid SSH user `admin_fake` attempts from `172.19.0.1` | `T1110.001`, `T1021.004` |
| `20:29:41.972` | `/var/log/auth.log` | `5712` | **10 (Medium)** | Correlated alert: `sshd: brute force trying to get access to the system. Non existent user.` | `T1110` — Brute Force |
| `20:45:35.0xx – .1xx` | `/var/log/nginx/access.log` | `100101` (×5) | 8 (Medium) | Probing of `/.env`, `/.git/config`, `/backup.sql`, `/wp-login.php`, `/admin/.env` | `T1595.003` — Wordlist Scanning |
| `20:45:35.1xx` | `/var/log/nginx/access.log` | `100102` | **12 (High)** | Custom correlation alert: 5+ sensitive web probes in 60s from `172.19.0.1` | `T1595.003` — Wordlist Scanning |

---

## 3. Indicators of Compromise (IOCs)

- **Source IP:** `172.19.0.1` *(Docker bridge IP representing the attacking host in the isolated lab network)*
- **Suspicious User-Agent:** `Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.10248`
- **Targeted Usernames (SSH):** `hacker`, `admin_fake`
- **Targeted URIs (HTTP):** `/login.php?id=1%27%20UNION%20SELECT%201--`, `/.env`, `/.git/config`, `/backup.sql`, `/wp-login.php`, `/admin/.env`

---

## 4. Triage & Host Verification Evidence

1. **SIEM Cross-Service Correlation:** Filtering `data.srcip: "172.19.0.1"` linked web exploitation (`31106`), SSH brute-force (`5712`), and automated wordlist scanning (`100102`) to the same actor.
2. **Impact Check (Web):** Surrounding log context showed clean `GET /login.php` also returned `HTTP 200` with identical body size (`1523` bytes), indicating the SQLi payload did not alter response output on the login page.
3. **Impact Check (Linux Host CLI):**
   - `tail -n 10 /var/log/auth.log`: All attempts terminated at `[preauth]`; zero `Accepted password` entries.
   - `last -n 5`: Empty login history (`wtmp` clean) — no interactive compromise.
   - `ss -tulnp`: Only authorized services listening (`0.0.0.0:22 sshd`, `0.0.0.0:80 nginx`, internal DNS `127.0.0.11`).

---

## 5. Recommended Actions (NIST SP 800-61)

- **Containment:** Block source IP `172.19.0.1` (or equivalent external IP in production) at Perimeter Firewall / WAF / `iptables` (or enable Wazuh `firewall-drop` Active Response on `Rule 5712` and `100102`).
- **Eradication & Hardening:**
  - Disable SSH password authentication (`PasswordAuthentication no`) and enforce key-based login + IP allowlisting.
  - Deploy WAF rules (e.g., ModSecurity OWASP CRS) in front of the web application and block access to dot-files (`/.env`, `/.git`).
  - Address failed CIS Ubuntu 22.04 SCA controls identified on `linux-web-target` (current score: 51%).
- **Lessons Learned:** Custom correlation rules (`100101`/`100102`) successfully elevated noisy HTTP `404` probing into an actionable High-severity alert (`Level 12`).
