# SOC Tier 1 Triage Playbook — Web Attack & SSH Brute-Force

**Scope:** Wazuh SIEM alerts for Nginx/Web (`31106`, `100101`, `100102`) and Linux OpenSSH (`5710`, `5712`, `5716`, `5763`).  
**Frameworks:** MITRE ATT&CK (`T1190`, `T1110`, `T1595.003`) & NIST SP 800-61.

---

## 1. Initial Triage Checklist (First 5 Minutes)

1. **Validate the Alert Context (5W1H):**
   - Open *Document Details* in Wazuh **Threat Hunting -> Events**.
   - Record: `timestamp`, `agent.name`, `location`, `data.srcip`, `data.url` or `data.srcuser`, `data.id` (HTTP status), `full_log`, and `rule.mitre.id`.
2. **Check Asset & Source Ownership:**
   - Is `data.srcip` an authorized vulnerability scanner, monitoring server, or admin jump host?
   - If **Yes** (verified with change ticket/schedule) -> classify as **False Positive / Benign True Positive**, document reason, and propose rule tuning/allowlist.
   - If **No** -> treat as **Suspected True Positive** and proceed below.
3. **Threat Intelligence Enrichment (for public IPs):**
   - Query `data.srcip` on **AbuseIPDB** and **VirusTotal** (check abuse confidence score, ASN, country, prior reports).

---

## 2. Event Correlation on SIEM

Run broad DQL queries in Wazuh across +/- 30 minutes around the alert:

```text
# All activity from the suspect IP across all services and agents
data.srcip: "<SUSPECT_IP>"

# Check if authentication succeeded after brute-force
agent.name: "<HOST>" and rule.groups: "authentication_success"
```

- **Web Attack (`31106` / `100102`):** Inspect User-Agent (scripted tools like `PowerShell`, `sqlmap`, `curl`, `python-requests`), compare HTTP `200` response byte size against baseline requests using **View surrounding documents**.
- **SSH Brute-Force (`5712` / `5763`):** Confirm whether **Rule `5715` (`sshd: authentication success`)** or **`40112`** fired from the same IP.

---

## 3. Host-Level Verification (Linux)

If access or Tier 2 support is available, verify no compromise occurred:

```bash
tail -n 20 /var/log/auth.log | grep -E "Accepted|Invalid|Failed"
last -n 10
lastlog | grep -v "Never logged in"
ps aux --sort=-%cpu | head -n 15
ss -tulnp
iptables -L -n
```

---

## 4. Decision Matrix (Close vs. Escalate)

| Condition | Verdict | Action |
|---|---|---|
| Authorized internal scan / user typo (<3 failed logins, no success) | **False Positive / Low Noise** | Close alert with evidence & ticket note |
| External/untrusted IP with clear SQLi payload, 5+ sensitive probes, or brute-force (`5712`), **no successful login** | **True Positive (Medium/High)** | Document IOCs, recommend firewall/WAF block, **escalate to Tier 2** |
| Brute-force followed by `Accepted password` (`5715`/`40112`), data dump (`HTTP 200` anomaly), or unknown listener in `ss -tulnp` | **True Positive (Critical)** | **Immediate Tier 2 / IR escalation** — isolate host, revoke credentials, preserve logs |
