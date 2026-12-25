"""SOC Tier 1 SIEM Healthcheck: checks Wazuh agent status & keepalive freshness via Wazuh API."""

import base64
import json
import os
import ssl
import sys
import urllib.request
from datetime import datetime, timezone

API_URL = os.getenv("WAZUH_API_URL", "https://localhost:55000")
API_USER = os.getenv("WAZUH_API_USER", "wazuh-wui")
API_PASS = os.getenv("WAZUH_API_PASS")
STALE_MINUTES = int(os.getenv("WAZUH_STALE_MINUTES", "15"))

# shortcut: skips TLS cert verification for self-signed Docker lab certs; supply CA bundle in production
SSL_CTX = ssl._create_unverified_context()


def api_request(path, token=None, method="GET"):
    req = urllib.request.Request(f"{API_URL}{path}", method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    else:
        creds = base64.b64encode(f"{API_USER}:{API_PASS}".encode()).decode()
        req.add_header("Authorization", f"Basic {creds}")
    with urllib.request.urlopen(req, context=SSL_CTX, timeout=10) as resp:
        return json.loads(resp.read().decode())


def evaluate_agent(agent, now=None):
    """Return (is_healthy, reason) for a single Wazuh agent dict."""
    now = now or datetime.now(timezone.utc)
    status = agent.get("status", "unknown")
    if status != "active":
        return False, f"status={status}"

    keepalive = agent.get("lastKeepAlive")
    if not keepalive or keepalive == "9999-12-31T23:59:59+00:00":
        return True, "local manager"

    ts = datetime.fromisoformat(keepalive.replace("Z", "+00:00"))
    age_min = (now - ts).total_seconds() / 60
    if age_min > STALE_MINUTES:
        return False, f"stale keepalive ({age_min:.1f}m > {STALE_MINUTES}m)"
    return True, f"keepalive {age_min:.1f}m ago"


def self_check():
    now = datetime(2026, 12, 25, 14, 0, 0, tzinfo=timezone.utc)
    assert evaluate_agent({"status": "active", "lastKeepAlive": "2026-12-25T13:58:00Z"}, now)[0]
    assert not evaluate_agent({"status": "disconnected", "lastKeepAlive": "2026-12-25T13:58:00Z"}, now)[0]
    assert not evaluate_agent({"status": "active", "lastKeepAlive": "2026-12-25T13:00:00Z"}, now)[0]
    print("Self-check passed.")


def main():
    if "--self-check" in sys.argv:
        self_check()
        return 0

    if not API_PASS:
        print("Error: set WAZUH_API_PASS before running (e.g., $env:WAZUH_API_PASS='your-password').", file=sys.stderr)
        return 2

    token = api_request("/security/user/authenticate", method="POST")["data"]["token"]
    agents = api_request("/agents?limit=500", token=token)["data"]["affected_items"]

    now = datetime.now(timezone.utc)
    unhealthy = []
    print(f"=== Wazuh SIEM Healthcheck ({now.strftime('%Y-%m-%d %H:%M:%S UTC')}) ===")
    print(f"{'ID':<5} {'AGENT':<20} {'OS':<28} {'STATE':<10} {'DETAIL'}")
    print("-" * 85)

    for ag in agents:
        ok, reason = evaluate_agent(ag, now)
        state = "[OK]" if ok else "[ALERT]"
        os_name = ag.get("os", {}).get("name", "unknown")
        print(f"{ag.get('id','?'):<5} {ag.get('name','?'):<20} {os_name:<28} {state:<10} {reason}")
        if not ok:
            unhealthy.append((ag.get("name"), reason))

    print("-" * 85)
    if unhealthy:
        print(f"SUMMARY: {len(unhealthy)}/{len(agents)} agent(s) UNHEALTHY -> escalate / check service!")
        return 1
    print(f"SUMMARY: All {len(agents)}/{len(agents)} agents HEALTHY.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
