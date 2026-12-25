#!/usr/bin/env bash
set -euo pipefail

# Start logging, cron, SSH, and Nginx reverse proxy
rm -f /run/rsyslogd.pid
rsyslogd
cron
/usr/sbin/sshd
nginx

# Start Wazuh Agent (auto-enrolls with wazuh.manager:1515 on first boot)
/var/ossec/bin/wazuh-control start

# Keep container alive and stream agent logs
touch /var/ossec/logs/ossec.log
exec tail -F /var/ossec/logs/ossec.log
