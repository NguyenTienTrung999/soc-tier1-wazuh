FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install SSH, Nginx, rsyslog, triage CLI tools (ps/netstat/ss/iptables/lastlog), and Wazuh Agent prerequisites
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    nginx \
    rsyslog \
    curl \
    gnupg \
    lsb-release \
    ca-certificates \
    net-tools \
    iproute2 \
    procps \
    iptables \
    sudo \
    cron \
    && rm -rf /var/lib/apt/lists/*

# Ensure log files exist before wazuh-agent postinst scans local logs
RUN mkdir -p /var/run/sshd /var/log/nginx \
    && touch /var/log/auth.log /var/log/syslog /var/log/nginx/access.log /var/log/nginx/error.log \
    && chown syslog:adm /var/log/auth.log /var/log/syslog || true

# Disable kernel log module in rsyslog (unprivileged containers cannot read /proc/kmsg)
RUN sed -i '/imklog/s/^/#/' /etc/rsyslog.conf

# Configure SSH with a local lab user (bound to 127.0.0.1 only in docker-compose)
RUN useradd -m -s /bin/bash soclab \
    && echo "soclab:LabPass123!" | chpasswd \
    && usermod -aG sudo soclab \
    && sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config

# Install Wazuh Agent matching the lab SIEM version (4.14.12)
RUN curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && chmod 644 /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && WAZUH_MANAGER="wazuh.manager" WAZUH_AGENT_NAME="linux-web-target" apt-get install -y --no-install-recommends wazuh-agent=4.14.12-1 \
    && rm -rf /var/lib/apt/lists/*

# Ensure auth.log and Nginx logs are explicitly monitored by Wazuh Agent
RUN grep -q '/var/log/nginx/access.log' /var/ossec/etc/ossec.conf || sed -i '/<\/ossec_config>/i \
  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/nginx/access.log</location>\n  </localfile>\n  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/nginx/error.log</location>\n  </localfile>' /var/ossec/etc/ossec.conf \
    && grep -q '/var/log/auth.log' /var/ossec/etc/ossec.conf || sed -i '/<\/ossec_config>/i \
  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>' /var/ossec/etc/ossec.conf

COPY nginx-dvwa.conf /etc/nginx/sites-available/default
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh

EXPOSE 22 80
CMD ["/entrypoint.sh"]
