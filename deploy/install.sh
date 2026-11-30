#!/bin/bash
# 빌드용 Ubuntu 24.04 안에서 root로 실행(인터넷 필요). 만들어진 OVA는 인터넷 없이 동작한다.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q; apt-get -y -q upgrade; apt-get install -y -q python3-venv tcpdump tshark open-vm-tools ufw
id nts >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /var/lib/nsx-troubleshooter nts
id ntsadmin >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo ntsadmin
passwd -l ntsadmin
install -d /opt/nsx-troubleshooter; cp -r app static requirements.txt VERSION /opt/nsx-troubleshooter/; rm -rf /opt/nsx-troubleshooter/app/__pycache__
python3 -m venv /opt/nsx-troubleshooter/venv; /opt/nsx-troubleshooter/venv/bin/pip install -q -r requirements.txt
/opt/nsx-troubleshooter/venv/bin/pip freeze > /opt/nsx-troubleshooter/installed.txt
chown -R root:root /opt/nsx-troubleshooter; chmod -R go-w,a+rX /opt/nsx-troubleshooter; install -d -o nts -g nts -m 700 /var/lib/nsx-troubleshooter
install -m 755 deploy/nts-firstboot /usr/local/sbin/; install -m 644 deploy/*.service /etc/systemd/system/
ufw default deny incoming; ufw allow 443/tcp; ufw allow 22/tcp; ufw --force enable
systemctl disable apt-daily.timer apt-daily-upgrade.timer unattended-upgrades 2>/dev/null || true
systemctl enable nts-firstboot nsx-troubleshooter
