#!/bin/bash
# 내보내기 직전: 빌드 흔적(계정, 키, 주소, 로그)을 지우고 끈다. 이 뒤로는 빌드 VM에 로그인할 수 없다.
set -ux
touch /etc/cloud/cloud-init.disabled; rm -f /etc/netplan/*.yaml /etc/ssh/sshd_config.d/* /etc/sudoers.d/90-* /etc/ssh/ssh_host_*
printf 'PermitRootLogin no\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/10-nts.conf
passwd -l root; rm -rf /root/.ssh /root/.cache /home/ubuntu /tmp/nts* /var/lib/cloud/*; sed -i -E '/^ubuntu:/d' /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/subuid /etc/subgid; sed -i -E 's/([:,])ubuntu(,|$)/\1\2/; s/,,/,/; s/:,/:/; s/,$//' /etc/group /etc/gshadow
find /var/lib/nsx-troubleshooter -mindepth 1 -delete; apt-get clean; rm -rf /var/lib/apt/lists/*
echo nsx-troubleshooter > /etc/hostname; printf '127.0.0.1 localhost\n127.0.1.1 nsx-troubleshooter\n' > /etc/hosts
journalctl --rotate; journalctl --vacuum-time=1s; find /var/log -type f -exec truncate -s0 {} +; rm -f /root/.bash_history /home/*/.bash_history
truncate -s0 /etc/machine-id; rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed
rm -rf /tmp/* /var/tmp/*
fstrim -av; sync; systemctl poweroff
