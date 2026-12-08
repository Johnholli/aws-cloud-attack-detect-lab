#!/usr/bin/env bash
# Baseline hardening for the Amazon Linux 2023 lab host, loosely following CIS Level 1.
# Runs ON the host (via scripts/linux/run-on-host.sh). Safe to re-run.
set -euo pipefail
echo "== 1. Patch and turn on automatic security updates"
dnf -y -q upgrade --security || true
dnf -y -q install dnf-automatic audit
sed -i 's/^upgrade_type.*/upgrade_type = security/; s/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf
systemctl enable --now dnf-automatic.timer

echo "== 2. SSH: no root, no passwords, short sessions"
cat > /etc/ssh/sshd_config.d/99-lab-hardening.conf <<'CONF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
AllowTcpForwarding no
Banner /etc/issue.net
CONF
echo "Authorized use only. Activity is logged." > /etc/issue.net
chmod 600 /etc/ssh/sshd_config
sshd -t && systemctl reload sshd

echo "== 3. Kernel network and memory protections"
cat > /etc/sysctl.d/99-lab-hardening.conf <<'CONF'
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.suid_dumpable = 0
CONF
sysctl -p /etc/sysctl.d/99-lab-hardening.conf >/dev/null || true

echo "== 4. No core dumps, unused filesystems off"
echo "* hard core 0" > /etc/security/limits.d/99-no-core.conf
for m in cramfs freevxfs hfs hfsplus jffs2 udf usb-storage; do
  echo "install $m /bin/false" > "/etc/modprobe.d/99-disable-$m.conf"
done

echo "== 5. auditd rules for identity, sudo, SSH config and time changes"
cat > /etc/audit/rules.d/99-lab.rules <<'CONF'
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-w /var/log/lastlog -p wa -k logins
CONF
systemctl enable auditd >/dev/null 2>&1 || true
augenrules --load || service auditd reload || true

echo "== 6. Password aging, default umask, cron permissions"
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/; s/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' /etc/login.defs
grep -q '^UMASK' /etc/login.defs && sed -i 's/^UMASK.*/UMASK           027/' /etc/login.defs
chmod 600 /etc/crontab 2>/dev/null || true
chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly 2>/dev/null || true

echo "Hardening applied. Re-run lynis-audit.sh to see the new score."
