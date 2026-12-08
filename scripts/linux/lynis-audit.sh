#!/usr/bin/env bash
# Runs ON the lab host (via scripts/linux/run-on-host.sh). Prints the Lynis hardening index.
set -euo pipefail
cd /opt
if [[ ! -d lynis ]]; then
  dnf install -y -q tar >/dev/null
  curl -sSL https://github.com/CISOfy/lynis/archive/refs/heads/master.tar.gz | tar xz
  mv lynis-master lynis
fi
cd lynis
./lynis audit system --quick --no-colors --quiet >/tmp/lynis.out 2>&1 || true
echo "Hardening index: $(grep -m1 hardening_index= /var/log/lynis-report.dat | cut -d= -f2) / 100"
echo "Top warnings:";    grep '^warning\[\]='    /var/log/lynis-report.dat | cut -d'|' -f1,2 | head -10
echo "Top suggestions:"; grep '^suggestion\[\]=' /var/log/lynis-report.dat | cut -d'|' -f1,2 | head -15
