#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { printf 'Root gerekli.\n' >&2; exit 1; }
if [[ $# -ge 1 ]]; then
    deployment=$1
elif [[ -f "$(dirname -- "${BASH_SOURCE[0]}")/MSISDN-DEPLOYMENT" ]]; then
    deployment=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
else
    deployment=$(cat /root/msisdn-last-deployment-path)
fi
[[ -f "$deployment/MSISDN-DEPLOYMENT" ]]
python3 "$deployment/state.py" restore "$deployment/after"
apache2ctl configtest
systemctl restart apache2
systemctl is-active --quiet apache2
printf 'Yeni kaynak, binary ve modul etkinlik durumu tekrar yuklendi.\n'
printf 'MSISDNForwarding On satirlarini ilgili HTTPS vhostlarda kontrol edin.\n'
