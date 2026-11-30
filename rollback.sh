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
python3 "$deployment/state.py" restore "$deployment/before"
if ! apache2ctl configtest; then
    printf 'Config gecersiz; Apache restart edilmedi. README rollback notuna bakiniz.\n' >&2
    exit 1
fi
systemctl restart apache2
systemctl is-active --quiet apache2
printf 'Onceki kaynak, binary ve modul etkinlik durumu geri yuklendi.\n'
printf 'Duzeltmeye tekrar don: bash %s/rollforward.sh\n' "$deployment"
