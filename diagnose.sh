#!/usr/bin/env bash
set -u
printf '\nApache surumu\n'
apache2ctl -v
printf '\nYapilandirma kontrolu\n'
apache2ctl configtest
printf '\nModul etkinlik bilgisi\n'
apache2ctl -M 2>&1 | grep -E 'msisdn_module|ssl_module|AH[0-9]+' || true
printf '\nEtkin vhost direktifleri\n'
grep -RnsE '^[[:space:]]*MSISDNForwarding[[:space:]]' /etc/apache2/sites-enabled || true
printf '\nNormal dosya olan enabled kayitlari (symlink degil)\n'
find /etc/apache2/sites-enabled -maxdepth 1 -type f -name '*.conf' -print
printf '\nSon MSISDN loglari (dosya sirasi; kronolojik siralama yapilmaz)\n'
grep -R -h 'mod_msisdn:' /var/log/apache2 --include='*error*' 2>/dev/null | tail -n 30 || true
printf '\nSon kurulum\n'
if [[ -f /root/msisdn-last-deployment-path ]]; then
    deployment=$(cat /root/msisdn-last-deployment-path)
    printf '%s\n' "$deployment"
    if [[ -f "$deployment/installed-sha256.txt" ]]; then
        sha256sum -c "$deployment/installed-sha256.txt" || true
    fi
fi
