#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { printf 'Root gerekli.\n' >&2; exit 1; }
package_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
for tool in python3 apache2ctl a2enmod systemctl install sha256sum; do
    command -v "$tool" >/dev/null
done
apxs_bin=$(command -v apxs || command -v apxs2 || true)
[[ -n "$apxs_bin" ]] || { printf 'apxs bulunamadi. README.html onkosullarina bakiniz.\n' >&2; exit 1; }

# Build on the destination host, before changing the installed module.
bash "$package_dir/build.sh"
module_dir=$("$apxs_bin" -q LIBEXECDIR)
[[ "$module_dir" = /* ]]
module_path="$module_dir/mod_msisdn.so"
source_path=/root/msisdn-apache/mod_msisdn.c
mkdir -p /root/msisdn-deployments
deployment=$(mktemp -d "/root/msisdn-deployments/$(date +%Y%m%d-%H%M%S)-XXXXXX")
chmod 700 "$deployment"
cp "$package_dir/state.py" "$package_dir/rollback.sh" "$package_dir/rollforward.sh" "$deployment/"
touch "$deployment/MSISDN-DEPLOYMENT"

paths=("$module_path" "$source_path"
    /etc/apache2/mods-available/msisdn.load
    /etc/apache2/mods-enabled/msisdn.load)
python3 "$deployment/state.py" capture "$deployment/before" "${paths[@]}"
printf '%s\n' "$deployment" > /root/msisdn-last-deployment-path

undo_failed_install() {
    local code=$?
    trap - ERR
    printf '\nKurulum basarisiz. Kurulumdan onceki dosyalar geri yukleniyor.\n' >&2
    if python3 "$deployment/state.py" restore "$deployment/before"; then
        apache2ctl configtest && systemctl restart apache2 || true
    fi
    printf 'Yedek dizini: %s\n' "$deployment" >&2
    exit "$code"
}
trap undo_failed_install ERR

install -m 644 "$package_dir/build/.libs/mod_msisdn.so" "$module_path"
mkdir -p /root/msisdn-apache
install -m 644 "$package_dir/mod_msisdn.c" "$source_path"
printf 'LoadModule msisdn_module %s\n' "$module_path" > /etc/apache2/mods-available/msisdn.load
a2enmod msisdn
apache2ctl configtest
systemctl restart apache2
systemctl is-active --quiet apache2
python3 "$deployment/state.py" capture "$deployment/after" "${paths[@]}"
sha256sum "$module_path" "$source_path" > "$deployment/installed-sha256.txt"
printf '1.0.0\n' > "$deployment/VERSION"
trap - ERR

printf '\nModul kuruldu. Vhost icinde MSISDNForwarding On ile etkinlestirin.\n'
printf 'Yedek: %s\n' "$deployment"
printf 'Geri al: bash %s/rollback.sh\n' "$deployment"
printf 'Geri almayi geri al: bash %s/rollforward.sh\n' "$deployment"
printf 'Not: VirtualHost, sertifika ve SSLProtocol ayarlari degistirilmedi.\n'
