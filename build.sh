#!/usr/bin/env bash
set -euo pipefail
package_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
apxs_bin=$(command -v apxs || command -v apxs2 || true)
[[ -n "$apxs_bin" ]] || {
    printf 'apxs yok. Kurulum: apt install apache2-dev build-essential\n' >&2
    exit 1
}
mkdir -p "$package_dir/build"
install -m 644 "$package_dir/mod_msisdn.c" "$package_dir/build/mod_msisdn.c"
cd "$package_dir/build"
"$apxs_bin" -c mod_msisdn.c
printf '\nDerlendi: %s/build/.libs/mod_msisdn.so\n' "$package_dir"
printf 'Henuz sistem module veya Apache yapilandirmasina dokunulmadi.\n'
