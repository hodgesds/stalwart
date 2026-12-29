#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Install the local collector and connect existing management history readers.
set -euo pipefail
umask 077

history_checkout=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
history_service=stalwart-community-mail-history.service
history_config=/etc/stalwart-mail-history/config.json
history_operations=/etc/stalwart/private/operations.json
history_token=/etc/stalwart/private/history-read-token
history_management=/etc/stalwart/private/management.json
history_unit=/etc/systemd/system/$history_service
history_dropin=/etc/systemd/system/stalwart.service.d/community-history.conf
history_binary=/usr/local/bin/stalwart-community-mail-history

fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail 'Run this installer as root on the Stalwart host.'
[[ $# -le 1 ]] || fail 'Usage: bash community/native/install-history.sh [SOURCE_ID]'
for history_tool in python3 systemctl cargo pkg-config install cmp; do
    command -v "$history_tool" >/dev/null || fail "Required command is missing: $history_tool"
done
pkg-config --atleast-version=3.54.0 sqlite3 || fail 'Install maintained system SQLite 3.54.0+ development files before continuing. No service has been changed.'
[[ $(systemctl show stalwart.service -p User --value) == stalwart ]] || fail 'This installer expects stalwart.service to run as user stalwart.'
history_pid=$(systemctl show stalwart.service -p MainPID --value)
[[ $history_pid =~ ^[1-9][0-9]*$ ]] || fail 'The main Stalwart service must already be running.'

# Never print the daemon environment: it can contain unrelated credentials.
python3 - "$history_pid" "$history_management" "$history_operations" <<'PY'
from pathlib import Path
import sys
environment = dict(item.split(b'=', 1) for item in (Path('/proc') / sys.argv[1] / 'environ').read_bytes().split(b'\0') if b'=' in item)
for name, expected in [('STALWART_COMMUNITY_MANAGEMENT_FILE', sys.argv[2]), ('STALWART_COMMUNITY_OPERATIONS_FILE', sys.argv[3])]:
    value = environment.get(name.encode())
    if value != expected.encode() and (value is not None or name.endswith('MANAGEMENT_FILE')):
        raise SystemExit('The running Stalwart service uses a different or missing management/history policy. Review its systemd environment before installing.')
PY

# Check root-owned installation paths without following directory symlinks.
python3 - "$history_unit" "$history_dropin" "$history_binary" "$history_config" <<'PY'
from pathlib import Path
import stat
import sys
for value in sys.argv[1:]:
    path = Path(value)
    for parent in reversed(path.parents):
        try:
            meta = parent.lstat()
        except FileNotFoundError:
            parent.mkdir(mode=0o700 if parent == Path('/etc/stalwart-mail-history') else 0o755)
            meta = parent.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise SystemExit('Installation paths must have root-owned directories without symlinks or group/other write access.')
    if path.exists() or path.is_symlink():
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_nlink != 1 or meta.st_mode & 0o022:
            raise SystemExit('Existing installation files must be root-owned regular files with one link and no group/other write access.')
PY

history_unit_source=$history_checkout/community/mail-history/deploy/$history_service
[[ ! -e $history_unit ]] || cmp -s "$history_unit_source" "$history_unit" || fail 'An existing collector unit has custom settings; review it before installing.'
history_dropin_text=$(printf '[Service]\nEnvironment="STALWART_COMMUNITY_OPERATIONS_FILE=%s"' "$history_operations")
if [[ -e $history_dropin ]]; then
    cmp -s "$history_dropin" <(printf '%s\n' "$history_dropin_text") || fail 'An existing history drop-in has different settings; review it before installing.'
fi

if [[ ! -e $history_config ]]; then
    python3 "$history_checkout/community/mail-history/deploy/create-config.py" "$history_config"
fi
history_connector=(python3 "$history_checkout/community/native/connect-history.py" --management-policy "$history_management" --history-config "$history_config" --operations-policy "$history_operations" --read-token-file "$history_token" --service-user stalwart)
if [[ $# == 1 ]]; then history_connector+=(--source "$1"); fi
"${history_connector[@]}" --dry-run

printf '%s\n' 'Building the collector with one Cargo build job; the main Stalwart binary is unchanged.'
CARGO_BUILD_JOBS=1 CMAKE_BUILD_PARALLEL_LEVEL=1 CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo build --release --locked --manifest-path "$history_checkout/community/mail-history/Cargo.toml" --target-dir "$history_checkout/community/mail-history/target"

# Stop only after the replacement build succeeds. Existing data is preserved.
if systemctl is-active --quiet "$history_service"; then systemctl stop "$history_service"; fi
install -o root -g root -m 0755 "$history_checkout/community/mail-history/target/release/stalwart-community-mail-history" "$history_binary"
if [[ ! -e $history_unit ]]; then install -o root -g root -m 0644 "$history_unit_source" "$history_unit"; fi
systemctl daemon-reload
systemctl enable --now "$history_service"

history_ready=false
for ((history_attempt=0; history_attempt<15; history_attempt++)); do
    if "${history_connector[@]}" --dry-run --probe >/dev/null 2>&1; then history_ready=true; break; fi
    sleep 1
done
[[ $history_ready == true ]] || fail 'Collector readiness failed. Stalwart has not been restarted. Check: journalctl -u stalwart-community-mail-history -n 80 --no-pager'
"${history_connector[@]}" --probe
if [[ ! -e $history_dropin ]]; then
    printf '%s\n' "$history_dropin_text" > "$history_dropin"
    chmod 0644 "$history_dropin"
fi
systemctl daemon-reload
systemctl restart stalwart.service
systemctl is-active --quiet stalwart.service || fail 'Stalwart did not stay active; inspect its journal before continuing.'
printf '%s\n' 'Collector started and the history reader connection installed.' 'Open /api/community/management and select Delivery & alerts.' 'Configure the native OTLP log exporter to send observations; see community/native/HISTORY_SETUP.md. Existing mail events are not backfilled.'
