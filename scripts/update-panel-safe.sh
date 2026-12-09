#!/usr/bin/env bash
# Replace only the panel. Never run repair/install or restart the Xray service.
set -Eeuo pipefail

usage(){ echo 'Usage: sudo bash scripts/update-panel-safe.sh --binary ./revhub --health-url https://HOST:PORT/healthz [--health-insecure] [--etc-dir DIR] [--bin PATH] [--unit revhub.service] [--core-unit xray.service|none] [--xray-config PATH] [--backup-dir DIR]'; }
fail(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
ROOT=${REVHUB_TEST_ROOT:-}
if [[ -n "$ROOT" ]]; then
 ROOT=$(realpath -m "$ROOT")
 [[ "$ROOT" != / && -d "$ROOT" ]] || fail 'invalid test root'
else
 [[ $EUID -eq 0 ]] || fail 'root is required'
fi
BIN="$ROOT/usr/local/bin/revhub"
ETC="$ROOT/etc/revhub"
CORE_CONFIG="$ROOT/usr/local/etc/xray/config.json"
BACKUP_BASE="$ROOT/var/backups/revhub"
UNIT=revhub.service
CORE_UNIT=xray.service
SOURCE=
HEALTH_URL=
INSECURE=0
CA_FILE=
while (($#)); do
 case "$1" in
  --binary|--bin|--etc-dir|--unit|--core-unit|--xray-config|--backup-dir|--health-url|--cacert)
   (($#>=2)) || fail "missing value for $1"
   case "$1" in
    --binary) SOURCE=$2;; --bin) BIN=$2;; --etc-dir) ETC=$2;; --unit) UNIT=$2;;
    --core-unit) CORE_UNIT=$2;; --xray-config) CORE_CONFIG=$2;; --backup-dir) BACKUP_BASE=$2;;
    --health-url) HEALTH_URL=$2;; --cacert) CA_FILE=$2;;
   esac;shift 2;;
  --health-insecure) INSECURE=1;shift;;
  --help|-h) usage;exit 0;;
  *) usage;fail "unknown argument: $1";;
 esac
done
[[ -n "$SOURCE" && -n "$HEALTH_URL" ]] || { usage;exit 2; }
case "$HEALTH_URL" in http://*|https://*) ;; *) fail 'health URL must use HTTP or HTTPS';; esac
[[ "$HEALTH_URL" != *$'\n'* && "$HEALTH_URL" != *$'\r'* ]] || fail 'invalid health URL'
SOURCE=$(realpath -m "$SOURCE")
for path in "$BIN" "$ETC" "$CORE_CONFIG" "$BACKUP_BASE" "$SOURCE"; do
 [[ "$path" = /* ]] || fail 'paths must be absolute'
 if [[ -n "$ROOT" ]]; then [[ "$(realpath -m "$path")" = "$ROOT/"* ]] || fail 'test paths must stay under test root'; fi
done
for unit in "$UNIT" "$CORE_UNIT"; do
 case "$unit" in ''|-*|*[!A-Za-z0-9_.@:-]*) fail 'invalid unit name';; esac
done
[[ -f "$SOURCE" && -x "$SOURCE" ]] || fail 'new binary is not executable'
[[ -f "$BIN" && ! -L "$BIN" ]] || fail 'installed panel binary is missing or is a symlink'
STATE="$ETC/state.json"
[[ -f "$STATE" ]] || fail 'installed state.json is missing; this is not an installer'
for tool in systemctl curl cp install cmp mktemp sha256sum; do command -v "$tool" >/dev/null || fail "$tool is required"; done
systemctl is-active --quiet "$UNIT" || fail 'panel is not running; investigate before updating'
NNP=$(systemctl show --property=NoNewPrivileges --value "$UNIT")
[[ "$NNP" != yes ]] || fail 'NoNewPrivileges=yes prevents sudo-based route apply; fix the unit explicitly before updating'
CORE_PID=
if [[ "$CORE_UNIT" != none ]]; then
 CORE_PID=$(systemctl show --property=MainPID --value "$CORE_UNIT")
 [[ "$CORE_PID" =~ ^[1-9][0-9]*$ ]] || fail 'Xray has no live PID; investigate before updating'
 [[ -f "$CORE_CONFIG" ]] || fail 'Xray config not found; specify --xray-config'
fi
CHECK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/revhub-update-check.XXXXXX")
chmod 0700 "$CHECK_DIR"
cleanup_check(){ [[ -z "$CHECK_DIR" ]] || rm -rf -- "$CHECK_DIR"; }
trap cleanup_check EXIT
CANDIDATE="$CHECK_DIR/revhub"
install -m 0755 "$SOURCE" "$CANDIDATE"
"$CANDIDATE" version
"$CANDIDATE" validate --state "$STATE"
if cmp -s "$CANDIDATE" "$BIN"; then echo 'Panel binary is already current; no service was stopped.';exit 0;fi
ATTEMPTS=${REVHUB_HEALTH_ATTEMPTS:-15}
DELAY=${REVHUB_HEALTH_DELAY:-1}
[[ "$ATTEMPTS" =~ ^[0-9]+$ && "$ATTEMPTS" -ge 1 && "$ATTEMPTS" -le 60 ]] || fail 'invalid health attempts'
[[ "$DELAY" =~ ^[0-9]+([.][0-9]+)?$ ]] || fail 'invalid health delay'
CURL_ARGS=(--fail --silent --show-error --connect-timeout 1 --max-time 3)
[[ "$INSECURE" = 0 ]] || CURL_ARGS+=(--insecure)
[[ -z "$CA_FILE" ]] || CURL_ARGS+=(--cacert "$CA_FILE")
health(){ local body;body=$(curl "${CURL_ARGS[@]}" "$HEALTH_URL") && [[ "$body" = ok ]]; }
# Do not install over an already unhealthy control plane.
health || fail 'old panel health check failed before update'
[[ ! -L "$BACKUP_BASE" ]] || fail 'backup directory must not be a symlink'
mkdir -p "$BACKUP_BASE"
chmod 0700 "$BACKUP_BASE"
BACKUP=$(mktemp -d "$BACKUP_BASE/panel-$(date -u +%Y%m%d-%H%M%S)-XXXXXX")
chmod 0700 "$BACKUP"
# First backup succeeds before even the panel is stopped.
cp -a "$BIN" "$BACKUP/revhub.old"
cp -a "$CANDIDATE" "$BACKUP/revhub.new"
cp -a "$ETC" "$BACKUP/etc-before"
cp -a "$STATE" "$BACKUP/state.json"
if [[ -f "$CORE_CONFIG" ]]; then cp -a "$CORE_CONFIG" "$BACKUP/xray.json";fi
{
 printf '#!/usr/bin/env bash\nset -uo pipefail\n'
 for name in ROOT BIN ETC CORE_CONFIG UNIT CORE_UNIT CORE_PID BACKUP HEALTH_URL INSECURE CA_FILE ATTEMPTS DELAY;do printf '%s=%q\n' "$name" "${!name}";done
 cat <<'ROLLBACK'
if [[ -z "$ROOT" && $EUID -ne 0 ]];then echo 'rollback requires root' >&2;exit 1;fi
errors=0
if ! systemctl stop "$UNIT";then
 echo 'CRITICAL: panel could not be stopped; rollback refused without changing binary/state/routing' >&2
 exit 1
fi
if [[ -f "$BACKUP/xray.json" ]] && { ! cmp -s "$BACKUP/xray.json" "$CORE_CONFIG" || [[ -e "$CORE_CONFIG.revhub-routing.txn" || -L "$CORE_CONFIG.revhub-routing.txn" ]]; };then
 if ! "$BACKUP/revhub.new" apply-routes-file --candidate "$BACKUP/xray.json" --config "$CORE_CONFIG";then
  echo 'CRITICAL: hot routing rollback failed; current panel/state kept, old binary was not restored' >&2
  systemctl start "$UNIT" || echo 'CRITICAL: current panel could not be resumed' >&2
  exit 1
 fi
fi
tmp=$(mktemp "$(dirname "$BIN")/.revhub-rollback.XXXXXX") || exit 1
cp -a "$BACKUP/revhub.old" "$tmp" && mv -f "$tmp" "$BIN" || errors=1
state_tmp=$(mktemp "$ETC/.state-rollback.XXXXXX") || exit 1
cp -a "$BACKUP/state.json" "$state_tmp" && mv -f "$state_tmp" "$ETC/state.json" || errors=1
systemctl start "$UNIT" || errors=1
args=(--fail --silent --show-error --connect-timeout 1 --max-time 3)
[[ "$INSECURE" = 0 ]] || args+=(--insecure)
[[ -z "$CA_FILE" ]] || args+=(--cacert "$CA_FILE")
healthy=0
for ((i=1;i<=ATTEMPTS;i++));do
 body=$(curl "${args[@]}" "$HEALTH_URL") && [[ "$body" = ok ]] && { healthy=1;break; }
 sleep "$DELAY"
done
[[ "$healthy" = 1 ]] || errors=1
if [[ "$CORE_UNIT" != none ]];then
 now=$(systemctl show --property=MainPID --value "$CORE_UNIT")
 [[ "$now" = "$CORE_PID" ]] || { echo 'CRITICAL: Xray PID changed' >&2;errors=1; }
fi
if [[ "$errors" = 0 ]];then echo 'ROLLBACK_OK: previous panel/state restored; Xray was not restarted';else echo 'CRITICAL: rollback incomplete; investigate before further changes' >&2;fi
exit "$errors"
ROLLBACK
} > "$BACKUP/rollback.sh"
chmod 0700 "$BACKUP/rollback.sh"
STOPPED=0
SUCCESS=0
TMP_BIN=
finish(){
 code=$?
 trap - EXIT INT TERM
 [[ -z "$TMP_BIN" ]] || rm -f "$TMP_BIN"
 cleanup_check
 if [[ "$SUCCESS" = 0 && "$STOPPED" = 1 ]];then
  echo 'Update failed; restoring previous panel/state' >&2
  bash "$BACKUP/rollback.sh" || echo "CRITICAL: automatic rollback failed; recovery: sudo bash $BACKUP/rollback.sh" >&2
 fi
 exit "$code"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
STOPPED=1
systemctl stop "$UNIT"
if systemctl is-active --quiet "$UNIT";then fail 'panel did not stop';fi
# Capture one coherent state after panel writers have stopped.
cp -a "$STATE" "$BACKUP/state.json"
if [[ -f "$CORE_CONFIG" ]];then cp -a "$CORE_CONFIG" "$BACKUP/xray.json";fi
TMP_BIN=$(mktemp "$(dirname "$BIN")/.revhub-update.XXXXXX")
install -m 0755 "$BACKUP/revhub.new" "$TMP_BIN"
mv -f "$TMP_BIN" "$BIN"
TMP_BIN=
systemctl start "$UNIT"
HEALTHY=0
for ((i=1;i<=ATTEMPTS;i++));do
 if health;then HEALTHY=1;break;fi
 sleep "$DELAY"
done
[[ "$HEALTHY" = 1 ]] || fail 'new panel failed health check'
if [[ "$CORE_UNIT" != none ]];then
 AFTER_PID=$(systemctl show --property=MainPID --value "$CORE_UNIT")
 [[ "$AFTER_PID" = "$CORE_PID" ]] || fail 'Xray PID changed during panel-only update'
fi
if [[ -f "$BACKUP/xray.json" ]];then cmp -s "$BACKUP/xray.json" "$CORE_CONFIG" || fail 'panel startup unexpectedly changed Xray config';fi
if [[ -z "$ROOT" ]];then
 PANEL_PID=$(systemctl show --property=MainPID --value "$UNIT")
 [[ "$PANEL_PID" =~ ^[1-9][0-9]*$ ]] || fail 'new panel has no live PID'
 expected=$(sha256sum "$BIN");expected=${expected%% *}
 running=$(sha256sum "/proc/$PANEL_PID/exe");running=${running%% *}
 [[ "$running" = "$expected" ]] || fail 'service is not running the installed binary'
fi
SUCCESS=1
printf 'UPDATE_OK: panel replaced; Xray PID unchanged (%s)\n' "${CORE_PID:-unchecked}"
printf 'BACKUP: %s\n' "$BACKUP"
printf 'ROLLBACK: sudo bash %q\n' "$BACKUP/rollback.sh"
