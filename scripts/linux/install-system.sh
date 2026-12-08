#!/usr/bin/env bash
# Isolated Linux install (run with sudo from the gizli-kalsin folder):
#   sudo scripts/linux/install-system.sh            # proxy mode (Remote Control works)
#   sudo CORP_PROXY=http://proxy.corp:8080 scripts/linux/install-system.sh
#
# - code copied to /opt/gizli-kalsin, owned by root (Claude can't edit the hooks or config)
# - service runs as the system user `gizli-kalsin`; key + vault + CA key in /var/lib/gizli-kalsin (0700)
# - public files in /etc/gizli-kalsin: ca.pem (for NODE_EXTRA_CA_CERTS), hook-secret, config
# - Claude Code settings are applied for the user who ran sudo
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
USER_NAME="${SUDO_USER:?run this with sudo from your own account}"
OPT=/opt/gizli-kalsin; ETC=/etc/gizli-kalsin; STATE=/var/lib/gizli-kalsin
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }

# Upgrade from redact-guard (this project's name until 2026-12-08): stop the old service and
# move its state (vault, key, local CA), so every token and the CA Claude Code trusts stay the
# same. The old /opt and /etc folders and the old system user are left for you to delete.
OLD_OPT=/opt/redact-guard; OLD_ETC=/etc/redact-guard; OLD_STATE=/var/lib/redact-guard
if [[ -f /etc/systemd/system/redact-guard.service ]]; then
  systemctl disable --now redact-guard 2>/dev/null || true
  rm -f /etc/systemd/system/redact-guard.service
  echo "stopped and removed the old redact-guard service"
fi
if [[ -d "$OLD_STATE" && ! -e "$STATE/key" ]]; then
  if [[ -e "$STATE" ]]; then cp -a "$OLD_STATE/." "$STATE/"; mv "$OLD_STATE" "$OLD_STATE.migrated"
  else mv "$OLD_STATE" "$STATE"; fi
  [[ -e "$STATE/key" ]] || { echo "moved $OLD_STATE but $STATE/key is missing; check both" >&2; exit 1; }
  echo "moved the redact-guard state to $STATE (same vault, key and CA)"
fi
mkdir -p "$ETC"
if [[ -s "$OLD_ETC/hook-secret" && ! -s "$ETC/hook-secret" ]]; then
  install -m 644 "$OLD_ETC/hook-secret" "$ETC/hook-secret"
fi

id gizli-kalsin >/dev/null 2>&1 || useradd --system --home-dir "$STATE" --shell /usr/sbin/nologin gizli-kalsin
rm -rf "$OPT"; mkdir -p "$OPT" "$ETC" "$STATE"
(cd "$SRC" && tar --exclude=./.venv --exclude=./.git --exclude='__pycache__' -cf - .) | (cd "$OPT" && tar -xf -)
python3 -m venv "$OPT/.venv"
"$OPT/.venv/bin/pip" install -q --upgrade pip
"$OPT/.venv/bin/pip" install -q -r "$OPT/requirements.txt"
# make `python -m gizli_kalsin` work from any folder (doctor runs in your project)
"$OPT/.venv/bin/python" -c "import sysconfig,sys; open(sysconfig.get_paths()['purelib']+'/gizli_kalsin_root.pth','w').write(sys.argv[1]+'\n')" "$OPT"
chown -R root:root "$OPT"; chmod -R go-w "$OPT"

# settings you made in the old install: warn if they differ from this config (apart from the name)
if [[ -f "$OLD_OPT/config/redact-guard.yaml" ]] && ! "$OPT/.venv/bin/python" - "$OLD_OPT/config/redact-guard.yaml" "$OPT/config/gizli-kalsin.yaml" <<'PY'
import sys, yaml
def norm(o):
    if isinstance(o, dict): return {k: norm(v) for k, v in o.items()}
    if isinstance(o, list): return [norm(v) for v in o]
    return o.replace("redact-guard", "gizli-kalsin") if isinstance(o, str) else o
old = norm(yaml.safe_load(open(sys.argv[1], encoding="utf-8")) or {})
new = yaml.safe_load(open(sys.argv[2], encoding="utf-8")) or {}
sys.exit(0 if old == new else 1)
PY
then
  echo "WARNING: $OLD_OPT/config/redact-guard.yaml has settings that config/gizli-kalsin.yaml doesn't." >&2
  echo "         Copy them into $SRC/config/gizli-kalsin.yaml and run this script again." >&2
fi

# existing proxy: detected from the environment sudo kept, or CORP_PROXY
CORP="${CORP_PROXY:-$(cd "$OPT" && .venv/bin/python -c "from gizli_kalsin import upstream as U; up,_=U.detect('auto',{('127.0.0.1',8788)}); print(up.url or 'none')")}"
echo "existing proxy: $CORP"
[[ -s "$ETC/hook-secret" ]] || (umask 022; python3 -c "import secrets;print(secrets.token_hex(32))" > "$ETC/hook-secret")
"$OPT/.venv/bin/python" - "$OPT/config/gizli-kalsin.yaml" "$ETC/gizli-kalsin.yaml" "$STATE" "$CORP" "$ETC/hook-secret" "$USER_NAME" <<'PY'
import sys, yaml
src, dst, state, corp, secret, me = sys.argv[1:7]
c = yaml.safe_load(open(src, encoding="utf-8")) or {}
det = c.get("detectors") or {}
c["detectors"] = det
own = list(det.get("own_usernames") or [])
if me not in own:
    own.append(me)              # the service account can't know who you are
det["own_usernames"] = own
c.setdefault("vault", {}).update({"dir": state, "key_file": state + "/key"})
c["audit_log"] = state + "/audit.jsonl"
c.setdefault("proxy", {})["confdir"] = state + "/mitm"
cp = c.setdefault("corporate_proxy", {})
if str(cp.get("url", "auto")) == "auto":
    cp["url"] = corp
c["hook_secret_file"] = secret
yaml.safe_dump(c, open(dst, "w", encoding="utf-8"), sort_keys=False, allow_unicode=True)
PY
chmod 644 "$ETC/gizli-kalsin.yaml" "$ETC/hook-secret"
chown -R gizli-kalsin:gizli-kalsin "$STATE"; chmod 700 "$STATE"
(cd "$OPT" && runuser -u gizli-kalsin -- .venv/bin/python -E -m gizli_kalsin proxy --init -c "$ETC/gizli-kalsin.yaml" >/dev/null)
install -m 644 "$STATE/mitm/mitmproxy-ca-cert.pem" "$ETC/ca.pem"

install -m 644 "$OPT/scripts/linux/gizli-kalsin.service" /etc/systemd/system/gizli-kalsin.service
systemctl daemon-reload
systemctl enable --now gizli-kalsin
sleep 3
curl -s --proxy http://127.0.0.1:8788 http://gizli-kalsin.invalid/healthz && echo

runuser -u "$USER_NAME" -- "$OPT/.venv/bin/python" "$OPT/scripts/render_settings.py" \
  --platform posix --mode proxy --ca "$ETC/ca.pem" --guard-root "$OPT" --apply
echo
echo "Done. Check as $USER_NAME (not root):  cd <project> && $OPT/.venv/bin/python -m gizli_kalsin doctor -c $ETC/gizli-kalsin.yaml"
if [[ -d "$OLD_OPT" || -d "$OLD_ETC" ]] || id redact-guard >/dev/null 2>&1; then
  echo "Upgraded from redact-guard. When everything works, remove the old install:"
  echo "  sudo rm -rf $OLD_OPT $OLD_ETC $OLD_STATE.migrated && sudo userdel redact-guard"
fi
