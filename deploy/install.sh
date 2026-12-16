#!/usr/bin/env bash
# One-shot relay setup on a fresh Ubuntu 22.04/24.04 droplet. Run as root from a checkout of this repo:
#
#   sudo bash deploy/install.sh --domain vc.example.com
#
# Installs Java + Caddy, creates the vcrelay user, writes /etc/vcrelay/relay.properties (only if missing: re-runs
# never overwrite your config), installs the systemd units and a Caddyfile for TLS, stages ufw rules, starts
# everything and checks it. Also sets up jar uploads: copy a jar to /opt/vcrelay/incoming/ and it goes live.
#
# Options:
#   --domain HOST     public DNS name of this droplet (required); needs to resolve here before TLS can work
#   --servers LIST    MC servers this relay serves (default: 2b2t.org)
#   --jar PATH        relay jar to install (default: build/vcrelay.jar, built if missing)
#   --jar-later       install everything except the jar; upload it afterwards (what cloud-init uses)
#   --voice-port N    UDP voice port (default: 24454)
#   --dry-run         print what would happen, change nothing
set -euo pipefail

DOMAIN=""
SERVERS="2b2t.org"
JAR=""
JAR_LATER=0
VOICE_PORT="24454"
DRY_RUN=0

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --servers) SERVERS="${2:-}"; shift 2 ;;
    --jar) JAR="${2:-}"; shift 2 ;;
    --jar-later) JAR_LATER=1; shift ;;
    --voice-port) VOICE_PORT="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(dirname "$HERE")"
JAR="${JAR:-$REPO/build/vcrelay.jar}"
INSTALLED_JAR=/opt/vcrelay/vcrelay.jar
INCOMING=/opt/vcrelay/incoming
CONFIG=/etc/vcrelay/relay.properties
CADDYFILE=/etc/caddy/Caddyfile
APT=(apt-get -o DPkg::Lock::Timeout=600 -qq) # first boot: unattended-upgrades may hold the dpkg lock for a while

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
run() {
  if [ "$DRY_RUN" = 1 ]; then printf '    [dry-run] %s\n' "$*"; else "$@"; fi
}
# write_file PATH MODE < content
write_file() {
  local path="$1" mode="$2" content
  content="$(cat)"
  if [ "$DRY_RUN" = 1 ]; then
    printf '    [dry-run] write %s (mode %s, %s lines)\n' "$path" "$mode" "$(printf '%s\n' "$content" | wc -l | tr -d ' ')"
  else
    printf '%s\n' "$content" > "$path.tmp" && chmod "$mode" "$path.tmp" && mv "$path.tmp" "$path"
  fi
}
wait_for() { # wait_for URL TRIES SLEEP
  local i
  for i in $(seq 1 "$2"); do
    curl -fsS "$1" >/dev/null 2>&1 && return 0
    sleep "$3"
  done
  return 1
}

# ------------------------------------------------------------------ checks
[ -n "$DOMAIN" ] || die "--domain is required (the DNS name players' clients will connect to)"
[[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "--domain looks wrong: $DOMAIN"
[ "$DOMAIN" != "vc.example.com" ] || die "replace vc.example.com with your relay's real DNS name"
[[ "$SERVERS" =~ ^[A-Za-z0-9.,*:\ -]+$ ]] || die "--servers looks wrong: $SERVERS"
[[ "$VOICE_PORT" =~ ^[0-9]+$ ]] && [ "$VOICE_PORT" -ge 1 ] && [ "$VOICE_PORT" -le 65535 ] || die "--voice-port must be 1-65535"
if [ "$DRY_RUN" = 0 ]; then
  [ "$(id -u)" = 0 ] || die "run as root (sudo bash deploy/install.sh ...)"
  command -v apt-get >/dev/null || die "this script is for Debian/Ubuntu (apt-get not found)"
  command -v systemctl >/dev/null || die "systemd is required"
fi
for f in relay.properties.example vcrelay.service vcrelay-deploy.path vcrelay-deploy.service Caddyfile; do
  [ -f "$HERE/$f" ] || die "missing $HERE/$f (run this from a checkout of the repo)"
done

# ------------------------------------------------------------------ packages
NEED_BUILD=0
if [ "$JAR_LATER" = 0 ] && [ ! -f "$JAR" ]; then NEED_BUILD=1; fi
JAVA_PKG=openjdk-21-jre-headless
[ "$NEED_BUILD" = 1 ] && JAVA_PKG=openjdk-21-jdk-headless
say "installing $JAVA_PKG, caddy, curl, unzip"
run "${APT[@]}" update
if ! run env DEBIAN_FRONTEND=noninteractive "${APT[@]}" install -y "$JAVA_PKG" caddy curl unzip; then
  die "apt couldn't install $JAVA_PKG/caddy. Ubuntu 22.04 has no caddy package: add Caddy's official apt repo
       (https://caddyserver.com/docs/install#debian-ubuntu-raspbian) and re-run"
fi

# ------------------------------------------------------------------ relay
say "installing the relay"
if ! id vcrelay >/dev/null 2>&1; then
  run useradd --system --no-create-home --shell /usr/sbin/nologin vcrelay
fi
run install -d -m 0755 /opt/vcrelay /etc/vcrelay
run install -d -m 0700 "$INCOMING"
if [ "$JAR_LATER" = 0 ]; then
  if [ "$NEED_BUILD" = 1 ]; then
    say "building the relay ($JAR not found)"
    run bash "$REPO/build.sh"
  fi
  [ "$DRY_RUN" = 1 ] || [ -f "$JAR" ] || die "relay jar not found: $JAR"
  # atomic rename, so a running relay never sees a half-written jar
  run install -m 0644 "$JAR" "$INSTALLED_JAR.new"
  run mv -f "$INSTALLED_JAR.new" "$INSTALLED_JAR"
fi

if [ -f "$CONFIG" ]; then
  say "keeping existing $CONFIG (delete it and re-run to regenerate)"
else
  say "writing $CONFIG"
  sed -e "s|^voice.public_host=.*|voice.public_host=$DOMAIN|" \
      -e "s|^voice.port=.*|voice.port=$VOICE_PORT|" \
      -e "s|^servers.allowed=.*|servers.allowed=$SERVERS|" \
      "$HERE/relay.properties.example" | write_file "$CONFIG" 0644
fi

# the ports actually in effect (an existing config wins over the command line)
prop() { { grep -E "^$1=" "$CONFIG" 2>/dev/null || true; } | tail -1 | cut -d= -f2- | tr -d '[:space:]'; }
CONTROL_PORT="$(prop control.port)"; CONTROL_PORT="${CONTROL_PORT:-8080}"
CONFIGURED_VOICE_PORT="$(prop voice.port)"; VOICE_PORT="${CONFIGURED_VOICE_PORT:-$VOICE_PORT}"

say "installing the systemd units"
for unit in vcrelay.service vcrelay-deploy.path vcrelay-deploy.service; do
  write_file "/etc/systemd/system/$unit" 0644 < "$HERE/$unit"
done
run systemctl daemon-reload
run systemctl enable vcrelay.service
run systemctl enable --now vcrelay-deploy.path
JAR_PRESENT=0
if [ -f "$INSTALLED_JAR" ] || { [ "$DRY_RUN" = 1 ] && [ "$JAR_LATER" = 0 ]; }; then JAR_PRESENT=1; fi
if [ "$JAR_PRESENT" = 1 ]; then
  run systemctl restart vcrelay.service
fi

# ------------------------------------------------------------------ TLS front door
say "configuring Caddy for https://$DOMAIN"
if [ -f "$CADDYFILE" ] && ! grep -q '@relay path /v1/control' "$CADDYFILE"; then
  BACKUP="$CADDYFILE.bak-$(date +%Y%m%d%H%M%S)"
  say "backing up the existing Caddyfile to $BACKUP"
  run cp "$CADDYFILE" "$BACKUP"
fi
sed -e "s|vc.example.com|$DOMAIN|" -e "s|127.0.0.1:8080|127.0.0.1:$CONTROL_PORT|" "$HERE/Caddyfile" | write_file "$CADDYFILE" 0644
run systemctl enable caddy
run systemctl reload-or-restart caddy

# ------------------------------------------------------------------ firewall
if command -v ufw >/dev/null 2>&1; then
  say "firewall rules (ufw): 80/tcp, 443/tcp, $VOICE_PORT/udp"
  run ufw allow 80/tcp
  run ufw allow 443/tcp
  run ufw allow "$VOICE_PORT/udp"
  if [ "$DRY_RUN" = 0 ] && ! ufw status | grep -q 'Status: active'; then
    echo "    ufw is not active, so the rules above are staged only. NOT enabling it for you, because a"
    echo "    non-default SSH port would lock you out. If SSH is on 22:  ufw allow OpenSSH && ufw enable"
  fi
fi
echo "    if you use a DigitalOcean cloud firewall, open 80/tcp, 443/tcp and $VOICE_PORT/udp there too"

# ------------------------------------------------------------------ verify
if [ "$DRY_RUN" = 1 ]; then
  say "dry run done; nothing was changed"
  exit 0
fi
if [ "$JAR_PRESENT" = 1 ]; then
  say "checking the relay"
  wait_for "http://127.0.0.1:$CONTROL_PORT/healthz" 20 1 \
    || { journalctl -u vcrelay -n 30 --no-pager; die "relay didn't come up (log above)"; }
  echo "    relay up on 127.0.0.1:$CONTROL_PORT"
  if wait_for "https://$DOMAIN/healthz" 30 2; then
    echo "    https://$DOMAIN/healthz ok (TLS certificate issued)"
  else
    echo "    https://$DOMAIN/healthz not reachable yet. Check that DNS for $DOMAIN points here and that"
    echo "    80/tcp + 443/tcp are open, then: systemctl reload caddy; journalctl -u caddy -n 50"
  fi
fi

say "done"
if [ "$JAR_PRESENT" = 0 ]; then
  cat <<EOF

  everything is installed except the relay jar. From your PC (after building it, or grabbing vcrelay.jar
  from a CI run on GitHub):

      scp build/vcrelay.jar root@$DOMAIN:$INCOMING/

  it goes live within a second (journalctl -u vcrelay -f to watch). Same command for upgrades.
EOF
fi
cat <<EOF

  players' clients connect to:

      relay_url=wss://$DOMAIN/v1/control

  health:  curl https://$DOMAIN/healthz   (prints ok)
  logs:    journalctl -u vcrelay -f
  config:  $CONFIG   (then: systemctl restart vcrelay)
  upgrade: scp a new jar to $INCOMING/
EOF
