#!/usr/bin/env bash
# WACKER BOT installer
set -euo pipefail

P='\033[95m'; G='\033[92m'; Y='\033[93m'; R='\033[91m'; B='\033[96m'; N='\033[0m'
say(){ printf "${P}[WACKER]${N} %s\n" "$*"; }
ok(){ printf "${G}[ OK ]${N} %s\n" "$*"; }
warn(){ printf "${Y}[WARN]${N} %s\n" "$*"; }
die(){ printf "${R}[FAIL]${N} %s\n" "$*" >&2; exit 1; }

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; cd "$DIR"

clear
printf "${B}"
cat <<'EOF'
 __      __  ___   ___  _  __  ___  ___
 \ \ /\ / / / _` | / __|| |/ / / _ \| __|
  \ V  V / | (_| || (__ |   < |  __/| |_
   \_/\_/   \__,_| \___||_|\_\ \___|\___|
        self-hosted discord attack panel
EOF
printf "${N}\n"
printf "${Y}The author is not responsible for anything. See DISCLAIMER in README.md.${N}\n\n"

[[ $EUID -eq 0 ]] || die "Run as root: sudo ./install.sh"
[[ -f main.py ]] || die "main.py missing - run from the repo root"

say "Installing system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip >/dev/null
ok "packages ready"

echo
say "================= CONFIGURATION ================="
echo

read -rsp "$(printf "${B}Bot token (hidden): ${N}")" TOKEN; echo
[[ -n "$TOKEN" ]] || die "token required"

read -rp "$(printf "${B}Owner Discord ID: ${N}")" OWNER
[[ "$OWNER" =~ ^[0-9]{15,21}$ ]] || die "owner id must be numeric"

read -rp "$(printf "${B}Access role ID (can attack) [0 = everyone]: ${N}")" ROLE
ROLE="${ROLE:-0}"

read -rp "$(printf "${B}Admin role ID (gives credits) [0 = owner only]: ${N}")" AROLE
AROLE="${AROLE:-0}"

echo
say "Profile: 1) attack  2) recon  3) hybrid"
read -rp "Choose [3]: " PSEL
case "${PSEL:-3}" in 1) PROF="attack";; 2) PROF="recon";; *) PROF="hybrid";; esac

echo
say "Attack backend: 1) cybermoon (free API)  2) custom  3) simulate"
read -rp "Choose [1]: " DSEL
case "${DSEL:-1}" in 1) PROV="cybermoon";; 2) PROV="custom";; *) PROV="simulate";; esac

KEY=""; CURL_TPL=""
if [[ "$PROV" == "cybermoon" ]]; then read -rp "cybermoon API key (blank = set later): " KEY
elif [[ "$PROV" == "custom" ]]; then
  read -rp "Custom URL template ({key} {host} {port} {time} {method}): " CURL_TPL
  read -rp "Custom API key (blank if none): " KEY
fi

read -rp "$(printf "${B}Log channel ID [0 = none]: ${N}")" LOGCHAN; LOGCHAN="${LOGCHAN:-0}"
read -rp "$(printf "${B}Start credits [50]: ${N}")" START; START="${START:-50}"
read -rp "$(printf "${B}Invite reward [10]: ${N}")" INV; INV="${INV:-10}"
read -rp "$(printf "${B}IP-check cost [30]: ${N}")" IPCOST; IPCOST="${IPCOST:-30}"
read -rp "$(printf "${B}Attack cooldown seconds [20]: ${N}")" COOL; COOL="${COOL:-20}"
read -rp "$(printf "${B}Max concurrent attacks [2]: ${N}")" CONC; CONC="${CONC:-2}"

echo
read -rp "Install now? [Y/n]: " C
[[ "${C:-Y}" =~ ^[Yy]?$ ]] || die "aborted"

say "Creating venv..."
python3 -m venv "$DIR/venv"
"$DIR/venv/bin/pip" install -U pip -q
"$DIR/venv/bin/pip" install -r requirements.txt -q
ok "dependencies installed"

mkdir -p "$DIR/data"; chmod 700 "$DIR/data"

TOKEN="$TOKEN" OWNER="$OWNER" ROLE="$ROLE" AROLE="$AROLE" PROF="$PROF" \
PROV="$PROV" KEY="$KEY" CURL_TPL="$CURL_TPL" LOGCHAN="$LOGCHAN" START="$START" \
INV="$INV" IPCOST="$IPCOST" COOL="$COOL" CONC="$CONC" python3 - <<'PY'
import json, os
e = os.environ
cfg = {
  "token": e["TOKEN"],
  "owner_ids": [int(e["OWNER"])],
  "admin_role_ids": [int(e["AROLE"])] if e["AROLE"] != "0" else [],
  "access_role_ids": [int(e["ROLE"])] if e["ROLE"] != "0" else [],
  "profile": e["PROF"],
  "provider": e["PROV"],
  "provider_api_key": e["KEY"],
  "custom_api_url": e["CURL_TPL"],
  "log_channel_id": int(e["LOGCHAN"]),
  "maintenance": False, "maintenance_reason": "",
  "economy": {"start_credits": int(e["START"]), "invite_reward": int(e["INV"]),
              "daily_reward": 25, "ipcheck_cost": int(e["IPCOST"]),
              "portscan_cost": 15, "headers_cost": 10, "transfer_tax_percent": 5},
  "limits": {"max_concurrent_per_user": int(e["CONC"]),
             "cooldown_seconds": int(e["COOL"]), "max_duration": 300},
  "modes": {
    "low":    {"cost": 5,   "duration": 60,  "power": "1x",  "method": "UDP"},
    "medium": {"cost": 15,  "duration": 120, "power": "3x",  "method": "UDP"},
    "high":   {"cost": 40,  "duration": 180, "power": "8x",  "method": "TCP"},
    "nuke":   {"cost": 100, "duration": 300, "power": "MAX", "method": "HTTP"}},
  "monitor": {"enabled": True, "interval": 30, "cpu_threshold": 85,
              "ram_threshold": 85, "cooldown": 900},
}
open("config.json", "w").write(json.dumps(cfg, indent=2))
os.chmod("config.json", 0o600)
PY
ok "config.json written"

printf '#!/usr/bin/env bash\ncd "$(dirname "$0")"\nexec ./venv/bin/python main.py\n' > "$DIR/run.sh"
chmod +x "$DIR/run.sh"

cat > /etc/systemd/system/wacker-bot.service <<EOF
[Unit]
Description=WACKER BOT
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$DIR
ExecStart=$DIR/venv/bin/python main.py
Restart=always
RestartSec=5
StandardOutput=append:/var/log/wacker-bot.log
StandardError=append:/var/log/wacker-bot.log

[Install]
WantedBy=multi-user.target
EOF

touch /var/log/wacker-bot.log
systemctl daemon-reload
systemctl enable wacker-bot >/dev/null 2>&1
systemctl restart wacker-bot
sleep 4

if systemctl is-active --quiet wacker-bot; then ok "service running"
else tail -n 30 /var/log/wacker-bot.log; die "start failed - fix above then: systemctl restart wacker-bot"; fi

echo
ok "installed at $DIR"
echo "Invite (replace YOUR_APP_ID):"
echo "https://discord.com/api/oauth2/authorize?client_id=YOUR_APP_ID&permissions=2147601440&scope=bot%20applications.commands"
echo
printf "manage: systemctl status|restart|stop wacker-bot\nlogs:   tail -f /var/log/wacker-bot.log\n"
printf "${Y}Enable 'Server Members Intent' in the dev portal or invites won't track.${N}\n"