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
        by whitiger · no api key needed
EOF
printf "${N}\n"
printf "${Y}The author is not responsible for anything. Read the disclaimer.${N}\n"
printf "${Y}Press Enter on anything to keep the default.${N}\n\n"

[[ $EUID -eq 0 ]] || die "Run as root: sudo ./install.sh"
[[ -f main.py ]] || die "main.py missing - run from the repo root"

say "Installing packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip >/dev/null
ok "packages ready"

echo
say "=== STEP 1 of 5 · bot account ==="
read -rsp "$(printf "${B}Bot token (hidden): ${N}")" TOKEN; echo
[[ -n "$TOKEN" ]] || die "token required"
read -rp "$(printf "${B}Your Discord ID: ${N}")" OWNER
[[ "$OWNER" =~ ^[0-9]{15,21}$ ]] || die "must be a numeric ID"

echo
say "=== STEP 2 of 5 · how should the bot run? ==="
echo "  1) economy  - people earn credits and spend them on attacks"
echo "  2) free     - no credits, everyone just uses it"
read -rp "Choose [1]: " MSEL
case "${MSEL:-1}" in 2) ACCESS="open";; *) ACCESS="economy";; esac

echo
say "=== STEP 3 of 5 · who may use it ==="
read -rp "$(printf "${B}Role ID allowed to use it [0 = everyone]: ${N}")" ROLE; ROLE="${ROLE:-0}"
read -rp "$(printf "${B}Role ID allowed to manage credits [0 = owner only]: ${N}")" AROLE; AROLE="${AROLE:-0}"

echo
say "=== STEP 4 of 5 · power limits (press Enter for safe defaults) ==="
read -rp "$(printf "${B}Max workers per attack [200]: ${N}")" WORKERS; WORKERS="${WORKERS:-200}"
read -rp "$(printf "${B}Max UDP packets per second [40000]: ${N}")" PPS; PPS="${PPS:-40000}"
read -rp "$(printf "${B}Cooldown seconds between attacks [20]: ${N}")" COOL; COOL="${COOL:-20}"
read -rp "$(printf "${B}Max concurrent attacks per user [2]: ${N}")" CONC; CONC="${CONC:-2}"

echo
say "=== STEP 5 of 5 · looks ==="
read -rp "$(printf "${B}Bot display name [WACKER BOT]: ${N}")" BNAME; BNAME="${BNAME:-WACKER BOT}"
read -rp "$(printf "${B}Accent colour [\#9B30FF]: ${N}")" BCOLOR; BCOLOR="${BCOLOR:-#9B30FF}"
read -rp "$(printf "${B}Footer [by whitiger]: ${N}")" BFOOT; BFOOT="${BFOOT:-by whitiger}"
read -rp "$(printf "${B}Logo URL (blank = none): ${N}")" BTHUMB
read -rp "$(printf "${B}Log channel ID [0 = none]: ${N}")" LOGCHAN; LOGCHAN="${LOGCHAN:-0}"

if [[ "$ACCESS" == "economy" ]]; then
  read -rp "$(printf "${B}Start credits [50]: ${N}")" START; START="${START:-50}"
  read -rp "$(printf "${B}Invite reward [10]: ${N}")" INV; INV="${INV:-10}"
else
  START=0; INV=0
fi

echo
read -rp "Install now? [Y/n]: " C
[[ "${C:-Y}" =~ ^[Yy]?$ ]] || die "aborted"

say "Creating venv..."
python3 -m venv "$DIR/venv"
"$DIR/venv/bin/pip" install -U pip -q
"$DIR/venv/bin/pip" install -r requirements.txt -q
ok "dependencies installed"
mkdir -p "$DIR/data"; chmod 700 "$DIR/data"

TOKEN="$TOKEN" OWNER="$OWNER" ROLE="$ROLE" AROLE="$AROLE" ACCESS="$ACCESS" \
WORKERS="$WORKERS" PPS="$PPS" COOL="$COOL" CONC="$CONC" BNAME="$BNAME" \
BCOLOR="$BCOLOR" BFOOT="$BFOOT" BTHUMB="$BTHUMB" LOGCHAN="$LOGCHAN" \
START="$START" INV="$INV" python3 - <<'PY'
import json, os
e = os.environ
cfg = {
  "token": e["TOKEN"], "owner_ids": [int(e["OWNER"])],
  "admin_role_ids": [int(e["AROLE"])] if e["AROLE"] != "0" else [],
  "access_role_ids": [int(e["ROLE"])] if e["ROLE"] != "0" else [],
  "access_mode": e["ACCESS"], "profile": "hybrid",
  "log_channel_id": int(e["LOGCHAN"]),
  "maintenance": False, "maintenance_reason": "", "author": "whitiger",
  "brand": {"name": e["BNAME"], "color": e["BCOLOR"], "footer": e["BFOOT"],
            "thumbnail": e["BTHUMB"]},
  "engine": {"max_workers": int(e["WORKERS"]), "max_pps": int(e["PPS"]),
             "probe_interval": 15, "probe_count": 3, "udp_payload": 1024},
  "economy": {"start_credits": int(e["START"]), "invite_reward": int(e["INV"]),
              "daily_reward": 25, "ipcheck_cost": 30, "portscan_cost": 15,
              "headers_cost": 10, "dns_cost": 10, "sub_cost": 20, "tech_cost": 10,
              "dirs_cost": 25, "ssl_cost": 15, "cors_cost": 10, "whois_cost": 10,
              "target_cost": 20, "sqli_cost": 40, "xss_cost": 35, "brute_cost": 60,
              "openredir_cost": 15, "methods_cost": 10, "strike_multiplier": 2,
              "transfer_tax_percent": 5},
  "limits": {"max_concurrent_per_user": int(e["CONC"]),
             "cooldown_seconds": int(e["COOL"]), "max_duration": 600},
  "modes": {
    "low":    {"cost": 5,   "duration": 60,  "power": "1x",  "workers": 25,  "pps": 2000},
    "medium": {"cost": 15,  "duration": 120, "power": "3x",  "workers": 60,  "pps": 8000},
    "high":   {"cost": 40,  "duration": 240, "power": "8x",  "workers": 120, "pps": 20000},
    "nuke":   {"cost": 100, "duration": 420, "power": "MAX", "workers": 200, "pps": 40000},
    "god":    {"cost": 250, "duration": 600, "power": "GOD", "workers": 300, "pps": 60000}},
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
LimitNOFILE=65535
StandardOutput=append:/var/log/wacker-bot.log
StandardError=append:/var/log/wacker-bot.log

[Install]
WantedBy=multi-user.target
EOF

touch /var/log/wacker-bot.log
systemctl daemon-reload
systemctl enable wacker-bot >/dev/null 2>&1
systemctl restart wacker-bot
sleep 5

if systemctl is-active --quiet wacker-bot; then ok "service running"
else tail -n 30 /var/log/wacker-bot.log; die "failed - fix above then systemctl restart wacker-bot"; fi

echo
ok "installed"
echo "Invite URL (replace YOUR_APP_ID):"
echo "https://discord.com/api/oauth2/authorize?client_id=YOUR_APP_ID&permissions=2147601440&scope=bot%20applications.commands"
echo
printf "logs: tail -f /var/log/wacker-bot.log\n"
printf "${Y}Enable 'Server Members Intent' in the dev portal.${N}\n"
printf "${Y}Attack power depends on your VPS bandwidth, not on any API.${N}\n"
