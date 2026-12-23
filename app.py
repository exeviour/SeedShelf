"""SeedShelf - torrent index + direct file sharing: accounts, search, .torrent & any-file
uploads, magnet links, tracker scraping, private links, expiry dates, moderation, and backups.

Run:  python app.py   ->  http://127.0.0.1:8000

Environment variables
  HOST                  bind address (default 127.0.0.1; keep it behind a reverse proxy)
  PORT                  default 8000
  ADMIN_USERS           comma-separated usernames that get admin rights (e.g. "alice,bob")
  SECURE_COOKIES        set to 1 when served over HTTPS
  TRUST_PROXY           set to 1 when behind Caddy/nginx (uses the proxy's X-Forwarded-For)
  SCRAPE_INTERVAL       seconds between tracker scrapes (default 1800)
  CONTACT_EMAIL         address shown on the Terms/Privacy/Takedown pages
  REQUIRE_APPROVAL      1 (default): uploads from non-admins wait for approval (needs ADMIN_USERS)
  HIDE_AFTER_REPORTS    hide an item from the public after this many reports (default 3)
  LEGAL_JURISDICTION    optional, e.g. "Zimbabwe": adds a governing-law line to the Terms
  ALLOW_PRIVATE_TRACKERS  set to 1 only for local testing (disables the SSRF guard)
  MAX_DIRECT_FILE_MB    max direct file upload size in MB (default 100)
  DEFAULT_EXPIRY_DAYS   default expiry in days for direct files (0 = never, default 30)

Commands
  python app.py                 run the site
  python app.py backup DIR      save a timestamped backup (database + torrents + shares) into DIR
"""
import hashlib
import hmac
import html
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shutil
import socket
import sqlite3
import struct
import tarfile
import threading
import time
import urllib.request
from email.parser import BytesParser
from email.policy import HTTP
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, quote_from_bytes, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "seedshelf.db")
TORRENT_DIR = os.path.join(BASE, "torrents")
SHARE_DIR = os.path.join(BASE, "shares")
MAX_TORRENT_UPLOAD = 5 * 1024 * 1024
MAX_DIRECT_FILE = max(1, int(os.environ.get("MAX_DIRECT_FILE_MB", "100"))) * 1024 * 1024
DEFAULT_EXPIRY_DAYS = max(0, int(os.environ.get("DEFAULT_EXPIRY_DAYS", "30")))
PAGE_SIZE = 25
SESSION_TTL = 30 * 24 * 3600
ADMIN_USERS = {u.strip().lower() for u in os.environ.get("ADMIN_USERS", "").split(",") if u.strip()}
SECURE_COOKIES = os.environ.get("SECURE_COOKIES") == "1"
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"
SCRAPE_INTERVAL = int(os.environ.get("SCRAPE_INTERVAL", 1800))
ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE_TRACKERS") == "1"
CONTACT_EMAIL = os.environ.get("CONTACT_EMAIL", "").strip()
REQUIRE_APPROVAL = os.environ.get("REQUIRE_APPROVAL", "1") == "1"
HIDE_AFTER_REPORTS = int(os.environ.get("HIDE_AFTER_REPORTS", 3))
LEGAL_JURISDICTION = os.environ.get("LEGAL_JURISDICTION", "").strip()
VISIBLE_TORRENT = f"approved=1 AND COALESCE(reports,0)<{HIDE_AFTER_REPORTS}"
CATEGORIES = ["Software", "Linux/OS", "Documents/Books (public domain)", "Audio (CC)",
              "Video (CC)", "Images", "Games (open source)", "Archives/Datasets", "Other"]
EXPIRY_CHOICES = [("0", "Never"), ("1", "1 day"), ("7", "7 days"), ("30", "30 days"), ("90", "90 days")]
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")

os.makedirs(TORRENT_DIR, exist_ok=True)
os.makedirs(SHARE_DIR, exist_ok=True)


# ---------- bencode ----------
def bdecode(d, i=0, depth=0):
    if depth > 50:
        raise ValueError("too deep")
    c = d[i:i + 1]
    if c == b"i":
        j = d.index(b"e", i)
        return int(d[i + 1:j]), j + 1
    if c == b"l":
        i += 1
        out = []
        while d[i:i + 1] != b"e":
            v, i = bdecode(d, i, depth + 1)
            out.append(v)
        return out, i + 1
    if c == b"d":
        i += 1
        out = {}
        while d[i:i + 1] != b"e":
            k, i = bdecode(d, i, depth + 1)
            v, i = bdecode(d, i, depth + 1)
            out[k] = v
        return out, i + 1
    if c.isdigit():
        j = d.index(b":", i)
        n = int(d[i:j])
        s = j + 1
        if s + n > len(d):
            raise ValueError("truncated")
        return d[s:s + n], s + n
    raise ValueError("bad bencode")


def parse_torrent(data):
    """Return dict(name, infohash, size, files, trackers) or raise ValueError."""
    try:
        if data[:1] != b"d":
            raise ValueError("not a torrent")
        i, meta, info_raw = 1, {}, None
        while data[i:i + 1] != b"e":
            key, i = bdecode(data, i, 1)
            start = i
            val, i = bdecode(data, i, 1)
            if key == b"info":
                info_raw = data[start:i]
            meta[key] = val
        info = meta[b"info"]
        name = info[b"name"].decode("utf-8", "replace")
        if b"files" in info:
            files = [("/".join(p.decode("utf-8", "replace") for p in f[b"path"]), f[b"length"])
                     for f in info[b"files"]]
        else:
            files = [(name, info[b"length"])]
        announce = meta.get(b"announce", b"").decode("utf-8", "replace")
        trackers = [announce] if announce else []
        for tier in meta.get(b"announce-list", []):
            for t in tier:
                t = t.decode("utf-8", "replace")
                if t not in trackers:
                    trackers.append(t)
        return {"name": name, "infohash": hashlib.sha1(info_raw).hexdigest(),
                "size": sum(s for _, s in files), "files": files[:500], "trackers": trackers[:10]}
    except (KeyError, ValueError, IndexError, TypeError, AttributeError):
        raise ValueError("Invalid .torrent file")


def magnet(row):
    m = "magnet:?xt=urn:btih:" + row["infohash"] + "&dn=" + quote(row["name"])
    for t in json.loads(row["trackers"] or "[]"):
        m += "&tr=" + quote(t, safe="")
    return m


# ---------- tracker scraping ----------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def resolve_public(host, port):
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return None
    for _fam, _t, _p, _c, addr in infos:
        if ALLOW_PRIVATE or ipaddress.ip_address(addr[0]).is_global:
            return addr
    return None


def scrape_udp(url, hashes):
    u = urlparse(url)
    if not u.hostname or not u.port:
        return {}
    addr = resolve_public(u.hostname, u.port)
    if not addr:
        return {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.connect(addr)
        tid = secrets.randbits(32)
        s.send(struct.pack(">QII", 0x41727101980, 0, tid))
        d = s.recv(65535)
        act, rtid, cid = struct.unpack(">IIQ", d[:16])
        if act != 0 or rtid != tid:
            return {}
        tid = secrets.randbits(32)
        s.send(struct.pack(">QII", cid, 2, tid) + b"".join(bytes.fromhex(h) for h in hashes))
        d = s.recv(65535)
        act, rtid = struct.unpack(">II", d[:8])
        if act != 2 or rtid != tid:
            return {}
        out = {}
        for n, h in enumerate(hashes):
            o = 8 + 12 * n
            if len(d) < o + 12:
                break
            seeders, _done, leechers = struct.unpack(">III", d[o:o + 12])
            out[h] = (seeders, leechers)
        return out
    finally:
        s.close()


def scrape_http(url, hashes):
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return {}
    if not resolve_public(u.hostname, u.port or (443 if u.scheme == "https" else 80)):
        return {}
    head, _, tail = u.path.rpartition("/")
    if not tail.startswith("announce"):
        return {}
    q = "&".join("info_hash=" + quote_from_bytes(bytes.fromhex(h)) for h in hashes)
    full = u._replace(path=head + "/scrape" + tail[len("announce"):],
                      query=(u.query + "&" if u.query else "") + q).geturl()
    req = urllib.request.Request(full, headers={"User-Agent": "SeedShelf/1.1"})
    with _OPENER.open(req, timeout=8) as r:
        data = r.read(1_000_000)
    d, _ = bdecode(data)
    files = d.get(b"files", {})
    out = {}
    for h in hashes:
        f = files.get(bytes.fromhex(h))
        if f:
            out[h] = (int(f.get(b"complete", 0)), int(f.get(b"incomplete", 0)))
    return out


def scrape_tracker(url, hashes):
    try:
        return scrape_udp(url, hashes) if url.startswith("udp://") else scrape_http(url, hashes)
    except Exception:
        return {}


def scrape_all(only=None):
    with db() as c:
        rows = c.execute("SELECT infohash, trackers FROM torrents").fetchall()
    by_tracker = {}
    for r in rows:
        if only is not None and r["infohash"] not in only:
            continue
        for t in json.loads(r["trackers"] or "[]")[:3]:
            by_tracker.setdefault(t, []).append(r["infohash"])
    results = {}
    for tracker, hs in by_tracker.items():
        todo = [h for h in hs if h not in results]
        for i in range(0, len(todo), 70):
            results.update(scrape_tracker(tracker, todo[i:i + 70]))
    now = int(time.time())
    with db() as c:
        c.executemany("UPDATE torrents SET seeders=?, leechers=?, scraped=? WHERE infohash=?",
                      [(s, l, now, h) for h, (s, l) in results.items()])
    return results


def scraper_loop():
    while True:
        try:
            purge_expired_shares()
            scrape_all()
        except Exception as ex:
            print("background task failed:", ex)
        time.sleep(SCRAPE_INTERVAL)


# ---------- accounts ----------
def hash_password(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_password(pw, stored):
    try:
        _, salt, h = stored.split("$")
        return hmac.compare_digest(hash_password(pw, bytes.fromhex(salt)).split("$")[2], h)
    except ValueError:
        return False


_DUMMY_HASH = hash_password("dummy-password")
_attempts = {}
_attempts_lock = threading.Lock()


def rate_ok(key, limit, window):
    now = time.time()
    with _attempts_lock:
        recent = [t for t in _attempts.get(key, []) if now - t < window]
        if len(recent) >= limit:
            _attempts[key] = recent
            return False
        recent.append(now)
        _attempts[key] = recent
        return True


def start_session(uid):
    tok = secrets.token_urlsafe(32)
    now = int(time.time())
    with db() as c:
        c.execute("DELETE FROM sessions WHERE expires<?", (now,))
        c.execute("INSERT INTO sessions(token_hash,user_id,expires) VALUES(?,?,?)",
                  (hashlib.sha256(tok.encode()).hexdigest(), uid, now + SESSION_TTL))
    return tok


def cookie_header(value, max_age):
    return (f"sid={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"
            + ("; Secure" if SECURE_COOKIES else ""))


# ---------- db ----------
def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with db() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("""CREATE TABLE IF NOT EXISTS torrents(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, infohash TEXT UNIQUE,
            size INTEGER, category TEXT, description TEXT, files TEXT, trackers TEXT,
            created INTEGER, downloads INTEGER DEFAULT 0, reports INTEGER DEFAULT 0)""")
        have = {r["name"] for r in c.execute("PRAGMA table_info(torrents)")}
        for col in ("user_id", "seeders", "leechers", "scraped", "approved"):
            if col not in have:
                c.execute(f"ALTER TABLE torrents ADD COLUMN {col} INTEGER")
                if col == "approved":
                    c.execute("UPDATE torrents SET approved=1")
        c.execute("""CREATE TABLE IF NOT EXISTS shared_files(
            id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT UNIQUE, name TEXT,
            stored_name TEXT, mime_type TEXT, size INTEGER, sha256 TEXT,
            category TEXT, description TEXT, visibility TEXT DEFAULT 'public',
            recipient TEXT, expires INTEGER, created INTEGER, user_id INTEGER,
            downloads INTEGER DEFAULT 0, reports INTEGER DEFAULT 0, approved INTEGER DEFAULT 1)""")
        c.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE COLLATE NOCASE,
            pw_hash TEXT, created INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS sessions(
            token_hash TEXT PRIMARY KEY, user_id INTEGER, expires INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS search_history(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, term TEXT, created INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS download_history(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, torrent_id INTEGER, created INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS takedowns(
            id INTEGER PRIMARY KEY AUTOINCREMENT, torrent_id INTEGER, file_id INTEGER,
            reference TEXT, name TEXT, email TEXT, statement TEXT, created INTEGER, status TEXT DEFAULT 'open')""")
        t_have = {r["name"] for r in c.execute("PRAGMA table_info(takedowns)")}
        if "file_id" not in t_have:
            c.execute("ALTER TABLE takedowns ADD COLUMN file_id INTEGER")


def purge_expired_shares():
    now = int(time.time())
    with db() as c:
        rows = c.execute("SELECT id, stored_name FROM shared_files WHERE expires IS NOT NULL AND expires<=?",
                         (now,)).fetchall()
        if not rows:
            return
        c.executemany("DELETE FROM shared_files WHERE id=?", [(r["id"],) for r in rows])
    for r in rows:
        try:
            os.remove(os.path.join(SHARE_DIR, r["stored_name"]))
        except OSError:
            pass


# ---------- html & helpers ----------
def e(s):
    return html.escape(str(s), quote=True)


def human(n):
    n = n or 0
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {u}" if u != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} PB"


def slugify(name):
    s = re.sub(r"[^A-Za-z0-9]+", "-", (name or "").lower()).strip("-")
    return s[:60] or "file"


def is_expired(row):
    return bool(row["expires"]) and int(time.time()) >= int(row["expires"])


def is_admin(user):
    return bool(user) and user["username"].lower() in ADMIN_USERS


def visible_torrent(r):
    return bool(r["approved"]) and (r["reports"] or 0) < HIDE_AFTER_REPORTS


def visible_file(r):
    return (r["visibility"] == "public" and not is_expired(r)
            and bool(r["approved"]) and (r["reports"] or 0) < HIDE_AFTER_REPORTS)


def can_manage_torrent(user, r):
    return bool(user) and (is_admin(user) or user["id"] == r["user_id"])


def can_manage_file(user, r):
    return bool(user) and (is_admin(user) or user["id"] == r["user_id"])


def contact_html():
    if CONTACT_EMAIL:
        return f'<a href="mailto:{e(CONTACT_EMAIL)}">{e(CONTACT_EMAIL)}</a>'
    return 'the site administrator (use the <a href="/takedown">takedown form</a>)'


CSS = """
:root{--bg:#f4f8f6;--card:#fff;--text:#12211e;--muted:#5b6e69;--line:#e1e9e6;--brand:#0f766e;--brand2:#115e59;
--onbrand:#fff;--accent:#f59e0b;--good:#15803d;--bad:#b91c1c;--note:#fff8e1}
@media(prefers-color-scheme:dark){:root{--bg:#0d1412;--card:#15201d;--text:#e6f0ed;--muted:#8fa6a0;--line:#25342f;
--brand:#2dd4bf;--brand2:#5eead4;--onbrand:#052e2a;--good:#4ade80;--bad:#f87171;--note:#2a2410}}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
a{color:var(--brand)}
.wrap{max-width:960px;margin:0 auto;padding:10px 16px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.top{position:sticky;top:0;z-index:5;background:var(--card);border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:1.25rem;text-decoration:none;color:var(--text)}
.nav{display:flex;align-items:center;gap:10px;flex-wrap:wrap;font-size:.95rem}
.nav a{text-decoration:none;font-weight:600}
main{max-width:960px;margin:0 auto;padding:20px 16px 40px}
h2,h3{margin:1.2em 0 .5em}
.hero{text-align:center;padding:24px 0 4px}
.hero h2{font-size:1.9rem;margin:.5em 0 .2em}
.muted{color:var(--muted);font-size:.9rem}
input,select,textarea,button{font:inherit;color:var(--text)}
input,select,textarea{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px;max-width:100%}
input:focus,select:focus,textarea:focus{outline:2px solid var(--brand);outline-offset:1px}
button,.btn{display:inline-block;background:var(--brand);color:var(--onbrand);border:0;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer;text-decoration:none}
button:hover,.btn:hover{background:var(--brand2)}
form p input:not([type=checkbox]):not([type=file]):not([type=radio]),form p select,form p textarea{width:100%}
.search{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}
.search input{flex:1 1 220px;font-size:1.05rem;padding:12px 14px}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 18px;justify-content:center}
.chip{padding:6px 12px;border:1px solid var(--line);border-radius:999px;background:var(--card);text-decoration:none;font-size:.85rem;color:var(--text)}
.chip.on{background:var(--brand);color:var(--onbrand);border-color:var(--brand)}
.list{list-style:none;margin:0;padding:0;display:grid;gap:10px}
.item{display:flex;align-items:center;gap:12px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 14px}
.item:hover{border-color:var(--brand)}
.item .main{flex:1;min-width:0}
.title{font-weight:700;text-decoration:none;color:var(--text);word-break:break-word}
.title:hover{color:var(--brand)}
.meta{color:var(--muted);font-size:.85rem;margin-top:2px}
.badge{background:var(--line);border-radius:6px;padding:1px 7px;margin-right:4px;font-size:.78rem}
.badge.file{background:#ccfbf1;color:#115e59}
.badge.priv{background:#fef3c7;color:#92400e}
.stats{display:flex;flex-direction:column;font-weight:700;font-size:.85rem;text-align:right}
.s{color:var(--good)}.l{color:var(--bad)}
.small{padding:7px 12px;font-size:.85rem}
.pager{display:flex;justify-content:space-between;margin:16px 0}
.empty{text-align:center;background:var(--card);border:1px dashed var(--line);border-radius:14px;padding:28px}
.note{background:var(--note);border:1px solid var(--accent);padding:10px 12px;border-radius:10px;font-size:.9rem}
.row2{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
td,th{padding:9px 12px;border-bottom:1px solid var(--line);text-align:left;word-break:break-word}
code{word-break:break-all}
footer{border-top:1px solid var(--line);padding:18px 16px;text-align:center;color:var(--muted);font-size:.85rem}
.nav form{display:inline;margin:0}
.nav form button{background:transparent;color:var(--brand);padding:4px 10px;border:1px solid var(--line)}
form[action^="/report"],form[action^="/delete"]{display:inline-block;margin:10px 8px 0 0}
form[action^="/report"] button,form[action^="/delete"] button{background:transparent;color:var(--bad);border:1px solid var(--line)}
.legal{max-width:720px;margin:0 auto}
.legal h3{margin-top:1.4em}
footer a{color:var(--muted)}
form[action^="/admin/"]{display:inline-block;margin:0 6px 0 0}
form[action^="/admin/"] button{padding:6px 12px;font-size:.85rem}
form[action="/account/delete"] button{background:var(--bad);color:#fff}
.acts-admin{display:flex;gap:6px;flex-wrap:wrap}
.acts-admin form{margin:0!important}
.acts{display:flex;gap:6px;flex-wrap:wrap}
.alt{background:transparent;color:var(--brand);border:1px solid var(--brand)}
.alt:hover{background:var(--line)}
.recent{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:0 0 12px;font-size:.85rem}
form[action^="/history"]{display:inline-block;margin:0 0 10px}
form[action^="/history"] button{background:transparent;color:var(--bad);border:1px solid var(--line);padding:6px 12px;font-size:.85rem}
@media(max-width:520px){.item{flex-wrap:wrap}.stats{flex-direction:row;gap:12px}.hero h2{font-size:1.5rem}}
"""


def logo(size):
    return (f'<svg viewBox="0 0 48 48" width="{size}" height="{size}" aria-hidden="true">'
            '<rect width="48" height="48" rx="12" fill="#0f766e"/>'
            '<path d="M24 31V19" stroke="#fff" stroke-width="3" stroke-linecap="round"/>'
            '<path d="M24 21c0-5 3.5-8 9-8 0 5-3.5 8-9 8Z" fill="#fbbf24"/>'
            '<path d="M24 25c0-4-3-6.5-8-6.5 0 4.2 3 6.5 8 6.5Z" fill="#a7f3d0"/>'
            '<rect x="10" y="33" width="28" height="4" rx="2" fill="#fff"/></svg>')


def ago(ts):
    d = int(time.time()) - (ts or 0)
    for sec, unit in ((86400 * 365, "y"), (86400 * 30, "mo"), (86400, "d"), (3600, "h"), (60, "m")):
        if d >= sec:
            return f"{d // sec}{unit} ago"
    return "just now"


def expiry_label(ts):
    if not ts:
        return "Never expires"
    rem = int(ts) - int(time.time())
    if rem <= 0:
        return "Expired"
    days = max(1, rem // 86400)
    return f"Expires in {days}d"


def page(title, body, user=None, meta_extra="", noindex=False):
    if user:
        nav = (f'<a href="/history">History</a><a href="/mine">My uploads</a><a href="/account">{e(user["username"])}</a>'
               + ('<a href="/admin">Admin</a>' if is_admin(user) else "")
               + '<form method="post" action="/logout"><button>Log out</button></form>')
    else:
        nav = '<a href="/login">Log in</a><a href="/register">Register</a>'
    robots_meta = '<meta name="robots" content="noindex,nofollow">' if noindex else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0f766e">
{robots_meta}{meta_extra}
<title>{e(title)} - SeedShelf</title><link rel="icon" href="/favicon.svg" type="image/svg+xml"><style>{CSS}</style></head><body>
<div class="top"><div class="wrap"><a class="brand" href="/">{logo(34)}SeedShelf</a>
<div class="nav"><a href="/upload">Share</a>{nav}</div></div></div>
<main>{body}</main>
<footer><a href="/terms">Terms</a> &middot; <a href="/privacy">Privacy</a> &middot; <a href="/takedown">Copyright takedown</a><br>
SeedShelf indexes torrents and hosts direct shared files. Share only files you have the right to distribute.</footer></body></html>"""


def count(v):
    return "?" if v is None else str(v)


def torrent_row_html(r):
    return (f'<li class="item"><div class="main"><a class="title" href="/t/{r["id"]}">{e(r["name"])}</a>'
            f'<div class="meta"><span class="badge">Torrent</span><span class="badge">{e(r["category"])}</span>'
            f'{human(r["size"])} &middot; {ago(r["created"])}</div></div>'
            f'<div class="stats"><span class="s" title="Seeders">&#9650; {count(r["seeders"])}</span>'
            f'<span class="l" title="Leechers">&#9660; {count(r["leechers"])}</span></div>'
            f'<div class="acts"><a class="btn small" href="/download/{r["id"]}">.torrent</a>'
            f'<a class="btn small alt" href="{e(magnet(r))}">Magnet</a></div></li>')


def file_row_html(r):
    slug = slugify(r["name"])
    exp = f" &middot; {expiry_label(r['expires'])}" if r["expires"] else ""
    return (f'<li class="item"><div class="main"><a class="title" href="/f/{r["id"]}-{slug}">{e(r["name"])}</a>'
            f'<div class="meta"><span class="badge file">File</span><span class="badge">{e(r["category"])}</span>'
            f'{human(r["size"])} &middot; {r["downloads"]} dl &middot; {ago(r["created"])}{exp}</div></div>'
            f'<div class="acts"><a class="btn small" href="/f/{r["id"]}/download">Download</a></div></li>')


FAVICON = logo(64).replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ', 1)
ROBOTS = "\n".join([
    "User-agent: *",
    "Allow: /",
    "Allow: /f/",
    "Allow: /t/",
    "Allow: /sitemap.xml",
    "Disallow: /p/",
    "Disallow: /download/",
    "Disallow: /upload",
    "Disallow: /share",
    "Disallow: /history",
    "Disallow: /account",
    "Disallow: /admin",
    "Disallow: /mine",
    "Disallow: /login",
    "Disallow: /register",
    "",
])


# ---------- multipart ----------
def parse_multipart(ctype, body):
    msg = BytesParser(policy=HTTP).parsebytes(
        b"Content-Type: " + ctype.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    fields, files = {}, {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        payload = part.get_payload(decode=True) or b""
        if part.get_filename() is not None:
            files[name] = (part.get_filename(), payload)
        else:
            fields[name] = payload.decode("utf-8", "replace")
    return fields, files


def form_fields(body):
    return {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}


# ---------- server ----------
class Handler(BaseHTTPRequestHandler):
    def reply(self, body, status=200, ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; "
                         "script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'")
        if SECURE_COOKIES:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def show(self, title, body, status=200, headers=None, meta_extra="", noindex=False):
        self.reply(page(title, body, self.user(), meta_extra=meta_extra, noindex=noindex), status, headers=headers)

    def redirect(self, to, headers=None):
        self.reply(b"", 303, headers={"Location": to, **(headers or {})})

    def not_found(self):
        self.show("Not found", "<p>Not found.</p>", 404)

    def forbidden(self):
        self.show("Forbidden", "<p>Forbidden.</p>", 403)

    def client_ip(self):
        if TRUST_PROXY:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[-1].strip()
        return self.client_address[0]

    def user(self):
        if self._loaded:
            return self._user
        self._loaded, self._user = True, None
        raw = self.headers.get("Cookie")
        if raw:
            try:
                morsel = SimpleCookie(raw).get("sid")
            except Exception:
                morsel = None
            if morsel:
                h = hashlib.sha256(morsel.value.encode()).hexdigest()
                with db() as c:
                    self._user = c.execute(
                        "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
                        "WHERE s.token_hash=? AND s.expires>?", (h, int(time.time()))).fetchone()
        return self._user

    def same_origin(self):
        origin = self.headers.get("Origin")
        return origin is None or urlparse(origin).netloc == self.headers.get("Host", "")

    def do_GET(self):
        self._loaded = False
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        if p == "/":
            return self.index(q)
        if p in ("/upload", "/share"):
            return self.upload_form()
        if p == "/login":
            return self.auth_form("login")
        if p == "/register":
            return self.auth_form("register")
        if p == "/history":
            return self.history()
        if p == "/terms":
            return self.terms()
        if p == "/privacy":
            return self.privacy()
        if p == "/takedown":
            return self.takedown_form()
        if p == "/account":
            return self.account('<p class="note">Password changed.</p>' if "changed" in q else "")
        if p == "/mine":
            return self.mine()
        if p == "/sitemap.xml":
            return self.sitemap()
        if p == "/robots.txt":
            return self.reply(ROBOTS, ctype="text/plain; charset=utf-8")
        if p == "/favicon.svg":
            return self.reply(FAVICON, ctype="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})
        if p == "/admin":
            return self.admin()
        if p.startswith("/t/") and p[3:].isdigit():
            return self.torrent_detail(int(p[3:]))
        if p.startswith("/download/") and p[10:].isdigit():
            return self.torrent_download(int(p[10:]))
        if p.startswith("/f/"):
            rest = p[3:]
            if rest.endswith("/download") and rest[:-9].isdigit():
                return self.file_download(int(rest[:-9]))
            fid_str = rest.split("-", 1)[0]
            if fid_str.isdigit():
                return self.file_detail(int(fid_str))
        if p.startswith("/p/"):
            rest = p[3:]
            if rest.endswith("/download"):
                return self.private_download(rest[:-9])
            return self.private_detail(rest)
        self.not_found()

    def do_POST(self):
        self._loaded = False
        p = urlparse(self.path).path
        if not self.same_origin():
            return self.forbidden()
        n = int(self.headers.get("Content-Length") or 0)
        max_body = max(MAX_TORRENT_UPLOAD, MAX_DIRECT_FILE) + 2_000_000
        if n > max_body:
            return self.show("Too large", "<p>Upload too large.</p>", 413)
        body = self.rfile.read(n)
        if p in ("/upload", "/share"):
            return self.upload(body)
        if p in ("/login", "/register"):
            return self.auth(p[1:], form_fields(body))
        if p == "/logout":
            return self.logout()
        if p == "/history/clear":
            return self.history_clear(body)
        if p == "/takedown":
            return self.takedown(body)
        if p == "/account/password":
            return self.account_password(body)
        if p == "/account/delete":
            return self.account_delete(body)
        if p.startswith("/admin/"):
            return self.admin_action(p)
        if p.startswith("/report/t/") and p[10:].isdigit():
            with db() as c:
                c.execute("UPDATE torrents SET reports=reports+1 WHERE id=?", (int(p[10:]),))
            return self.show("Reported", "<p>Thanks, we'll review it. <a href='/'>Back</a></p>")
        if p.startswith("/report/f/") and p[10:].isdigit():
            with db() as c:
                c.execute("UPDATE shared_files SET reports=reports+1 WHERE id=?", (int(p[10:]),))
            return self.show("Reported", "<p>Thanks, we'll review it. <a href='/'>Back</a></p>")
        if p.startswith("/report/") and p[8:].isdigit():
            with db() as c:
                c.execute("UPDATE torrents SET reports=reports+1 WHERE id=?", (int(p[8:]),))
            return self.show("Reported", "<p>Thanks, we'll review it. <a href='/'>Back</a></p>")
        if p.startswith("/delete/f/") and p[10:].isdigit():
            return self.delete_file(int(p[10:]))
        if p.startswith("/delete/") and p[8:].isdigit():
            return self.delete_torrent(int(p[8:]))
        self.not_found()

    # --- auth ---
    def auth_form(self, mode, msg=""):
        is_reg = mode == "register"
        hint = '<p class="muted">3-32 letters, digits, _ or -. Password: 8+ characters.</p>' if is_reg else ""
        body = f"""<h2>{"Create account" if is_reg else "Log in"}</h2>{msg}{hint}
<form method="post" action="/{mode}">
<p>Username<br><input name="username" required maxlength="32" autocomplete="username"></p>
<p>Password<br><input type="password" name="password" required minlength="{8 if is_reg else 1}"
 autocomplete="{"new-password" if is_reg else "current-password"}"></p>
<button>{"Register" if is_reg else "Log in"}</button></form>"""
        self.show("Register" if is_reg else "Log in", body)

    def auth(self, mode, f):
        name, pw = f.get("username", "").strip(), f.get("password", "")
        ip = self.client_ip()
        if not rate_ok(f"{mode}:{ip}", 10 if mode == "login" else 5, 600 if mode == "login" else 3600):
            return self.show("Slow down", '<p class="note">Too many attempts. Try again later.</p>', 429)
        if mode == "register":
            if not USERNAME_RE.match(name):
                return self.auth_form(mode, '<p class="note">Invalid username.</p>')
            if len(pw) < 8 or len(pw) > 200:
                return self.auth_form(mode, '<p class="note">Password must be 8-200 characters.</p>')
            try:
                with db() as c:
                    uid = c.execute("INSERT INTO users(username,pw_hash,created) VALUES(?,?,?)",
                                    (name, hash_password(pw), int(time.time()))).lastrowid
            except sqlite3.IntegrityError:
                return self.auth_form(mode, '<p class="note">That username is taken.</p>')
        else:
            with db() as c:
                r = c.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
            ok = check_password(pw[:200], r["pw_hash"] if r else _DUMMY_HASH)
            if not (r and ok):
                return self.auth_form(mode, '<p class="note">Wrong username or password.</p>')
            uid = r["id"]
        tok = start_session(uid)
        self.redirect("/", {"Set-Cookie": cookie_header(tok, SESSION_TTL)})

    def logout(self):
        raw = self.headers.get("Cookie")
        try:
            morsel = SimpleCookie(raw).get("sid") if raw else None
        except Exception:
            morsel = None
        if morsel:
            with db() as c:
                c.execute("DELETE FROM sessions WHERE token_hash=?",
                          (hashlib.sha256(morsel.value.encode()).hexdigest(),))
        self.redirect("/", {"Set-Cookie": cookie_header("", 0)})

    # --- sitemap & search ---
    def sitemap(self):
        now = int(time.time())
        host = self.headers.get("Host", "localhost")
        scheme = "https" if SECURE_COOKIES else "http"
        base_url = f"{scheme}://{host}"
        with db() as c:
            torrents = c.execute(f"SELECT id, created FROM torrents WHERE {VISIBLE_TORRENT} ORDER BY id DESC LIMIT 5000").fetchall()
            files = c.execute(
                f"SELECT id, name, created FROM shared_files WHERE visibility='public' AND approved=1 "
                f"AND COALESCE(reports,0)<{HIDE_AFTER_REPORTS} AND (expires IS NULL OR expires>?) "
                "ORDER BY id DESC LIMIT 5000", (now,)).fetchall()
        urls = [f"<url><loc>{base_url}/</loc></url>"]
        for r in torrents:
            urls.append(f"<url><loc>{base_url}/t/{r['id']}</loc><lastmod>{time.strftime('%Y-%m-%d', time.gmtime(r['created'] or now))}</lastmod></url>")
        for r in files:
            urls.append(f"<url><loc>{base_url}/f/{r['id']}-{slugify(r['name'])}</loc><lastmod>{time.strftime('%Y-%m-%d', time.gmtime(r['created'] or now))}</lastmod></url>")
        xml = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + "\n".join(urls) + "\n</urlset>"
        self.reply(xml, ctype="application/xml; charset=utf-8")

    def index(self, q):
        purge_expired_shares()
        now = int(time.time())
        term = (q.get("q", [""])[0]).strip()[:100]
        cat = q.get("cat", [""])[0]
        kind = q.get("type", ["all"])[0]
        if kind not in ("all", "torrents", "files"):
            kind = "all"
        sort = q.get("sort", ["new"])[0]
        page_n = max(1, int(q["page"][0])) if q.get("page", [""])[0].isdigit() else 1

        words = term.split()
        t_where, t_args = [VISIBLE_TORRENT], []
        f_where, f_args = [
            "visibility='public'",
            "approved=1",
            f"COALESCE(reports,0)<{HIDE_AFTER_REPORTS}",
            "(expires IS NULL OR expires>?)",
        ], [now]
        for w in words:
            esc = "%" + w.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            t_where.append("(name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')")
            t_args.extend([esc, esc])
            f_where.append("(name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')")
            f_args.extend([esc, esc])
        if cat in CATEGORIES:
            t_where.append("category=?")
            t_args.append(cat)
            f_where.append("category=?")
            f_args.append(cat)

        combined = []
        if kind in ("all", "torrents"):
            t_order = "COALESCE(seeders,-1) DESC, created DESC" if sort == "seeds" else "created DESC"
            with db() as c:
                for r in c.execute(f"SELECT * FROM torrents WHERE {' AND '.join(t_where)} ORDER BY {t_order} LIMIT 200", t_args):
                    combined.append((r["created"] or 0, r["seeders"] or -1, "t", r))
        if kind in ("all", "files"):
            with db() as c:
                for r in c.execute(f"SELECT * FROM shared_files WHERE {' AND '.join(f_where)} ORDER BY created DESC LIMIT 200", f_args):
                    combined.append((r["created"] or 0, -1, "f", r))

        if sort == "seeds":
            combined.sort(key=lambda x: (x[1], x[0]), reverse=True)
        else:
            combined.sort(key=lambda x: x[0], reverse=True)

        offset = (page_n - 1) * PAGE_SIZE
        slice_rows = combined[offset:offset + PAGE_SIZE]
        more = len(combined) > offset + PAGE_SIZE

        user = self.user()
        if user and term and page_n == 1:
            with db() as c:
                c.execute("DELETE FROM search_history WHERE user_id=? AND term=? COLLATE NOCASE", (user["id"], term))
                c.execute("INSERT INTO search_history(user_id,term,created) VALUES(?,?,?)",
                          (user["id"], term, now))

        sopts = "".join(f'<option value="{v}"{" selected" if v == sort else ""}>{l}</option>'
                        for v, l in (("new", "Newest"), ("seeds", "Most seeders")))
        kopts = "".join(f'<option value="{v}"{" selected" if v == kind else ""}>{l}</option>'
                        for v, l in (("all", "All shares"), ("files", "Direct files"), ("torrents", "Torrents")))
        all_on = "" if cat in CATEGORIES else " on"
        chips = f'<a class="chip{all_on}" href="/">All</a>' + "".join(
            f'<a class="chip{" on" if c_ == cat else ""}" href="/?cat={quote(c_)}&type={quote(kind)}">{e(c_)}</a>' for c_ in CATEGORIES)
        hidden_cat = f'<input type="hidden" name="cat" value="{e(cat)}">' if cat in CATEGORIES else ""
        hero = not term and cat not in CATEGORIES and kind == "all" and page_n == 1 and sort == "new"
        search = (f'<form class="search" method="get"><input name="q" value="{e(term)}" '
                  f'placeholder="Search files, torrents, datasets..." aria-label="Search">{hidden_cat}'
                  f'<select name="type" aria-label="Type">{kopts}</select>'
                  f'<select name="sort" aria-label="Sort">{sopts}</select><button>Search</button></form>')
        if user:
            with db() as c:
                terms = c.execute("SELECT term FROM search_history WHERE user_id=? ORDER BY created DESC LIMIT 8",
                                  (user["id"],)).fetchall()
            if terms:
                links = "".join(f'<a class="chip" href="/?q={quote(t["term"])}">{e(t["term"])}</a>' for t in terms)
                search += f'<div class="recent"><span class="muted">Recent:</span>{links}<a href="/history">All history</a></div>'

        items = "".join(torrent_row_html(r) if tag == "t" else file_row_html(r) for _, _, tag, r in slice_rows)
        listing = f'<ul class="list">{items}</ul>' if items else (
            '<div class="empty">Nothing found. Try a different word, or '
            '<a href="/upload">share a torrent or file</a>.</div>')
        base = f"/?q={quote(term)}&cat={quote(cat)}&type={quote(kind)}&sort={quote(sort)}&page="
        prev_link = f'<a href="{base}{page_n - 1}">&larr; Previous</a>' if page_n > 1 else "<span></span>"
        next_link = f'<a href="{base}{page_n + 1}">Next &rarr;</a>' if more else "<span></span>"
        pager = f'<div class="pager">{prev_link}{next_link}</div>'

        if hero:
            with db() as c:
                t_cnt, t_dl = c.execute(f"SELECT COUNT(*), COALESCE(SUM(downloads),0) FROM torrents WHERE {VISIBLE_TORRENT}").fetchone()
                f_cnt, f_dl = c.execute(
                    f"SELECT COUNT(*), COALESCE(SUM(downloads),0) FROM shared_files WHERE visibility='public' "
                    f"AND approved=1 AND COALESCE(reports,0)<{HIDE_AFTER_REPORTS} AND (expires IS NULL OR expires>?)",
                    (now,)).fetchone()
                top = c.execute(f"SELECT * FROM torrents WHERE seeders>0 AND {VISIBLE_TORRENT} ORDER BY seeders DESC LIMIT 5").fetchall()
            top_html = ('<h3>Most seeded</h3><ul class="list">' + "".join(torrent_row_html(r) for r in top) + "</ul>") if top else ""
            body = (f'<section class="hero">{logo(72)}<h2>Share torrents &amp; direct files</h2>'
                    f'<p class="muted">{t_cnt} torrents &middot; {f_cnt} public files &middot; {t_dl + f_dl} downloads</p>'
                    f'{search}<div class="chips">{chips}</div></section>{top_html}<h3>Latest public shares</h3>{listing}{pager}')
        else:
            body = f'{search}<div class="chips">{chips}</div>{listing}{pager}'
        self.show("Search", body)

    # --- upload (torrents & direct files) ---
    def upload_form(self, msg=""):
        if not self.user():
            return self.redirect("/login")
        opts = "".join(f"<option>{e(c)}</option>" for c in CATEGORIES)
        exp_opts = "".join(
            f'<option value="{v}"{" selected" if int(v) == DEFAULT_EXPIRY_DAYS else ""}>{e(lbl)}</option>'
            for v, lbl in EXPIRY_CHOICES)
        body = f"""<h2>Share a torrent or direct file</h2>{msg}
<p class="note">Share anything: <code>.torrent</code> metadata or any direct file (up to {MAX_DIRECT_FILE // (1024*1024)} MB).
Public shares can be searched and indexed by Google; private links are unlisted and excluded from search.</p>
<form method="post" action="/upload" enctype="multipart/form-data">
<p>Share type<br>
<select name="mode" id="mode" onchange="toggleMode()">
  <option value="direct">Direct file (send any file)</option>
  <option value="torrent">Torrent (.torrent metadata)</option>
</select></p>
<p>File<br><input type="file" name="file" required></p>
<div class="row2">
  <p>Category<br><select name="category">{opts}</select></p>
  <p id="vis-wrap">Visibility<br>
    <select name="visibility">
      <option value="public">Public (searchable &amp; indexable)</option>
      <option value="private">Private link (unlisted, not indexed)</option>
    </select>
  </p>
  <p id="exp-wrap">Expiry<br><select name="expiry_days">{exp_opts}</select></p>
</div>
<p id="rec-wrap">Intended recipient (optional, e.g. name/email/note)<br><input name="recipient" maxlength="160"></p>
<p>Description<br><textarea name="description" rows="4" maxlength="2000"></textarea></p>
<p><label><input type="checkbox" name="rights" required> I have the right to share this content and I accept the <a href="/terms">Terms</a>.</label></p>
<button>Upload &amp; share</button></form>
<script>
function toggleMode(){{
  var isT = document.getElementById('mode').value === 'torrent';
  for(var id of ['vis-wrap','exp-wrap','rec-wrap']){{
    var el = document.getElementById(id);
    if(el) el.style.display = isT ? 'none' : '';
  }}
}}
toggleMode();
</script>"""
        self.show("Share", body)

    def upload(self, body):
        user = self.user()
        if not user:
            return self.redirect("/login")
        if not rate_ok(f"upload:{user['id']}", 30, 3600):
            return self.upload_form('<p class="note">Upload limit reached (30 per hour).</p>')
        try:
            fields, files = parse_multipart(self.headers.get("Content-Type", ""), body)
            if "file" not in files:
                raise ValueError("Please choose a file.")
            fn, data = files["file"]
            if not data:
                raise ValueError("File is empty.")
            if "rights" not in fields:
                raise ValueError("You must confirm you have the right to share this content.")
            mode = fields.get("mode", "direct")
            cat = fields.get("category", "Other")
            cat = cat if cat in CATEGORIES else "Other"
            desc = fields.get("description", "")[:2000]
            needs_review = REQUIRE_APPROVAL and bool(ADMIN_USERS) and not is_admin(user)

            if mode == "torrent":
                if len(data) > MAX_TORRENT_UPLOAD:
                    raise ValueError(".torrent file exceeds 5 MB.")
                t = parse_torrent(data)
                try:
                    with db() as c:
                        tid = c.execute(
                            "INSERT INTO torrents(name,infohash,size,category,description,files,trackers,created,user_id,approved)"
                            " VALUES(?,?,?,?,?,?,?,?,?,?)",
                            (t["name"][:300], t["infohash"], t["size"], cat, desc,
                             json.dumps(t["files"]), json.dumps(t["trackers"]), int(time.time()),
                             user["id"], 0 if needs_review else 1)).lastrowid
                except sqlite3.IntegrityError:
                    return self.upload_form('<p class="note">That torrent is already listed.</p>')
                with open(os.path.join(TORRENT_DIR, t["infohash"] + ".torrent"), "wb") as f:
                    f.write(data)
                threading.Thread(target=scrape_all, args=({t["infohash"]},), daemon=True).start()
                return self.redirect(f"/t/{tid}")

            # Direct file share
            if len(data) > MAX_DIRECT_FILE:
                raise ValueError(f"File exceeds {MAX_DIRECT_FILE // (1024*1024)} MB limit.")
            vis = "private" if fields.get("visibility") == "private" else "public"
            recipient = fields.get("recipient", "").strip()[:160]
            exp_days = int(fields.get("expiry_days", str(DEFAULT_EXPIRY_DAYS))) if fields.get("expiry_days", "").isdigit() else DEFAULT_EXPIRY_DAYS
            now = int(time.time())
            expires = (now + exp_days * 86400) if exp_days > 0 else None
            safe_name = os.path.basename(fn or "file").replace("\x00", "").strip()[:240] or "file"
            sha = hashlib.sha256(data).hexdigest()
            stored_name = f"{secrets.token_hex(16)}.bin"
            token = secrets.token_urlsafe(24)
            mime = mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
            with open(os.path.join(SHARE_DIR, stored_name), "wb") as f:
                f.write(data)
            with db() as c:
                fid = c.execute(
                    "INSERT INTO shared_files(token,name,stored_name,mime_type,size,sha256,category,description,"
                    "visibility,recipient,expires,created,user_id,approved)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (token, safe_name, stored_name, mime, len(data), sha, cat, desc,
                     vis, recipient, expires, now, user["id"], 0 if needs_review else 1)).lastrowid
            if vis == "private":
                return self.redirect(f"/p/{token}")
            return self.redirect(f"/f/{fid}-{slugify(safe_name)}")
        except (KeyError, ValueError) as ex:
            return self.upload_form(f'<p class="note">{e(ex)}</p>')

    # --- torrent detail & download ---
    def torrent_detail(self, tid):
        with db() as c:
            r = c.execute("SELECT t.*, u.username FROM torrents t LEFT JOIN users u ON u.id=t.user_id WHERE t.id=?",
                          (tid,)).fetchone()
        if not r:
            return self.not_found()
        user = self.user()
        if not (visible_torrent(r) or can_manage_torrent(user, r)):
            return self.not_found()
        files = json.loads(r["files"])
        status = ""
        if not r["approved"]:
            status = '<p class="note">Pending review. Only you and moderators can see this until approved.</p>'
        elif not visible_torrent(r):
            status = '<p class="note">Hidden after reports.</p>'
        flist = "".join(f"<tr><td>{e(n)}</td><td>{human(s)}</td></tr>" for n, s in files)
        checked = (time.strftime("checked %Y-%m-%d %H:%M UTC", time.gmtime(r["scraped"]))
                   if r["scraped"] else "not checked yet")
        delete = (f'<form method="post" action="/delete/{tid}" onsubmit="return confirm(\'Delete this torrent?\')">'
                  f'<button>Delete</button></form>') if can_manage_torrent(user, r) else ""
        meta_extra = f'<meta name="description" content="{e((r["description"] or r["name"])[:160])}">'
        body = f"""{status}<h2>{e(r["name"])}</h2>
<p class="muted"><span class="badge">Torrent</span>{e(r["category"])} &middot; {human(r["size"])} &middot; {r["downloads"]} downloads
&middot; uploaded by {e(r["username"] or "unknown")}</p>
<p>Seeders: <b>{count(r["seeders"])}</b> &middot; Leechers: <b>{count(r["leechers"])}</b> <span class="muted">({checked})</span></p>
<p><a href="/download/{tid}"><button>Download .torrent</button></a>
<a href="{e(magnet(r))}"><button>Magnet link</button></a></p>
<p>Info hash: <code>{e(r["infohash"])}</code></p><p>{e(r["description"] or "").replace(chr(10), "<br>")}</p>
<h3>Files ({len(files)})</h3><table>{flist}</table>
<form method="post" action="/report/t/{tid}"><button>Report</button></form>{delete}"""
        self.show(r["name"], body, meta_extra=meta_extra, noindex=not visible_torrent(r))

    def torrent_download(self, tid):
        user = self.user()
        with db() as c:
            r = c.execute("SELECT * FROM torrents WHERE id=?", (tid,)).fetchone()
            if not r or not (visible_torrent(r) or can_manage_torrent(user, r)):
                return self.not_found()
            c.execute("UPDATE torrents SET downloads=downloads+1 WHERE id=?", (tid,))
            if user:
                c.execute("DELETE FROM download_history WHERE user_id=? AND torrent_id=?", (user["id"], tid))
                c.execute("INSERT INTO download_history(user_id,torrent_id,created) VALUES(?,?,?)",
                          (user["id"], tid, int(time.time())))
        try:
            with open(os.path.join(TORRENT_DIR, r["infohash"] + ".torrent"), "rb") as f:
                data = f.read()
        except OSError:
            return self.not_found()
        safe = "".join(ch for ch in r["name"] if ch.isalnum() or ch in " ._-")[:80] or "download"
        self.reply(data, ctype="application/x-bittorrent",
                   headers={"Content-Disposition": f'attachment; filename="{safe}.torrent"'})

    def delete_torrent(self, tid):
        user = self.user()
        if not user:
            return self.redirect("/login")
        with db() as c:
            r = c.execute("SELECT infohash, user_id FROM torrents WHERE id=?", (tid,)).fetchone()
            if not r:
                return self.not_found()
            if not can_manage_torrent(user, r):
                return self.forbidden()
            c.execute("DELETE FROM torrents WHERE id=?", (tid,))
        try:
            os.remove(os.path.join(TORRENT_DIR, r["infohash"] + ".torrent"))
        except OSError:
            pass
        self.redirect("/")

    # --- direct file detail, private link & download ---
    def _render_file_page(self, r, dl_url, is_private):
        user = self.user()
        status = ""
        if is_expired(r):
            status = '<p class="note">This file link has expired.</p>'
        elif not r["approved"]:
            status = '<p class="note">Pending review. Only you and moderators can access this file until approved.</p>'
        elif (r["reports"] or 0) >= HIDE_AFTER_REPORTS:
            status = '<p class="note">Hidden after reports.</p>'
        rec_html = f"<p class=\"muted\">Intended for: {e(r['recipient'])}</p>" if r["recipient"] else ""
        link_box = ""
        if is_private:
            host = self.headers.get("Host", "localhost")
            scheme = "https" if SECURE_COOKIES else "http"
            full_link = f"{scheme}://{host}/p/{r['token']}"
            link_box = f'<p class="note">Private link (not indexed): <code>{e(full_link)}</code></p>'
        delete = (f'<form method="post" action="/delete/f/{r["id"]}" onsubmit="return confirm(\'Delete this file?\')">'
                  f'<button>Delete</button></form>') if can_manage_file(user, r) else ""
        desc_text = (r["description"] or r["name"])[:160]
        ld = json.dumps({
            "@context": "https://schema.org",
            "@type": "Dataset" if r["category"] == "Archives/Datasets" else "CreativeWork",
            "name": r["name"],
            "description": desc_text,
            "encodingFormat": r["mime_type"],
        })
        meta_extra = (f'<meta name="description" content="{e(desc_text)}">'
                      f'<meta property="og:title" content="{e(r["name"])}">'
                      f'<meta property="og:description" content="{e(desc_text)}">'
                      f'<script type="application/ld+json">{ld}</script>')
        can_dl = (not is_expired(r)) and (bool(r["approved"]) or can_manage_file(user, r))
        dl_btn = f'<a href="{e(dl_url)}"><button>Download file</button></a>' if can_dl else ""
        body = f"""{status}{link_box}<h2>{e(r["name"])}</h2>
<p class="muted"><span class="badge file">Direct File</span>{e(r["category"])} &middot; {human(r["size"])}
&middot; {r["downloads"]} downloads &middot; {expiry_label(r["expires"])}</p>
{rec_html}<p>Type: <code>{e(r["mime_type"])}</code> &middot; SHA-256: <code>{e(r["sha256"])}</code></p>
<p>{e(r["description"] or "").replace(chr(10), "<br>")}</p>
<p>{dl_btn}</p>
<form method="post" action="/report/f/{r["id"]}"><button>Report</button></form>{delete}"""
        headers = {"X-Robots-Tag": "noindex, nofollow"} if is_private else None
        self.show(r["name"], body, headers=headers, meta_extra=meta_extra, noindex=is_private or not visible_file(r))

    def file_detail(self, fid):
        with db() as c:
            r = c.execute("SELECT * FROM shared_files WHERE id=?", (fid,)).fetchone()
        if not r or r["visibility"] != "public":
            return self.not_found()
        user = self.user()
        if not (visible_file(r) or can_manage_file(user, r)):
            return self.not_found()
        self._render_file_page(r, f"/f/{fid}/download", is_private=False)

    def private_detail(self, token):
        with db() as c:
            r = c.execute("SELECT * FROM shared_files WHERE token=?", (token,)).fetchone()
        if not r:
            return self.not_found()
        self._render_file_page(r, f"/p/{token}/download", is_private=True)

    def _send_file_bytes(self, r):
        if is_expired(r):
            return self.show("Expired", "<p>This shared file has expired.</p>", 410,
                             headers={"X-Robots-Tag": "noindex, nofollow"})
        path = os.path.join(SHARE_DIR, r["stored_name"])
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return self.not_found()
        with db() as c:
            c.execute("UPDATE shared_files SET downloads=downloads+1 WHERE id=?", (r["id"],))
        safe = "".join(ch for ch in r["name"] if ch.isalnum() or ch in " ._-")[:120] or "download"
        hdrs = {"Content-Disposition": f'attachment; filename="{safe}"'}
        if r["visibility"] == "private":
            hdrs["X-Robots-Tag"] = "noindex, nofollow"
        self.reply(data, ctype=r["mime_type"] or "application/octet-stream", headers=hdrs)

    def file_download(self, fid):
        user = self.user()
        with db() as c:
            r = c.execute("SELECT * FROM shared_files WHERE id=?", (fid,)).fetchone()
        if not r or r["visibility"] != "public":
            return self.not_found()
        if not (visible_file(r) or can_manage_file(user, r)):
            return self.not_found()
        self._send_file_bytes(r)

    def private_download(self, token):
        user = self.user()
        with db() as c:
            r = c.execute("SELECT * FROM shared_files WHERE token=?", (token,)).fetchone()
        if not r:
            return self.not_found()
        if (r["reports"] or 0) >= HIDE_AFTER_REPORTS and not can_manage_file(user, r):
            return self.not_found()
        if not r["approved"] and not can_manage_file(user, r):
            return self.forbidden()
        self._send_file_bytes(r)

    def delete_file(self, fid):
        user = self.user()
        if not user:
            return self.redirect("/login")
        with db() as c:
            r = c.execute("SELECT stored_name, user_id FROM shared_files WHERE id=?", (fid,)).fetchone()
            if not r:
                return self.not_found()
            if not can_manage_file(user, r):
                return self.forbidden()
            c.execute("DELETE FROM shared_files WHERE id=?", (fid,))
        try:
            os.remove(os.path.join(SHARE_DIR, r["stored_name"]))
        except OSError:
            pass
        self.redirect("/mine")

    # --- history ---
    def history(self):
        user = self.user()
        if not user:
            return self.redirect("/login")
        with db() as c:
            searches = c.execute("SELECT term, created FROM search_history WHERE user_id=? ORDER BY created DESC LIMIT 50",
                                 (user["id"],)).fetchall()
            downloads = c.execute("SELECT t.id, t.name, t.category, t.size, h.created FROM download_history h "
                                  "JOIN torrents t ON t.id=h.torrent_id WHERE h.user_id=? ORDER BY h.created DESC LIMIT 50",
                                  (user["id"],)).fetchall()
        s_items = "".join(
            f'<li class="item"><div class="main"><a class="title" href="/?q={quote(r["term"])}">{e(r["term"])}</a>'
            f'<div class="meta">{ago(r["created"])}</div></div></li>' for r in searches)
        d_items = "".join(
            f'<li class="item"><div class="main"><a class="title" href="/t/{r["id"]}">{e(r["name"])}</a>'
            f'<div class="meta"><span class="badge">{e(r["category"])}</span>{human(r["size"])} &middot; '
            f'{ago(r["created"])}</div></div><a class="btn small" href="/download/{r["id"]}">Download again</a></li>'
            for r in downloads)
        s_html = f'<ul class="list">{s_items}</ul>' if s_items else '<div class="empty">No searches yet.</div>'
        d_html = f'<ul class="list">{d_items}</ul>' if d_items else '<div class="empty">No downloads yet.</div>'
        clear = lambda what, label: (f'<form method="post" action="/history/clear">'
                                     f'<input type="hidden" name="what" value="{what}"><button>{label}</button></form>')
        body = (f'<h2>Your history</h2><p class="muted">Only you can see this.</p>'
                f'<h3>Recent searches</h3>{clear("searches", "Clear searches")}{s_html}'
                f'<h3>Downloads</h3>{clear("downloads", "Clear downloads")}{d_html}')
        self.show("History", body)

    def history_clear(self, body):
        user = self.user()
        if not user:
            return self.redirect("/login")
        what = form_fields(body).get("what")
        with db() as c:
            if what in ("searches", "all"):
                c.execute("DELETE FROM search_history WHERE user_id=?", (user["id"],))
            if what in ("downloads", "all"):
                c.execute("DELETE FROM download_history WHERE user_id=?", (user["id"],))
        self.redirect("/history")

    # --- legal pages ---
    def terms(self):
        law = (f"<h3>8. Governing law</h3><p>These terms are governed by the laws of {e(LEGAL_JURISDICTION)}.</p>"
               if LEGAL_JURISDICTION else "")
        body = f"""<div class="legal"><h2>Terms of use</h2><p class="muted">Last updated 2026-12-21</p>
<h3>1. What SeedShelf is</h3>
<p>SeedShelf provides a torrent metadata index and direct file sharing (public listings and private links).
Files may expire automatically and are subject to size limits and moderation.</p>
<h3>2. Your account</h3>
<p>Keep your password secret and remember you are responsible for uploads from your account.</p>
<h3>3. What you may share</h3>
<p>Only share content you own, have permission to distribute, is public domain, or is open-licensed. No malware,
CSAM, doxxing, copyright infringement, or illegal files.</p>
<h3>4. Moderation</h3>
<p>Uploads may require review before appearing. Reported or infringing items can be hidden or deleted.</p>
<h3>5. Copyright complaints</h3>
<p>Submit notices on the <a href="/takedown">takedown page</a>.</p>
<h3>6. Use at your own risk</h3>
<p>Scan downloaded files before opening them. Provided "as is" without warranties.</p>
<h3>7. Contact</h3><p>Questions: {contact_html()}.</p>{law}</div>"""
        self.show("Terms of use", body)

    def privacy(self):
        body = f"""<div class="legal"><h2>Privacy policy</h2><p class="muted">Last updated 2026-12-21</p>
<p>We store account credentials (salted scrypt hashes), session cookies, optional search/download history,
torrent metadata, and direct shared files (including expiry and optional recipient notes). Private links are sent
with <code>noindex, nofollow</code> and omitted from sitemaps. Contact: {contact_html()}.</p></div>"""
        self.show("Privacy policy", body)

    def takedown_form(self, msg=""):
        body = f"""<div class="legal"><h2>Copyright takedown request</h2>{msg}
<form method="post" action="/takedown">
<p>Link, info hash, or SHA-256<br><input name="reference" required maxlength="300"></p>
<p>Your name<br><input name="name" required maxlength="100"></p>
<p>Your email<br><input type="email" name="email" required maxlength="200"></p>
<p>Statement<br><textarea name="statement" rows="5" required maxlength="3000"></textarea></p>
<p><label><input type="checkbox" name="good_faith" required> Good-faith belief statement.</label></p>
<p><label><input type="checkbox" name="accurate" required> Accuracy and authority statement.</label></p>
<button>Submit notice</button></form></div>"""
        self.show("Copyright takedown", body)

    def takedown(self, body):
        if not rate_ok(f"takedown:{self.client_ip()}", 5, 3600):
            return self.show("Slow down", '<p class="note">Too many notices. Try again later.</p>', 429)
        f = form_fields(body)
        ref = f.get("reference", "").strip()[:300]
        name = f.get("name", "").strip()[:100]
        email = f.get("email", "").strip()[:200]
        stmt = f.get("statement", "").strip()[:3000]
        if not (ref and name and stmt and "@" in email and f.get("good_faith") and f.get("accurate")):
            return self.takedown_form('<p class="note">Please fill in every field and tick both statements.</p>')
        tid = fid = None
        with db() as c:
            mt = re.search(r"/t/(\d+)", ref)
            mf = re.search(r"/f/(\d+)", ref)
            mh = re.search(r"\b[0-9a-fA-F]{40}\b", ref)
            ms = re.search(r"\b[0-9a-fA-F]{64}\b", ref)
            if mt:
                row = c.execute("SELECT id FROM torrents WHERE id=?", (int(mt.group(1)),)).fetchone()
                tid = row["id"] if row else None
            elif mf:
                row = c.execute("SELECT id FROM shared_files WHERE id=?", (int(mf.group(1)),)).fetchone()
                fid = row["id"] if row else None
            elif ms:
                row = c.execute("SELECT id FROM shared_files WHERE sha256=?", (ms.group(0).lower(),)).fetchone()
                fid = row["id"] if row else None
            elif mh:
                row = c.execute("SELECT id FROM torrents WHERE infohash=?", (mh.group(0).lower(),)).fetchone()
                tid = row["id"] if row else None
            if tid:
                c.execute("UPDATE torrents SET approved=0 WHERE id=?", (tid,))
            if fid:
                c.execute("UPDATE shared_files SET approved=0 WHERE id=?", (fid,))
            c.execute("INSERT INTO takedowns(torrent_id,file_id,reference,name,email,statement,created,status) "
                      "VALUES(?,?,?,?,?,?,?,'open')", (tid, fid, ref, name, email, stmt, int(time.time())))
        self.show("Notice received", "<h2>Notice received</h2><p>Thank you. Matching items have been hidden pending review.</p>")

    # --- account & mine ---
    def account(self, msg=""):
        user = self.user()
        if not user:
            return self.redirect("/login")
        body = f"""<h2>Your account</h2><p class="muted">Signed in as {e(user["username"])}</p>{msg}
<h3>Change password</h3>
<form method="post" action="/account/password">
<p>Current password<br><input type="password" name="current" required autocomplete="current-password"></p>
<p>New password (8+ characters)<br><input type="password" name="new" required minlength="8" autocomplete="new-password"></p>
<p>Repeat new password<br><input type="password" name="repeat" required minlength="8" autocomplete="new-password"></p>
<button>Change password</button></form>
<h3>Delete account</h3>
<form method="post" action="/account/delete">
<p>Confirm with your password<br><input type="password" name="password" required autocomplete="current-password"></p>
<button>Delete my account</button></form>"""
        self.show("Account", body)

    def account_password(self, body):
        user = self.user()
        if not user:
            return self.redirect("/login")
        if not rate_ok(f"pw:{user['id']}", 5, 600):
            return self.account('<p class="note">Too many attempts. Try again later.</p>')
        f = form_fields(body)
        new = f.get("new", "")
        if not check_password(f.get("current", "")[:200], user["pw_hash"]):
            return self.account('<p class="note">Current password is wrong.</p>')
        if not 8 <= len(new) <= 200:
            return self.account('<p class="note">New password must be 8-200 characters.</p>')
        if new != f.get("repeat", ""):
            return self.account('<p class="note">The new passwords do not match.</p>')
        with db() as c:
            c.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(new), user["id"]))
            c.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
        tok = start_session(user["id"])
        self.redirect("/account?changed=1", {"Set-Cookie": cookie_header(tok, SESSION_TTL)})

    def account_delete(self, body):
        user = self.user()
        if not user:
            return self.redirect("/login")
        if not rate_ok(f"pw:{user['id']}", 5, 600):
            return self.account('<p class="note">Too many attempts. Try again later.</p>')
        if not check_password(form_fields(body).get("password", "")[:200], user["pw_hash"]):
            return self.account('<p class="note">Wrong password.</p>')
        uid = user["id"]
        with db() as c:
            for sql in ("DELETE FROM sessions WHERE user_id=?", "DELETE FROM search_history WHERE user_id=?",
                        "DELETE FROM download_history WHERE user_id=?", "DELETE FROM users WHERE id=?",
                        "UPDATE torrents SET user_id=NULL WHERE user_id=?",
                        "UPDATE shared_files SET user_id=NULL WHERE user_id=?"):
                c.execute(sql, (uid,))
        self.redirect("/", {"Set-Cookie": cookie_header("", 0)})

    def mine(self):
        user = self.user()
        if not user:
            return self.redirect("/login")
        purge_expired_shares()
        with db() as c:
            t_rows = c.execute("SELECT * FROM torrents WHERE user_id=? ORDER BY created DESC LIMIT 100", (user["id"],)).fetchall()
            f_rows = c.execute("SELECT * FROM shared_files WHERE user_id=? ORDER BY created DESC LIMIT 100", (user["id"],)).fetchall()
        items = []
        for r in t_rows:
            label = "Live" if visible_torrent(r) else ("Pending" if not r["approved"] else "Hidden")
            items.append(f'<li class="item"><div class="main"><a class="title" href="/t/{r["id"]}">{e(r["name"])}</a>'
                         f'<div class="meta"><span class="badge">Torrent</span><span class="badge">{label}</span>{human(r["size"])}</div></div></li>')
        for r in f_rows:
            href = f"/p/{r['token']}" if r["visibility"] == "private" else f"/f/{r['id']}-{slugify(r['name'])}"
            vbadge = '<span class="badge priv">Private</span>' if r["visibility"] == "private" else '<span class="badge file">Public</span>'
            label = "Pending" if not r["approved"] else ("Expired" if is_expired(r) else "Active")
            items.append(f'<li class="item"><div class="main"><a class="title" href="{href}">{e(r["name"])}</a>'
                         f'<div class="meta">{vbadge}<span class="badge">{label}</span>{human(r["size"])} &middot; {expiry_label(r["expires"])}</div></div></li>')
        listing = f'<ul class="list">{"".join(items)}</ul>' if items else (
            '<div class="empty">Nothing shared yet. <a href="/upload">Share now</a>.</div>')
        self.show("My uploads", f"<h2>My uploads</h2>{listing}")

    # --- moderation ---
    def admin(self):
        if not is_admin(self.user()):
            return self.forbidden()
        with db() as c:
            p_torrents = c.execute("SELECT t.*, u.username FROM torrents t LEFT JOIN users u ON u.id=t.user_id WHERE t.approved=0 ORDER BY t.created").fetchall()
            p_files = c.execute("SELECT f.*, u.username FROM shared_files f LEFT JOIN users u ON u.id=f.user_id WHERE f.approved=0 ORDER BY f.created").fetchall()
            r_torrents = c.execute("SELECT * FROM torrents WHERE reports>0 ORDER BY reports DESC LIMIT 100").fetchall()
            r_files = c.execute("SELECT * FROM shared_files WHERE reports>0 ORDER BY reports DESC LIMIT 100").fetchall()
            notices = c.execute("SELECT * FROM takedowns ORDER BY (status='open') DESC, created DESC LIMIT 50").fetchall()

        def form(path, label):
            return f'<form method="post" action="{path}"><button>{label}</button></form>'

        def item(title, meta, buttons):
            return f'<li class="item"><div class="main">{title}<div class="meta">{meta}</div></div><div class="acts-admin">{buttons}</div></li>'

        def section(heading, items, empty):
            inner = '<ul class="list">' + "".join(items) + "</ul>" if items else f'<div class="empty">{empty}</div>'
            return f"<h3>{heading}</h3>{inner}"

        p_items = []
        for r in p_torrents:
            p_items.append(item(f'<a class="title" href="/t/{r["id"]}">{e(r["name"])}</a>',
                                f'<span class="badge">Torrent</span>{human(r["size"])} &middot; by {e(r["username"] or "unknown")}',
                                form(f"/admin/approve_t/{r['id']}", "Approve") + form(f"/delete/{r['id']}", "Reject")))
        for r in p_files:
            href = f"/p/{r['token']}" if r["visibility"] == "private" else f"/f/{r['id']}"
            p_items.append(item(f'<a class="title" href="{href}">{e(r["name"])}</a>',
                                f'<span class="badge file">{e(r["visibility"])}</span>{human(r["size"])} &middot; by {e(r["username"] or "unknown")}',
                                form(f"/admin/approve_f/{r['id']}", "Approve") + form(f"/delete/f/{r['id']}", "Reject")))

        r_items = []
        for r in r_torrents:
            r_items.append(item(f'<a class="title" href="/t/{r["id"]}">{e(r["name"])}</a>',
                                f'<span class="badge">Torrent</span>{r["reports"]} report(s)',
                                form(f"/admin/dismiss_t/{r['id']}", "Dismiss") + form(f"/delete/{r['id']}", "Delete")))
        for r in r_files:
            href = f"/p/{r['token']}" if r["visibility"] == "private" else f"/f/{r['id']}"
            r_items.append(item(f'<a class="title" href="{href}">{e(r["name"])}</a>',
                                f'<span class="badge file">{e(r["visibility"])}</span>{r["reports"]} report(s)',
                                form(f"/admin/dismiss_f/{r['id']}", "Dismiss") + form(f"/delete/f/{r['id']}", "Delete")))

        n_items = []
        for n in notices:
            btns = ""
            if n["torrent_id"]:
                btns += f'<a class="btn small alt" href="/t/{n["torrent_id"]}">Torrent</a>'
            if n["file_id"]:
                btns += f'<a class="btn small alt" href="/f/{n["file_id"]}">File</a>'
            if n["status"] == "open":
                btns += form(f"/admin/takedown/{n['id']}", "Mark handled")
            n_items.append(item(f'<strong>{e(n["name"])}</strong> &lt;{e(n["email"])}&gt;',
                                f'{ago(n["created"])} &middot; {e(n["status"])} &middot; {e(n["reference"])}<br>{e(n["statement"][:300])}', btns))

        body = ("<h2>Moderation</h2>"
                + section(f"Awaiting approval ({len(p_torrents) + len(p_files)})", p_items, "Nothing waiting.")
                + section("Reported items", r_items, "No reports.")
                + section("Copyright notices", n_items, "No notices."))
        self.show("Moderation", body)

    def admin_action(self, p):
        if not is_admin(self.user()):
            return self.forbidden()
        parts = p.strip("/").split("/")
        if len(parts) != 3 or not parts[2].isdigit():
            return self.not_found()
        action, n = parts[1], int(parts[2])
        sql = {
            "approve_t": "UPDATE torrents SET approved=1 WHERE id=?",
            "approve_f": "UPDATE shared_files SET approved=1 WHERE id=?",
            "dismiss_t": "UPDATE torrents SET reports=0 WHERE id=?",
            "dismiss_f": "UPDATE shared_files SET reports=0 WHERE id=?",
            "takedown": "UPDATE takedowns SET status='handled' WHERE id=?",
        }.get(action)
        if not sql:
            return self.not_found()
        with db() as c:
            c.execute(sql, (n,))
        self.redirect("/admin")

    def log_message(self, *a):
        pass


def backup(dest, keep=14):
    purge_expired_shares()
    os.makedirs(dest, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    tmp_db = os.path.join(dest, f".seedshelf-{stamp}.db")
    s, d = sqlite3.connect(DB_PATH), sqlite3.connect(tmp_db)
    with d:
        s.backup(d)
    s.close()
    d.close()
    out = os.path.join(dest, f"seedshelf-backup-{stamp}.tar.gz")
    with tarfile.open(out, "w:gz") as tar:
        tar.add(tmp_db, arcname="seedshelf.db")
        tar.add(TORRENT_DIR, arcname="torrents")
        tar.add(SHARE_DIR, arcname="shares")
    os.remove(tmp_db)
    old = sorted(f for f in os.listdir(dest) if f.startswith("seedshelf-backup-") and f.endswith(".tar.gz"))
    for f in old[:-keep]:
        os.remove(os.path.join(dest, f))
    return out


if __name__ == "__main__":
    import sys
    init_db()
    purge_expired_shares()
    if len(sys.argv) >= 3 and sys.argv[1] == "backup":
        print("backup written to", backup(sys.argv[2]))
        sys.exit(0)
    host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", 8000))
    if not ADMIN_USERS:
        print("note: ADMIN_USERS is not set, so uploads are published without review and nobody can moderate.")
    if not CONTACT_EMAIL:
        print("note: set CONTACT_EMAIL so your Terms/Privacy pages show a contact address.")
    if host != "127.0.0.1" and not SECURE_COOKIES:
        print("note: set SECURE_COOKIES=1 when the site is served over HTTPS.")
    threading.Thread(target=scraper_loop, daemon=True).start()
    print(f"SeedShelf running on http://{host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
