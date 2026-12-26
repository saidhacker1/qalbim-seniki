# -*- coding: utf-8 -*-
"""
Qalbdan chiqqan she'rlarim — shaxsiy she'riyat sayti
Flask + PostgreSQL, bitta fayl ichida (2004.py)

Ishga tushirish:
    python 2004.py
"""

import os
import io
import csv
import time
import secrets
import traceback
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask, request, redirect, url_for, session, abort,
    render_template, g, flash, Response, jsonify
)
from jinja2 import DictLoader
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

from flask_wtf import CSRFProtect
from flask_wtf.csrf import generate_csrf, CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

import psycopg2
import psycopg2.extras
from psycopg2.pool import SimpleConnectionPool

from dotenv import load_dotenv

load_dotenv()

# =========================================================================
# 1. KONFIGURATSIYA
# =========================================================================

SECRET_KEY = os.environ.get("SECRET_KEY", "")
if not SECRET_KEY:
    # ishlab chiqarishda bu holatga tushmasligi kerak, lekin ishga tushishi uchun
    SECRET_KEY = secrets.token_hex(32)

DATABASE_URL = os.environ.get("DATABASE_URL", "")
if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL topilmadi. .env faylida DATABASE_URL ni to'g'ri ko'rsating."
    )
# Render ba'zan 'postgres://' beradi, psycopg2 esa 'postgresql://' ni kutadi
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

ADMIN_USERNAME_ENV = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_ENV = os.environ.get("ADMIN_PASSWORD", "")

PORT = int(os.environ.get("PORT", 2004))
FLASK_DEBUG = os.environ.get("FLASK_DEBUG", "0").strip() == "1"

TRUSTED_HOSTS = [
    h.strip() for h in os.environ.get("TRUSTED_HOSTS", "").split(",") if h.strip()
]

MAX_POEM_TITLE_LEN = 255
MAX_CATEGORY_LEN = 100
MAX_ANNOUNCEMENT_TITLE_LEN = 255

LOGIN_MAX_ATTEMPTS = 5
LOGIN_LOCKOUT_MINUTES = 15

# =========================================================================
# 2. FLASK ILOVASI
# =========================================================================

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = not FLASK_DEBUG
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=6)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB so'rov hajmi chegarasi

# Render kabi platformalarda proksi orqasida to'g'ri IP / sxema olish uchun
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

csrf = CSRFProtect(app)
app.jinja_env.globals["csrf_token"] = generate_csrf

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["300 per hour"],
    storage_uri="memory://",
)

# Brute-force himoyasi uchun xotiradagi hisoblagich (IP -> {count, locked_until})
_login_attempts = {}


# =========================================================================
# 3. DATABASE: ULANISH POOL VA YORDAMCHI FUNKSIYALAR
# =========================================================================

db_pool = SimpleConnectionPool(1, 10, dsn=DATABASE_URL)


def get_conn():
    return db_pool.getconn()


def put_conn(conn):
    db_pool.putconn(conn)


def run_query(sql, params=None, fetch=None, commit=False):
    """
    fetch: None | 'one' | 'all'
    Har doim parametrlashtirilgan so'rovlar orqali (SQL injection himoyasi).
    """
    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, params or ())
            result = None
            if fetch == "one":
                result = cur.fetchone()
            elif fetch == "all":
                result = cur.fetchall()
            if commit:
                conn.commit()
            return result
    except Exception:
        conn.rollback()
        raise
    finally:
        put_conn(conn)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS categories (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS poems (
    id SERIAL PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL,
    category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_poems_created_at ON poems (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_poems_category ON poems (category_id);

CREATE TABLE IF NOT EXISTS announcements (
    id SERIAL PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    body TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements (is_active);
CREATE INDEX IF NOT EXISTS idx_announcements_created ON announcements (created_at DESC);

CREATE TABLE IF NOT EXISTS request_logs (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(64),
    method VARCHAR(10),
    path VARCHAR(512),
    status_code INTEGER,
    user_agent TEXT,
    referer VARCHAR(512),
    response_time_ms INTEGER,
    error_type VARCHAR(255),
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_logs_created_at ON request_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ip ON request_logs (ip_address);
CREATE INDEX IF NOT EXISTS idx_logs_status ON request_logs (status_code);
CREATE INDEX IF NOT EXISTS idx_logs_path ON request_logs (path);

CREATE TABLE IF NOT EXISTS admin_settings (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT
);
"""


def init_db():
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(SCHEMA_SQL)
            conn.commit()
    finally:
        put_conn(conn)

    # Admin login ma'lumotlarini bir martalik "seed" qilish (faqat mavjud bo'lmasa)
    existing_user = run_query(
        "SELECT value FROM admin_settings WHERE key = %s", ("admin_username",), fetch="one"
    )
    if not existing_user:
        if not ADMIN_PASSWORD_ENV:
            raise RuntimeError(
                "ADMIN_PASSWORD .env faylida ko'rsatilmagan. "
                "Birinchi ishga tushirishdan oldin uni belgilang."
            )
        pwd_hash = generate_password_hash(ADMIN_PASSWORD_ENV)
        conn = get_conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO admin_settings (key, value) VALUES (%s, %s) "
                    "ON CONFLICT (key) DO NOTHING",
                    ("admin_username", ADMIN_USERNAME_ENV),
                )
                cur.execute(
                    "INSERT INTO admin_settings (key, value) VALUES (%s, %s) "
                    "ON CONFLICT (key) DO NOTHING",
                    ("admin_password_hash", pwd_hash),
                )
                conn.commit()
        finally:
            put_conn(conn)


def get_setting(key, default=None):
    row = run_query(
        "SELECT value FROM admin_settings WHERE key = %s", (key,), fetch="one"
    )
    return row["value"] if row else default


def set_setting(key, value):
    run_query(
        "INSERT INTO admin_settings (key, value) VALUES (%s, %s) "
        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        (key, value),
        commit=True,
    )


# =========================================================================
# 4. XAVFSIZLIK: TRUSTED HOST, SECURE HEADERS, LOGIN HIMOYASI
# =========================================================================

@app.before_request
def _check_trusted_host():
    if TRUSTED_HOSTS and not FLASK_DEBUG:
        host = request.host.split(":")[0]
        if host not in TRUSTED_HOSTS and host not in ("localhost", "127.0.0.1"):
            abort(400)


@app.before_request
def _start_timer():
    g._req_start = time.time()
    g._error_type = None


@app.after_request
def _set_secure_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "script-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'"
    )
    if request.is_secure:
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return resp


@app.after_request
def _log_request(resp):
    try:
        elapsed_ms = int((time.time() - getattr(g, "_req_start", time.time())) * 1000)
        ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        if ip and "," in ip:
            ip = ip.split(",")[0].strip()
        run_query(
            "INSERT INTO request_logs "
            "(ip_address, method, path, status_code, user_agent, referer, "
            " response_time_ms, error_type) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (
                ip,
                request.method,
                request.full_path[:500] if request.query_string else request.path[:500],
                resp.status_code,
                request.headers.get("User-Agent", "")[:1000],
                request.headers.get("Referer", "")[:500],
                elapsed_ms,
                getattr(g, "_error_type", None),
            ),
            commit=True,
        )
    except Exception:
        # Log yozish sayt ishlashini buzmasligi kerak
        pass
    return resp


@app.errorhandler(404)
def _handle_404(e):
    g._error_type = "404_not_found"
    return render_template("error.html", code=404, message="Sahifa topilmadi"), 404


@app.errorhandler(500)
def _handle_500(e):
    g._error_type = "500_server_error"
    return render_template("error.html", code=500, message="Server xatoligi yuz berdi"), 500


@app.errorhandler(CSRFError)
def _handle_csrf_error(e):
    g._error_type = "csrf_error"
    return render_template("error.html", code=400, message="Forma muddati tugagan, qayta urinib ko'ring"), 400


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("admin_login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def _client_ip():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    if ip and "," in ip:
        ip = ip.split(",")[0].strip()
    return ip or "unknown"


def _is_locked_out(ip):
    entry = _login_attempts.get(ip)
    if not entry:
        return False
    if entry.get("locked_until") and datetime.now(timezone.utc) < entry["locked_until"]:
        return True
    return False


def _register_failed_login(ip):
    entry = _login_attempts.setdefault(ip, {"count": 0, "locked_until": None})
    entry["count"] += 1
    if entry["count"] >= LOGIN_MAX_ATTEMPTS:
        entry["locked_until"] = datetime.now(timezone.utc) + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)
        entry["count"] = 0


def _register_successful_login(ip):
    _login_attempts.pop(ip, None)


# =========================================================================
# 5. JINJA SHABLONLARI (barchasi shu fayl ichida, DictLoader orqali)
# =========================================================================

BASE_CSS = """
:root{
  --bg-primary:#0a070b;
  --bg-secondary:#120a10;
  --surface:#180e16;
  --burgundy:#4a0e1f;
  --burgundy-light:#7a2338;
  --purple:#2a1a3e;
  --purple-light:#3d2a57;
  --cream:#f3e7d8;
  --cream-soft:#d9c6b0;
  --gold:#c9a876;
  --glass-bg:rgba(255,255,255,0.045);
  --glass-border:rgba(255,255,255,0.09);
  --danger:#c2504f;
  --success:#7a9d7e;
  --font-serif:'Cormorant Garamond','Playfair Display',Georgia,serif;
  --font-display:'Playfair Display',Georgia,serif;
  --radius:16px;
}
*{box-sizing:border-box;}
html,body{margin:0;padding:0;}
body{
  background:
    radial-gradient(ellipse at 20% -10%, rgba(74,14,31,0.35), transparent 55%),
    radial-gradient(ellipse at 85% 10%, rgba(42,26,62,0.35), transparent 50%),
    var(--bg-primary);
  color:var(--cream);
  font-family:var(--font-serif);
  font-size:18px;
  line-height:1.7;
  min-height:100vh;
  display:flex;
  flex-direction:column;
}
a{color:var(--gold);text-decoration:none;transition:color .2s ease;}
a:hover{color:var(--cream);}
h1,h2,h3,h4{font-family:var(--font-display);font-weight:600;letter-spacing:.02em;color:var(--cream);}
::selection{background:var(--burgundy-light);color:var(--cream);}

.container{max-width:1080px;margin:0 auto;padding:0 24px;width:100%;}

/* Intro splash */
#intro-splash{
  position:fixed;inset:0;z-index:999;
  display:flex;align-items:center;justify-content:center;flex-direction:column;
  background:radial-gradient(ellipse at 50% 40%, var(--purple) 0%, var(--bg-primary) 70%);
  transition:opacity 1.1s ease, visibility 1.1s ease;
}
#intro-splash.hide{opacity:0;visibility:hidden;pointer-events:none;}
#intro-splash h1{
  font-size:clamp(1.8rem,5vw,3.2rem);
  color:var(--cream);
  text-align:center;
  letter-spacing:.04em;
  animation:introFade 2.2s ease forwards;
  padding:0 20px;
}
#intro-splash .spark{
  width:6px;height:6px;border-radius:50%;background:var(--gold);
  margin-top:28px;box-shadow:0 0 18px 4px var(--gold);
  animation:pulseSpark 1.8s ease-in-out infinite;
}
@keyframes introFade{
  0%{opacity:0;transform:translateY(8px);}
  20%{opacity:1;transform:translateY(0);}
  80%{opacity:1;}
  100%{opacity:0.85;}
}
@keyframes pulseSpark{
  0%,100%{transform:scale(1);opacity:.6;}
  50%{transform:scale(1.6);opacity:1;}
}

/* Navbar */
header.site-header{
  position:sticky;top:0;z-index:50;
  backdrop-filter:blur(14px) saturate(140%);
  background:rgba(10,7,11,0.65);
  border-bottom:1px solid var(--glass-border);
}
.nav-row{display:flex;align-items:center;justify-content:space-between;padding:16px 0;}
.brand{font-family:var(--font-display);font-size:1.25rem;color:var(--cream);letter-spacing:.03em;}
.brand span{color:var(--gold);}
nav.main-nav{display:flex;gap:22px;align-items:center;flex-wrap:wrap;}
nav.main-nav a{font-size:.95rem;color:var(--cream-soft);}
nav.main-nav a.active{color:var(--gold);}
.menu-toggle{display:none;background:none;border:1px solid var(--glass-border);color:var(--cream);
  border-radius:8px;padding:8px 10px;font-size:1.1rem;cursor:pointer;}

@media (max-width:720px){
  nav.main-nav{
    position:absolute;top:100%;left:0;right:0;
    flex-direction:column;align-items:flex-start;gap:0;
    background:rgba(10,7,11,0.97);
    border-bottom:1px solid var(--glass-border);
    max-height:0;overflow:hidden;transition:max-height .3s ease;
    padding:0 24px;
  }
  nav.main-nav.open{max-height:360px;padding:14px 24px;}
  nav.main-nav a{padding:10px 0;width:100%;border-bottom:1px solid rgba(255,255,255,0.05);}
  .menu-toggle{display:inline-block;}
}

main{flex:1;padding:48px 0 72px;}

/* Hero */
.hero{text-align:center;padding:56px 0 24px;}
.hero h1{font-size:clamp(2rem,6vw,3.4rem);margin:0 0 18px;}
.hero p.tagline{color:var(--cream-soft);font-style:italic;font-size:1.15rem;max-width:620px;margin:0 auto 32px;}
.hero-actions{display:flex;gap:16px;justify-content:center;flex-wrap:wrap;}

.btn{
  display:inline-block;padding:12px 28px;border-radius:999px;
  border:1px solid var(--glass-border);
  background:var(--glass-bg);
  color:var(--cream);font-family:var(--font-serif);font-size:1rem;
  cursor:pointer;transition:all .25s ease;
}
.btn:hover{background:var(--burgundy-light);border-color:var(--burgundy-light);color:var(--cream);transform:translateY(-1px);}
.btn-primary{background:linear-gradient(135deg,var(--burgundy),var(--purple));border-color:transparent;}
.btn-primary:hover{filter:brightness(1.15);}
.btn-small{padding:8px 16px;font-size:.85rem;border-radius:10px;}
.btn-danger{border-color:var(--danger);color:var(--danger);}
.btn-danger:hover{background:var(--danger);color:#160808;}

/* Glass card */
.glass{
  background:var(--glass-bg);
  border:1px solid var(--glass-border);
  border-radius:var(--radius);
  backdrop-filter:blur(10px);
}
.section-title{text-align:center;margin:0 0 36px;font-size:1.7rem;}
.section-title small{display:block;color:var(--cream-soft);font-size:.95rem;font-style:italic;margin-top:6px;}

/* Announcement banner */
.announce-banner{padding:16px 20px;margin-bottom:28px;border-left:3px solid var(--gold);}
.announce-banner h4{margin:0 0 4px;font-size:1.05rem;}
.announce-banner p{margin:0;color:var(--cream-soft);}
.announce-date{font-size:.8rem;color:var(--cream-soft);opacity:.7;}

/* Poem cards grid */
.filters{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:32px;align-items:center;}
.filters input[type=text], .filters select{
  background:var(--surface);border:1px solid var(--glass-border);color:var(--cream);
  padding:10px 14px;border-radius:10px;font-family:var(--font-serif);font-size:.95rem;
}
.filters form{display:flex;gap:12px;flex-wrap:wrap;align-items:center;width:100%;}

.poem-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:22px;}
.poem-card{padding:26px 24px;display:flex;flex-direction:column;gap:10px;transition:transform .25s ease, border-color .25s ease;}
.poem-card:hover{transform:translateY(-4px);border-color:var(--gold);}
.poem-card h3{margin:0;font-size:1.3rem;}
.poem-card .excerpt{color:var(--cream-soft);font-size:.97rem;flex:1;}
.poem-card .meta{display:flex;justify-content:space-between;font-size:.8rem;color:var(--cream-soft);opacity:.75;}
.badge{display:inline-block;padding:3px 11px;border-radius:999px;background:var(--purple-light);font-size:.75rem;color:var(--cream);}

.empty-state{text-align:center;padding:60px 20px;color:var(--cream-soft);font-style:italic;}

/* Poem detail */
.poem-detail{padding:44px 40px;max-width:760px;margin:0 auto;}
.poem-detail h1{font-size:clamp(1.7rem,4vw,2.6rem);margin-bottom:8px;}
.poem-detail .meta-line{color:var(--cream-soft);font-size:.9rem;margin-bottom:30px;font-style:italic;}
.poem-text{white-space:pre-line;font-size:1.25rem;line-height:2.1;color:var(--cream);}
.back-link{display:inline-block;margin-top:36px;}

/* About */
.about-box{max-width:680px;margin:0 auto;padding:48px 44px;text-align:center;}
.about-box p{color:var(--cream-soft);margin:0 0 18px;font-size:1.1rem;}
.about-box p:last-child{margin-bottom:0;}

/* Footer */
footer{padding:28px 0;text-align:center;border-top:1px solid var(--glass-border);color:var(--cream-soft);font-size:.85rem;}
footer p{margin:4px 0;}

/* Forms (admin) */
.form-box{max-width:520px;margin:40px auto;padding:40px;}
.form-box h2{text-align:center;margin-bottom:28px;}
.field{margin-bottom:18px;}
.field label{display:block;margin-bottom:6px;color:var(--cream-soft);font-size:.9rem;}
.field input[type=text], .field input[type=password], .field input[type=date],
.field select, .field textarea{
  width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--glass-border);
  background:var(--surface);color:var(--cream);font-family:var(--font-serif);font-size:1rem;
}
.field textarea{min-height:220px;resize:vertical;line-height:1.8;}
.field-row{display:flex;gap:16px;}
.field-row .field{flex:1;}
.checkbox-row{display:flex;align-items:center;gap:10px;margin-bottom:18px;}
.flash{padding:12px 18px;border-radius:10px;margin-bottom:20px;font-size:.95rem;}
.flash-error{background:rgba(194,80,79,0.18);border:1px solid var(--danger);color:#f2c9c8;}
.flash-success{background:rgba(122,157,126,0.18);border:1px solid var(--success);color:#cfe3d0;}

/* Admin layout */
.admin-shell{display:flex;gap:28px;align-items:flex-start;}
.admin-sidebar{width:220px;flex-shrink:0;padding:20px;position:sticky;top:90px;}
.admin-sidebar a{display:block;padding:9px 10px;border-radius:8px;font-size:.92rem;color:var(--cream-soft);}
.admin-sidebar a.active, .admin-sidebar a:hover{background:var(--glass-bg);color:var(--gold);}
.admin-main{flex:1;min-width:0;}
@media (max-width:860px){
  .admin-shell{flex-direction:column;}
  .admin-sidebar{position:static;width:100%;display:flex;flex-wrap:wrap;gap:4px;padding:14px;}
  .admin-sidebar a{padding:7px 10px;}
}

.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:18px;margin-bottom:34px;}
.stat-card{padding:22px;text-align:center;}
.stat-card .num{font-size:2rem;font-family:var(--font-display);color:var(--gold);}
.stat-card .label{font-size:.85rem;color:var(--cream-soft);margin-top:4px;}

table.data-table{width:100%;border-collapse:collapse;font-size:.92rem;}
table.data-table th, table.data-table td{padding:10px 12px;border-bottom:1px solid var(--glass-border);text-align:left;}
table.data-table th{color:var(--cream-soft);font-weight:600;font-size:.82rem;text-transform:uppercase;letter-spacing:.03em;}
table.data-table tr:hover td{background:rgba(255,255,255,0.02);}
.table-wrap{overflow-x:auto;padding:4px;}
.row-actions{display:flex;gap:8px;flex-wrap:wrap;}
.status-pill{padding:2px 10px;border-radius:999px;font-size:.75rem;}
.status-ok{background:rgba(122,157,126,0.2);color:#bfe0c1;}
.status-off{background:rgba(255,255,255,0.08);color:var(--cream-soft);}
.status-err{background:rgba(194,80,79,0.2);color:#f2c9c8;}

.toolbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px;flex-wrap:wrap;gap:12px;}
.page-head{margin-bottom:26px;}
.inline-form{display:inline;}
.pagination{display:flex;gap:8px;justify-content:center;margin-top:26px;}
"""

INTRO_SNIPPET = """
<div id="intro-splash">
  <h1>Yurakdan chiqgan she'rlarim</h1>
  <div class="spark"></div>
</div>
<script>
  window.addEventListener("load", function () {
    setTimeout(function () {
      var el = document.getElementById("intro-splash");
      if (el) {
        el.classList.add("hide");
        setTimeout(function () { el.remove(); }, 1200);
      }
    }, 1400);
  });
</script>
"""

TEMPLATES = {}

TEMPLATES["base.html"] = """<!DOCTYPE html>
<html lang="uz">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{% block title %}Qalbdan chiqqan she'rlarim{% endblock %}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:wght@400;500;600&family=Playfair+Display:wght@500;600;700&display=swap" rel="stylesheet">
<style>""" + BASE_CSS + """</style>
</head>
<body>
""" + INTRO_SNIPPET + """
<header class="site-header">
  <div class="container nav-row">
    <a class="brand" href="{{ url_for('home') }}">Qalbdan <span>chiqqan</span> she'rlarim</a>
    <button class="menu-toggle" onclick="document.getElementById('mainnav').classList.toggle('open')">&#9776;</button>
    <nav class="main-nav" id="mainnav">
      <a href="{{ url_for('home') }}" class="{{ 'active' if request.path=='/' else '' }}">Bosh sahifa</a>
      <a href="{{ url_for('poems_list') }}" class="{{ 'active' if request.path.startswith('/poems') else '' }}">She'rlar</a>
      <a href="{{ url_for('announcements_page') }}" class="{{ 'active' if request.path=='/announcements' else '' }}">E'lonlar</a>
      <a href="{{ url_for('about') }}" class="{{ 'active' if request.path=='/about' else '' }}">Sayt haqida</a>
    </nav>
  </div>
</header>
<main>
  <div class="container">
    {% with messages = get_flashed_messages(with_categories=true) %}
      {% if messages %}
        {% for category, msg in messages %}
          <div class="flash flash-{{ 'error' if category=='error' else 'success' }}">{{ msg }}</div>
        {% endfor %}
      {% endif %}
    {% endwith %}
    {% block content %}{% endblock %}
  </div>
</main>
<footer>
  <p>Made with feelings, written from the heart.</p>
  <p>&copy; 2026 Qalbdan chiqqan she'rlarim</p>
</footer>
</body>
</html>
"""

TEMPLATES["home.html"] = """{% extends "base.html" %}
{% block content %}
<div class="hero">
  <h1>Qalbdan chiqqan she'rlarim</h1>
  <p class="tagline">Ba'zi tuyg'ularni so'z bilan aytish qiyin. Ularni faqat yurak his qiladi...</p>
  <div class="hero-actions">
    <a class="btn btn-primary" href="{{ url_for('poems_list') }}">She'rlarni o'qish</a>
    <a class="btn" href="{{ url_for('about') }}">Sayt haqida</a>
  </div>
</div>

{% if announcements %}
<div style="margin-top:40px;">
  {% for a in announcements %}
  <div class="glass announce-banner">
    <h4>{{ a.title }}</h4>
    <p>{{ a.body }}</p>
    <div class="announce-date">{{ a.created_at.strftime('%d.%m.%Y') }}</div>
  </div>
  {% endfor %}
</div>
{% endif %}

<h2 class="section-title" style="margin-top:56px;">So'nggi she'rlar<small>eng yaqinda yozilganlar</small></h2>
{% if recent_poems %}
<div class="poem-grid">
  {% for p in recent_poems %}
  <a class="glass poem-card" href="{{ url_for('poem_detail', poem_id=p.id) }}" style="color:inherit;">
    <h3>{{ p.title }}</h3>
    <div class="excerpt">{{ p.excerpt }}</div>
    <div class="meta">
      <span>{{ p.created_at.strftime('%d.%m.%Y') }}</span>
      {% if p.category_name %}<span class="badge">{{ p.category_name }}</span>{% endif %}
    </div>
  </a>
  {% endfor %}
</div>
{% else %}
<div class="empty-state">Hozircha she'rlar yo'q.</div>
{% endif %}
{% endblock %}
"""

TEMPLATES["poems.html"] = """{% extends "base.html" %}
{% block title %}She'rlar — Qalbdan chiqqan she'rlarim{% endblock %}
{% block content %}
<h1 class="section-title">She'rlar kutubxonasi<small>barcha she'rlar shu yerda</small></h1>

<div class="glass filters">
  <form method="get" action="{{ url_for('poems_list') }}">
    <input type="text" name="q" placeholder="Qidirish..." value="{{ q or '' }}">
    <select name="category">
      <option value="">Barcha kategoriyalar</option>
      {% for c in categories %}
      <option value="{{ c.id }}" {{ 'selected' if selected_category==c.id|string else '' }}>{{ c.name }}</option>
      {% endfor %}
    </select>
    <select name="sort">
      <option value="newest" {{ 'selected' if sort=='newest' else '' }}>Eng yangi</option>
      <option value="oldest" {{ 'selected' if sort=='oldest' else '' }}>Eng eski</option>
    </select>
    <button class="btn btn-small" type="submit">Qo'llash</button>
  </form>
</div>

{% if poems %}
<div class="poem-grid">
  {% for p in poems %}
  <a class="glass poem-card" href="{{ url_for('poem_detail', poem_id=p.id) }}" style="color:inherit;">
    <h3>{{ p.title }}</h3>
    <div class="excerpt">{{ p.excerpt }}</div>
    <div class="meta">
      <span>{{ p.created_at.strftime('%d.%m.%Y') }}</span>
      {% if p.category_name %}<span class="badge">{{ p.category_name }}</span>{% endif %}
    </div>
  </a>
  {% endfor %}
</div>
{% else %}
<div class="empty-state">Hech narsa topilmadi.</div>
{% endif %}
{% endblock %}
"""

TEMPLATES["poem_detail.html"] = """{% extends "base.html" %}
{% block title %}{{ poem.title }} — Qalbdan chiqqan she'rlarim{% endblock %}
{% block content %}
<div class="glass poem-detail">
  <h1>{{ poem.title }}</h1>
  <div class="meta-line">
    {{ poem.created_at.strftime('%d.%m.%Y') }}
    {% if poem.category_name %} &middot; <span class="badge">{{ poem.category_name }}</span>{% endif %}
  </div>
  <div class="poem-text">{{ poem.content }}</div>
  <a class="back-link" href="{{ url_for('poems_list') }}">&larr; She'rlarga qaytish</a>
</div>
{% endblock %}
"""

TEMPLATES["announcements.html"] = """{% extends "base.html" %}
{% block title %}E'lonlar — Qalbdan chiqqan she'rlarim{% endblock %}
{% block content %}
<h1 class="section-title">E'lonlar</h1>
{% if announcements %}
  {% for a in announcements %}
  <div class="glass announce-banner" style="margin-bottom:18px;">
    <h4>{{ a.title }}</h4>
    <p>{{ a.body }}</p>
    <div class="announce-date">{{ a.created_at.strftime('%d.%m.%Y') }}</div>
  </div>
  {% endfor %}
{% else %}
<div class="empty-state">Hozircha e'lonlar yo'q.</div>
{% endif %}
{% endblock %}
"""

TEMPLATES["about.html"] = """{% extends "base.html" %}
{% block title %}Sayt haqida — Qalbdan chiqqan she'rlarim{% endblock %}
{% block content %}
<div class="glass about-box">
  <p>Bu sayt bir vaqtlar qalbimda alohida o'rin egallagan bir inson uchun yaratilgan.</p>
  <p>Bu sahifalardagi har bir she'r — aytilmagan so'zlar, yashirilgan tuyg'ular va yurakdan chiqqan satrlarning kichik bir qismi.</p>
  <p>Bu sayt bir qiz uchun yaratilgan, lekin u hozir o'zgasi bilan baxtli.</p>
  <p>Ba'zi hikoyalar davom etmaydi. Ammo ular qoldirgan tuyg'ular ba'zan she'rlarda yashashda davom etadi.</p>
  <p>Bu yerda hech kimdan javob kutilmaydi. Faqat qalbdan chiqqan so'zlar saqlanadi.</p>
</div>
{% endblock %}
"""

TEMPLATES["error.html"] = """{% extends "base.html" %}
{% block title %}{{ code }} — Xatolik{% endblock %}
{% block content %}
<div class="glass about-box">
  <h2 style="font-size:2.4rem;color:var(--gold);">{{ code }}</h2>
  <p>{{ message }}</p>
  <a class="btn" href="{{ url_for('home') }}">Bosh sahifaga qaytish</a>
</div>
{% endblock %}
"""

# ---------------- ADMIN TEMPLATES ----------------

TEMPLATES["admin_login.html"] = """{% extends "base.html" %}
{% block title %}Admin kirish{% endblock %}
{% block content %}
<div class="glass form-box">
  <h2>Admin panel</h2>
  <form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <div class="field">
      <label>Foydalanuvchi nomi</label>
      <input type="text" name="username" required autofocus>
    </div>
    <div class="field">
      <label>Parol</label>
      <input type="password" name="password" required>
    </div>
    <button class="btn btn-primary" style="width:100%;" type="submit">Kirish</button>
  </form>
</div>
{% endblock %}
"""

TEMPLATES["admin_base.html"] = """{% extends "base.html" %}
{% block content %}
<div class="admin-shell">
  <div class="glass admin-sidebar">
    <a href="{{ url_for('admin_dashboard') }}" class="{{ 'active' if active=='dashboard' else '' }}">Statistika</a>
    <a href="{{ url_for('admin_poems') }}" class="{{ 'active' if active=='poems' else '' }}">She'rlar</a>
    <a href="{{ url_for('admin_categories') }}" class="{{ 'active' if active=='categories' else '' }}">Kategoriyalar</a>
    <a href="{{ url_for('admin_announcements') }}" class="{{ 'active' if active=='announcements' else '' }}">E'lonlar</a>
    <a href="{{ url_for('admin_logs') }}" class="{{ 'active' if active=='logs' else '' }}">Loglar</a>
    <a href="{{ url_for('admin_change_password') }}" class="{{ 'active' if active=='password' else '' }}">Parolni o'zgartirish</a>
    <a href="{{ url_for('admin_logout') }}" style="color:var(--danger);">Chiqish</a>
  </div>
  <div class="admin-main">
    {% block admin_content %}{% endblock %}
  </div>
</div>
{% endblock %}
"""

TEMPLATES["admin_dashboard.html"] = """{% extends "admin_base.html" %}
{% block title %}Admin — Statistika{% endblock %}
{% block admin_content %}
<div class="page-head"><h2>Statistika</h2></div>
<div class="stat-grid">
  <div class="glass stat-card"><div class="num">{{ stats.poems }}</div><div class="label">She'rlar</div></div>
  <div class="glass stat-card"><div class="num">{{ stats.categories }}</div><div class="label">Kategoriyalar</div></div>
  <div class="glass stat-card"><div class="num">{{ stats.announcements_active }}</div><div class="label">Aktiv e'lonlar</div></div>
  <div class="glass stat-card"><div class="num">{{ stats.requests_today }}</div><div class="label">Bugungi so'rovlar</div></div>
  <div class="glass stat-card"><div class="num">{{ stats.errors_today }}</div><div class="label">Bugungi xatoliklar</div></div>
</div>
<div class="glass" style="padding:24px;">
  <h3 style="margin-top:0;">So'nggi so'rovlar</h3>
  <div class="table-wrap">
  <table class="data-table">
    <tr><th>Vaqt</th><th>IP</th><th>Method</th><th>Yo'l</th><th>Status</th></tr>
    {% for l in recent_logs %}
    <tr>
      <td>{{ l.created_at.strftime('%d.%m %H:%M') }}</td>
      <td>{{ l.ip_address }}</td>
      <td>{{ l.method }}</td>
      <td>{{ l.path }}</td>
      <td><span class="status-pill {{ 'status-err' if l.status_code>=400 else 'status-ok' }}">{{ l.status_code }}</span></td>
    </tr>
    {% endfor %}
  </table>
  </div>
</div>
{% endblock %}
"""

TEMPLATES["admin_poems.html"] = """{% extends "admin_base.html" %}
{% block title %}Admin — She'rlar{% endblock %}
{% block admin_content %}
<div class="toolbar">
  <h2 style="margin:0;">She'rlar</h2>
  <a class="btn btn-primary btn-small" href="{{ url_for('admin_poem_new') }}">+ Yangi she'r</a>
</div>
<div class="glass table-wrap" style="padding:10px;">
<table class="data-table">
  <tr><th>Sarlavha</th><th>Kategoriya</th><th>Sana</th><th>Amallar</th></tr>
  {% for p in poems %}
  <tr>
    <td>{{ p.title }}</td>
    <td>{{ p.category_name or '-' }}</td>
    <td>{{ p.created_at.strftime('%d.%m.%Y') }}</td>
    <td class="row-actions">
      <a class="btn btn-small" href="{{ url_for('poem_detail', poem_id=p.id) }}">Ko'rish</a>
      <a class="btn btn-small" href="{{ url_for('admin_poem_edit', poem_id=p.id) }}">Tahrirlash</a>
      <form class="inline-form" method="post" action="{{ url_for('admin_poem_delete', poem_id=p.id) }}" onsubmit="return confirm('Rostdan o\\'chirilsinmi?');">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-small btn-danger" type="submit">O'chirish</button>
      </form>
    </td>
  </tr>
  {% else %}
  <tr><td colspan="4">She'rlar yo'q.</td></tr>
  {% endfor %}
</table>
</div>
{% endblock %}
"""

TEMPLATES["admin_poem_form.html"] = """{% extends "admin_base.html" %}
{% block title %}Admin — She'r formasi{% endblock %}
{% block admin_content %}
<div class="glass form-box" style="max-width:720px;">
  <h2>{{ 'She\\'rni tahrirlash' if poem else 'Yangi she\\'r' }}</h2>
  <form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <div class="field">
      <label>Sarlavha</label>
      <input type="text" name="title" maxlength="255" required value="{{ poem.title if poem else '' }}">
    </div>
    <div class="field">
      <label>Kategoriya</label>
      <select name="category_id">
        <option value="">Kategoriyasiz</option>
        {% for c in categories %}
        <option value="{{ c.id }}" {{ 'selected' if poem and poem.category_id==c.id else '' }}>{{ c.name }}</option>
        {% endfor %}
      </select>
    </div>
    <div class="field">
      <label>She'r matni</label>
      <textarea name="content" required>{{ poem.content if poem else '' }}</textarea>
    </div>
    <button class="btn btn-primary" type="submit">Saqlash</button>
    <a class="btn" href="{{ url_for('admin_poems') }}">Bekor qilish</a>
  </form>
</div>
{% endblock %}
"""

TEMPLATES["admin_categories.html"] = """{% extends "admin_base.html" %}
{% block title %}Admin — Kategoriyalar{% endblock %}
{% block admin_content %}
<div class="page-head"><h2>Kategoriyalar</h2></div>
<div class="glass form-box" style="margin:0 0 28px;max-width:420px;">
  <form method="post" action="{{ url_for('admin_categories') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <div class="field">
      <label>Yangi kategoriya nomi</label>
      <input type="text" name="name" maxlength="100" required>
    </div>
    <button class="btn btn-primary" type="submit">Qo'shish</button>
  </form>
</div>
<div class="glass table-wrap" style="padding:10px;">
<table class="data-table">
  <tr><th>Nomi</th><th>She'rlar soni</th><th>Amallar</th></tr>
  {% for c in categories %}
  <tr>
    <td>{{ c.name }}</td>
    <td>{{ c.poem_count }}</td>
    <td>
      <form class="inline-form" method="post" action="{{ url_for('admin_category_delete', cat_id=c.id) }}" onsubmit="return confirm('O\\'chirilsinmi? She\\'rlar kategoriyasiz qoladi.');">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-small btn-danger" type="submit">O'chirish</button>
      </form>
    </td>
  </tr>
  {% else %}
  <tr><td colspan="3">Kategoriyalar yo'q.</td></tr>
  {% endfor %}
</table>
</div>
{% endblock %}
"""

TEMPLATES["admin_announcements.html"] = """{% extends "admin_base.html" %}
{% block title %}Admin — E'lonlar{% endblock %}
{% block admin_content %}
<div class="toolbar">
  <h2 style="margin:0;">E'lonlar</h2>
  <a class="btn btn-primary btn-small" href="{{ url_for('admin_announcement_new') }}">+ Yangi e'lon</a>
</div>
<div class="glass table-wrap" style="padding:10px;">
<table class="data-table">
  <tr><th>Sarlavha</th><th>Holat</th><th>Sana</th><th>Amallar</th></tr>
  {% for a in announcements %}
  <tr>
    <td>{{ a.title }}</td>
    <td><span class="status-pill {{ 'status-ok' if a.is_active else 'status-off' }}">{{ 'Aktiv' if a.is_active else 'Noaktiv' }}</span></td>
    <td>{{ a.created_at.strftime('%d.%m.%Y') }}</td>
    <td class="row-actions">
      <a class="btn btn-small" href="{{ url_for('admin_announcement_edit', ann_id=a.id) }}">Tahrirlash</a>
      <form class="inline-form" method="post" action="{{ url_for('admin_announcement_toggle', ann_id=a.id) }}">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-small" type="submit">{{ 'Faolsizlantirish' if a.is_active else 'Faollashtirish' }}</button>
      </form>
      <form class="inline-form" method="post" action="{{ url_for('admin_announcement_delete', ann_id=a.id) }}" onsubmit="return confirm('O\\'chirilsinmi?');">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-small btn-danger" type="submit">O'chirish</button>
      </form>
    </td>
  </tr>
  {% else %}
  <tr><td colspan="4">E'lonlar yo'q.</td></tr>
  {% endfor %}
</table>
</div>
{% endblock %}
"""

TEMPLATES["admin_announcement_form.html"] = """{% extends "admin_base.html" %}
{% block title %}Admin — E'lon formasi{% endblock %}
{% block admin_content %}
<div class="glass form-box" style="max-width:640px;">
  <h2>{{ 'E\\'lonni tahrirlash' if ann else 'Yangi e\\'lon' }}</h2>
  <form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <div class="field">
      <label>Sarlavha</label>
      <input type="text" name="title" maxlength="255" required value="{{ ann.title if ann else '' }}">
    </div>
    <div class="field">
      <label>Matn</label>
      <textarea name="body" required style="min-height:140px;">{{ ann.body if ann else '' }}</textarea>
    </div>
    <div class="checkbox-row">
      <input type="checkbox" name="is_active" id="is_active" {{ 'checked' if (not ann) or ann.is_active else '' }}>
      <label for="is_active" style="margin:0;">Aktiv</label>
    </div>
    <button class="btn btn-primary" type="submit">Saqlash</button>
    <a class="btn" href="{{ url_for('admin_announcements') }}">Bekor qilish</a>
  </form>
</div>
{% endblock %}
"""

TEMPLATES["admin_logs.html"] = """{% extends "admin_base.html" %}
{% block title %}Admin — Loglar{% endblock %}
{% block admin_content %}
<div class="page-head"><h2>Request loglari</h2></div>
<div class="glass filters" style="padding:18px;">
  <form method="get" action="{{ url_for('admin_logs') }}">
    <input type="text" name="q" placeholder="IP yoki yo'l bo'yicha qidirish..." value="{{ q or '' }}">
    <select name="status">
      <option value="">Barcha statuslar</option>
      <option value="2xx" {{ 'selected' if status_filter=='2xx' else '' }}>2xx (muvaffaqiyatli)</option>
      <option value="4xx" {{ 'selected' if status_filter=='4xx' else '' }}>4xx (mijoz xatosi)</option>
      <option value="5xx" {{ 'selected' if status_filter=='5xx' else '' }}>5xx (server xatosi)</option>
    </select>
    <input type="date" name="date_from" value="{{ date_from or '' }}">
    <input type="date" name="date_to" value="{{ date_to or '' }}">
    <button class="btn btn-small" type="submit">Filtrlash</button>
  </form>
</div>
<div class="glass table-wrap" style="padding:10px;margin-top:18px;">
<table class="data-table">
  <tr><th>Vaqt</th><th>IP</th><th>Method</th><th>Yo'l</th><th>Status</th><th>Javob vaqti</th><th>Xatolik</th></tr>
  {% for l in logs %}
  <tr>
    <td>{{ l.created_at.strftime('%d.%m.%Y %H:%M:%S') }}</td>
    <td>{{ l.ip_address }}</td>
    <td>{{ l.method }}</td>
    <td style="max-width:260px;overflow-wrap:anywhere;">{{ l.path }}</td>
    <td><span class="status-pill {{ 'status-err' if l.status_code>=400 else 'status-ok' }}">{{ l.status_code }}</span></td>
    <td>{{ l.response_time_ms }} ms</td>
    <td>{{ l.error_type or '-' }}</td>
  </tr>
  {% else %}
  <tr><td colspan="7">Loglar topilmadi.</td></tr>
  {% endfor %}
</table>
</div>
<div class="pagination">
  {% if page > 1 %}<a class="btn btn-small" href="{{ pager_url(page-1) }}">&larr; Oldingi</a>{% endif %}
  <span style="padding:8px 14px;color:var(--cream-soft);">{{ page }} / {{ total_pages }}</span>
  {% if page < total_pages %}<a class="btn btn-small" href="{{ pager_url(page+1) }}">Keyingi &rarr;</a>{% endif %}
</div>
{% endblock %}
"""

TEMPLATES["admin_change_password.html"] = """{% extends "admin_base.html" %}
{% block title %}Admin — Parolni o'zgartirish{% endblock %}
{% block admin_content %}
<div class="glass form-box">
  <h2>Parolni o'zgartirish</h2>
  <form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <div class="field">
      <label>Joriy parol</label>
      <input type="password" name="current_password" required>
    </div>
    <div class="field">
      <label>Yangi parol</label>
      <input type="password" name="new_password" required minlength="8">
    </div>
    <div class="field">
      <label>Yangi parolni tasdiqlang</label>
      <input type="password" name="confirm_password" required minlength="8">
    </div>
    <button class="btn btn-primary" style="width:100%;" type="submit">Yangilash</button>
  </form>
</div>
{% endblock %}
"""

app.jinja_loader = DictLoader(TEMPLATES)
app.jinja_env.add_extension("jinja2.ext.loopcontrols")


def _excerpt(text, length=140):
    text = (text or "").strip().replace("\n", " ")
    if len(text) <= length:
        return text
    return text[:length].rsplit(" ", 1)[0] + "…"


app.jinja_env.filters["excerpt"] = _excerpt


# =========================================================================
# 6. PUBLIK ROUTE'LAR
# =========================================================================

@app.route("/")
def home():
    recent = run_query(
        "SELECT p.id, p.title, p.content, p.created_at, c.name AS category_name "
        "FROM poems p LEFT JOIN categories c ON p.category_id = c.id "
        "ORDER BY p.created_at DESC LIMIT 6",
        fetch="all",
    ) or []
    recent_poems = []
    for p in recent:
        d = dict(p)
        d["excerpt"] = _excerpt(d["content"])
        recent_poems.append(d)

    announcements = run_query(
        "SELECT * FROM announcements WHERE is_active = TRUE ORDER BY created_at DESC LIMIT 3",
        fetch="all",
    ) or []

    return render_template("home.html", recent_poems=recent_poems, announcements=announcements)


@app.route("/poems")
def poems_list():
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    sort = request.args.get("sort", "newest")

    sql = (
        "SELECT p.id, p.title, p.content, p.created_at, p.category_id, "
        "c.name AS category_name FROM poems p LEFT JOIN categories c ON p.category_id = c.id "
        "WHERE 1=1 "
    )
    params = []
    if q:
        sql += "AND (p.title ILIKE %s OR p.content ILIKE %s) "
        like = f"%{q}%"
        params += [like, like]
    if category:
        try:
            cat_id = int(category)
            sql += "AND p.category_id = %s "
            params.append(cat_id)
        except ValueError:
            pass
    sql += "ORDER BY p.created_at " + ("ASC" if sort == "oldest" else "DESC")

    rows = run_query(sql, params, fetch="all") or []
    poems = []
    for p in rows:
        d = dict(p)
        d["excerpt"] = _excerpt(d["content"])
        poems.append(d)

    categories = run_query("SELECT * FROM categories ORDER BY name", fetch="all") or []

    return render_template(
        "poems.html", poems=poems, categories=categories,
        q=q, selected_category=category, sort=sort,
    )


@app.route("/poems/<int:poem_id>")
def poem_detail(poem_id):
    poem = run_query(
        "SELECT p.*, c.name AS category_name FROM poems p "
        "LEFT JOIN categories c ON p.category_id = c.id WHERE p.id = %s",
        (poem_id,), fetch="one",
    )
    if not poem:
        abort(404)
    return render_template("poem_detail.html", poem=poem)


@app.route("/announcements")
def announcements_page():
    rows = run_query(
        "SELECT * FROM announcements WHERE is_active = TRUE ORDER BY created_at DESC",
        fetch="all",
    ) or []
    return render_template("announcements.html", announcements=rows)


@app.route("/about")
def about():
    return render_template("about.html")


# =========================================================================
# 7. ADMIN: AUTENTIFIKATSIYA
# =========================================================================

@app.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def admin_login():
    if session.get("admin_logged_in"):
        return redirect(url_for("admin_dashboard"))

    ip = _client_ip()
    if request.method == "POST":
        if _is_locked_out(ip):
            flash("Juda ko'p noto'g'ri urinish. Birozdan so'ng qayta urinib ko'ring.", "error")
            return render_template("admin_login.html")

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        stored_user = get_setting("admin_username")
        stored_hash = get_setting("admin_password_hash")

        if stored_user and stored_hash and username == stored_user and check_password_hash(stored_hash, password):
            _register_successful_login(ip)
            session.clear()
            session["admin_logged_in"] = True
            session["admin_username"] = username
            session.permanent = True
            next_url = request.args.get("next")
            return redirect(next_url if next_url and next_url.startswith("/") else url_for("admin_dashboard"))
        else:
            _register_failed_login(ip)
            flash("Foydalanuvchi nomi yoki parol noto'g'ri.", "error")

    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/admin")
@login_required
def admin_dashboard():
    stats = {
        "poems": run_query("SELECT COUNT(*) AS c FROM poems", fetch="one")["c"],
        "categories": run_query("SELECT COUNT(*) AS c FROM categories", fetch="one")["c"],
        "announcements_active": run_query(
            "SELECT COUNT(*) AS c FROM announcements WHERE is_active = TRUE", fetch="one"
        )["c"],
        "requests_today": run_query(
            "SELECT COUNT(*) AS c FROM request_logs WHERE created_at::date = CURRENT_DATE",
            fetch="one",
        )["c"],
        "errors_today": run_query(
            "SELECT COUNT(*) AS c FROM request_logs WHERE created_at::date = CURRENT_DATE "
            "AND status_code >= 400",
            fetch="one",
        )["c"],
    }
    recent_logs = run_query(
        "SELECT * FROM request_logs ORDER BY created_at DESC LIMIT 15", fetch="all"
    ) or []
    return render_template("admin_dashboard.html", stats=stats, recent_logs=recent_logs, active="dashboard")


# =========================================================================
# 8. ADMIN: SHE'RLAR CRUD
# =========================================================================

@app.route("/admin/poems")
@login_required
def admin_poems():
    rows = run_query(
        "SELECT p.*, c.name AS category_name FROM poems p "
        "LEFT JOIN categories c ON p.category_id = c.id ORDER BY p.created_at DESC",
        fetch="all",
    ) or []
    return render_template("admin_poems.html", poems=rows, active="poems")


@app.route("/admin/poems/new", methods=["GET", "POST"])
@login_required
def admin_poem_new():
    categories = run_query("SELECT * FROM categories ORDER BY name", fetch="all") or []
    if request.method == "POST":
        title = request.form.get("title", "").strip()[:MAX_POEM_TITLE_LEN]
        content = request.form.get("content", "").strip()
        category_id = request.form.get("category_id") or None
        if not title or not content:
            flash("Sarlavha va matn to'ldirilishi shart.", "error")
        else:
            run_query(
                "INSERT INTO poems (title, content, category_id) VALUES (%s, %s, %s)",
                (title, content, category_id), commit=True,
            )
            flash("She'r saqlandi.", "success")
            return redirect(url_for("admin_poems"))
    return render_template("admin_poem_form.html", poem=None, categories=categories, active="poems")


@app.route("/admin/poems/<int:poem_id>/edit", methods=["GET", "POST"])
@login_required
def admin_poem_edit(poem_id):
    poem = run_query("SELECT * FROM poems WHERE id = %s", (poem_id,), fetch="one")
    if not poem:
        abort(404)
    categories = run_query("SELECT * FROM categories ORDER BY name", fetch="all") or []
    if request.method == "POST":
        title = request.form.get("title", "").strip()[:MAX_POEM_TITLE_LEN]
        content = request.form.get("content", "").strip()
        category_id = request.form.get("category_id") or None
        if not title or not content:
            flash("Sarlavha va matn to'ldirilishi shart.", "error")
        else:
            run_query(
                "UPDATE poems SET title=%s, content=%s, category_id=%s WHERE id=%s",
                (title, content, category_id, poem_id), commit=True,
            )
            flash("She'r yangilandi.", "success")
            return redirect(url_for("admin_poems"))
    return render_template("admin_poem_form.html", poem=poem, categories=categories, active="poems")


@app.route("/admin/poems/<int:poem_id>/delete", methods=["POST"])
@login_required
def admin_poem_delete(poem_id):
    run_query("DELETE FROM poems WHERE id = %s", (poem_id,), commit=True)
    flash("She'r o'chirildi.", "success")
    return redirect(url_for("admin_poems"))


# =========================================================================
# 9. ADMIN: KATEGORIYALAR
# =========================================================================

@app.route("/admin/categories", methods=["GET", "POST"])
@login_required
def admin_categories():
    if request.method == "POST":
        name = request.form.get("name", "").strip()[:MAX_CATEGORY_LEN]
        if not name:
            flash("Kategoriya nomi bo'sh bo'lmasligi kerak.", "error")
        else:
            try:
                run_query(
                    "INSERT INTO categories (name) VALUES (%s)", (name,), commit=True
                )
                flash("Kategoriya qo'shildi.", "success")
            except psycopg2.errors.UniqueViolation:
                flash("Bunday kategoriya allaqachon mavjud.", "error")
        return redirect(url_for("admin_categories"))

    rows = run_query(
        "SELECT c.*, COUNT(p.id) AS poem_count FROM categories c "
        "LEFT JOIN poems p ON p.category_id = c.id GROUP BY c.id ORDER BY c.name",
        fetch="all",
    ) or []
    return render_template("admin_categories.html", categories=rows, active="categories")


@app.route("/admin/categories/<int:cat_id>/delete", methods=["POST"])
@login_required
def admin_category_delete(cat_id):
    run_query("DELETE FROM categories WHERE id = %s", (cat_id,), commit=True)
    flash("Kategoriya o'chirildi.", "success")
    return redirect(url_for("admin_categories"))


# =========================================================================
# 10. ADMIN: E'LONLAR
# =========================================================================

@app.route("/admin/announcements")
@login_required
def admin_announcements():
    rows = run_query(
        "SELECT * FROM announcements ORDER BY created_at DESC", fetch="all"
    ) or []
    return render_template("admin_announcements.html", announcements=rows, active="announcements")


@app.route("/admin/announcements/new", methods=["GET", "POST"])
@login_required
def admin_announcement_new():
    if request.method == "POST":
        title = request.form.get("title", "").strip()[:MAX_ANNOUNCEMENT_TITLE_LEN]
        body = request.form.get("body", "").strip()
        is_active = bool(request.form.get("is_active"))
        if not title or not body:
            flash("Sarlavha va matn to'ldirilishi shart.", "error")
        else:
            run_query(
                "INSERT INTO announcements (title, body, is_active) VALUES (%s, %s, %s)",
                (title, body, is_active), commit=True,
            )
            flash("E'lon qo'shildi.", "success")
            return redirect(url_for("admin_announcements"))
    return render_template("admin_announcement_form.html", ann=None, active="announcements")


@app.route("/admin/announcements/<int:ann_id>/edit", methods=["GET", "POST"])
@login_required
def admin_announcement_edit(ann_id):
    ann = run_query("SELECT * FROM announcements WHERE id = %s", (ann_id,), fetch="one")
    if not ann:
        abort(404)
    if request.method == "POST":
        title = request.form.get("title", "").strip()[:MAX_ANNOUNCEMENT_TITLE_LEN]
        body = request.form.get("body", "").strip()
        is_active = bool(request.form.get("is_active"))
        if not title or not body:
            flash("Sarlavha va matn to'ldirilishi shart.", "error")
        else:
            run_query(
                "UPDATE announcements SET title=%s, body=%s, is_active=%s WHERE id=%s",
                (title, body, is_active, ann_id), commit=True,
            )
            flash("E'lon yangilandi.", "success")
            return redirect(url_for("admin_announcements"))
    return render_template("admin_announcement_form.html", ann=ann, active="announcements")


@app.route("/admin/announcements/<int:ann_id>/toggle", methods=["POST"])
@login_required
def admin_announcement_toggle(ann_id):
    run_query(
        "UPDATE announcements SET is_active = NOT is_active WHERE id = %s",
        (ann_id,), commit=True,
    )
    return redirect(url_for("admin_announcements"))


@app.route("/admin/announcements/<int:ann_id>/delete", methods=["POST"])
@login_required
def admin_announcement_delete(ann_id):
    run_query("DELETE FROM announcements WHERE id = %s", (ann_id,), commit=True)
    flash("E'lon o'chirildi.", "success")
    return redirect(url_for("admin_announcements"))


# =========================================================================
# 11. ADMIN: LOGLAR
# =========================================================================

@app.route("/admin/logs")
@login_required
def admin_logs():
    q = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 50

    sql = "SELECT * FROM request_logs WHERE 1=1 "
    count_sql = "SELECT COUNT(*) AS c FROM request_logs WHERE 1=1 "
    params = []

    if q:
        sql += "AND (ip_address ILIKE %s OR path ILIKE %s) "
        count_sql += "AND (ip_address ILIKE %s OR path ILIKE %s) "
        like = f"%{q}%"
        params += [like, like]

    if status_filter == "2xx":
        sql += "AND status_code BETWEEN 200 AND 299 "
        count_sql += "AND status_code BETWEEN 200 AND 299 "
    elif status_filter == "4xx":
        sql += "AND status_code BETWEEN 400 AND 499 "
        count_sql += "AND status_code BETWEEN 400 AND 499 "
    elif status_filter == "5xx":
        sql += "AND status_code BETWEEN 500 AND 599 "
        count_sql += "AND status_code BETWEEN 500 AND 599 "

    if date_from:
        sql += "AND created_at::date >= %s "
        count_sql += "AND created_at::date >= %s "
        params.append(date_from)
    if date_to:
        sql += "AND created_at::date <= %s "
        count_sql += "AND created_at::date <= %s "
        params.append(date_to)

    total = run_query(count_sql, params, fetch="one")["c"]
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, total_pages)

    sql += "ORDER BY created_at DESC LIMIT %s OFFSET %s"
    rows = run_query(sql, params + [per_page, (page - 1) * per_page], fetch="all") or []

    def pager_url(p):
        args = request.args.to_dict()
        args["page"] = p
        return url_for("admin_logs", **args)

    return render_template(
        "admin_logs.html", logs=rows, q=q, status_filter=status_filter,
        date_from=date_from, date_to=date_to, page=page, total_pages=total_pages,
        pager_url=pager_url, active="logs",
    )


# =========================================================================
# 12. ADMIN: PAROLNI O'ZGARTIRISH
# =========================================================================

@app.route("/admin/change-password", methods=["GET", "POST"])
@login_required
def admin_change_password():
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        stored_hash = get_setting("admin_password_hash")
        if not stored_hash or not check_password_hash(stored_hash, current_password):
            flash("Joriy parol noto'g'ri.", "error")
        elif len(new_password) < 8:
            flash("Yangi parol kamida 8 ta belgidan iborat bo'lishi kerak.", "error")
        elif new_password != confirm_password:
            flash("Yangi parollar mos kelmadi.", "error")
        else:
            set_setting("admin_password_hash", generate_password_hash(new_password))
            flash("Parol muvaffaqiyatli yangilandi.", "success")
            return redirect(url_for("admin_dashboard"))

    return render_template("admin_change_password.html", active="password")


# =========================================================================
# 13. ISHGA TUSHIRISH
# =========================================================================

init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=FLASK_DEBUG)
