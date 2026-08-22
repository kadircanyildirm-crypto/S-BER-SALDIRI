"""
lab/vulnerable_app.py - BILEREK GUVENLIK ACIKLI HEDEF UYGULAMA
=============================================================
Bu, saldiri modullerinin uzerinde denendigi "kurban" web uygulamasidir.
DVWA / OWASP WebGoat mantigiyla, EGITIM AMACLI olarak zafiyetler kasitli
birakilmistir. ASLA gercek bir sunucuda / internete acik calistirmayin.
Sadece 127.0.0.1'e baglanir.

Her endpoint, bir saldiri sinifinin hedefidir:
  /login        -> SQL Injection + Brute Force
  /search       -> Reflected XSS
  /comments     -> Stored XSS
  /ping         -> Command Injection
  /download     -> Path Traversal
  /profile      -> IDOR
  /fetch        -> SSRF
  /xml          -> XXE
  /redirect     -> Open Redirect
  /transfer     -> CSRF (koruma yok)
  /deserialize  -> Insecure Deserialization
  /api/users    -> Security Misconfiguration (hassas veri sizintisi)
"""
from __future__ import annotations

import base64
import os
import pickle
import re
import sqlite3
import subprocess
import tempfile
import urllib.request
from xml.sax.saxutils import unescape

from flask import Flask, Response, redirect, render_template_string, request

app = Flask(__name__)

# Dosya-tabanli SQLite veritabani (her baslangicta sifirlanir).
_DB_PATH = os.path.join(tempfile.gettempdir(), "etik_lab.db")


def _init_db() -> None:
    if os.path.exists(_DB_PATH):
        os.remove(_DB_PATH)
    con = sqlite3.connect(_DB_PATH)
    cur = con.cursor()
    cur.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, "
        "password TEXT, role TEXT, ssn TEXT)"
    )
    users = [
        (1, "admin", "S3cr3tAdminP@ss", "admin", "111-11-1111"),
        (2, "alice", "password123", "user", "222-22-2222"),
        (3, "bob", "qwerty", "user", "333-33-3333"),
    ]
    cur.executemany("INSERT INTO users VALUES (?,?,?,?,?)", users)
    cur.execute("CREATE TABLE comments (id INTEGER PRIMARY KEY, body TEXT)")
    con.commit()
    con.close()


@app.route("/")
def index() -> str:
    # Tarayicinin (crawler) kesfedebilmesi icin GERCEK linkler ve formlar.
    return """<!doctype html><html><head><meta charset="utf-8">
<title>Etik Siber Lab - Zafiyetli Hedef</title></head><body>
<h1>Etik Siber Lab - Zafiyetli Hedef</h1>
<p>Bu uygulama BILEREK guvenlik acikli birakilmistir. Egitim amaclidir.</p>

<h2>Kesfedilebilir baglar (GET parametreleri)</h2>
<ul>
  <li><a href="/search?q=merhaba">Arama</a></li>
  <li><a href="/profile?id=2">Profil</a></li>
  <li><a href="/account/2">Hesap (path IDOR)</a></li>
  <li><a href="/download?file=welcome.txt">Dosya indir</a></li>
  <li><a href="/ping?host=127.0.0.1">Ping</a></li>
  <li><a href="/fetch?url=http://127.0.0.1:5000/">Getir</a></li>
  <li><a href="/redirect?url=/">Yonlendir</a></li>
  <li><a href="/greet?name=Ali">Selamla (SSTI)</a></li>
  <li><a href="/reset">Sifre sifirla (Host header)</a></li>
  <li><a href="/setlang?lang=tr">Dil (CRLF)</a></li>
  <li><a href="/api/users">API users</a></li>
</ul>

<h2>Arama (GET form)</h2>
<form action="/search" method="get">
  <input type="text" name="q" value="test">
  <button type="submit">Ara</button>
</form>

<h2>Giris (POST form)</h2>
<form action="/login" method="post">
  <input type="text" name="username" value="alice">
  <input type="password" name="password" value="x">
  <button type="submit">Giris</button>
</form>

<h2>Yorum (POST form)</h2>
<form action="/comments" method="post">
  <input type="text" name="body" value="yorum">
  <button type="submit">Gonder</button>
</form>

<h2>Para transferi (POST form, CSRF token yok)</h2>
<form action="/transfer" method="post">
  <input type="text" name="to" value="alice">
  <input type="number" name="amount" value="10">
  <button type="submit">Gonder</button>
</form>
</body></html>"""


# --- SQL Injection + Brute Force hedefi ---------------------------------
@app.route("/login", methods=["POST"])
def login() -> Response:
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    con = sqlite3.connect(_DB_PATH)
    cur = con.cursor()
    # ZAFIYET: kullanici girdisi dogrudan sorguya gomuluyor (SQLi).
    query = (
        "SELECT id, username, role FROM users "
        "WHERE username = '" + username + "' AND password = '" + password + "'"
    )
    try:
        cur.execute(query)
        row = cur.fetchone()
    except sqlite3.Error as exc:
        return Response("SQL error: " + str(exc), status=500)
    finally:
        con.close()
    if row:
        return Response(
            "Giris basarili! Hosgeldin " + str(row[1]) + " (role=" + str(row[2]) + ")",
            status=200,
        )
    return Response("Giris basarisiz", status=401)


# --- Reflected XSS hedefi ------------------------------------------------
@app.route("/search")
def search() -> Response:
    q = request.args.get("q", "")
    # ZAFIYET: girdi kacis yapilmadan HTML'e basiliyor (Reflected XSS).
    return Response("<h2>Sonuclar: " + q + "</h2>", mimetype="text/html")


# --- Stored XSS hedefi ---------------------------------------------------
@app.route("/comments", methods=["GET", "POST"])
def comments() -> Response:
    con = sqlite3.connect(_DB_PATH)
    cur = con.cursor()
    if request.method == "POST":
        body = request.form.get("body", "")
        # ZAFIYET: yorum sanitize edilmeden saklaniyor (Stored XSS).
        cur.execute("INSERT INTO comments (body) VALUES (?)", (body,))
        con.commit()
    cur.execute("SELECT body FROM comments")
    rows = cur.fetchall()
    con.close()
    page = "<h2>Yorumlar</h2>" + "".join("<div>" + r[0] + "</div>" for r in rows)
    return Response(page, mimetype="text/html")


# --- Command Injection hedefi -------------------------------------------
@app.route("/ping")
def ping() -> Response:
    host = request.args.get("host", "127.0.0.1")
    # ZAFIYET: girdi shell komutuna gomuluyor (Command Injection).
    try:
        out = subprocess.check_output(
            "echo pinging " + host, shell=True,
            stderr=subprocess.STDOUT, timeout=5,
        )
        return Response(out.decode(errors="replace"))
    except subprocess.SubprocessError as exc:
        return Response("error: " + str(exc), status=500)


# --- Path Traversal hedefi ----------------------------------------------
@app.route("/download")
def download() -> Response:
    name = request.args.get("file", "welcome.txt")
    base = os.path.join(tempfile.gettempdir(), "etik_lab_files")
    os.makedirs(base, exist_ok=True)
    with open(os.path.join(base, "welcome.txt"), "w") as fh:
        fh.write("Herkese acik dosya.")
    # ZAFIYET: '..' filtrelenmiyor (Path Traversal).
    try:
        with open(os.path.join(base, name), "r", errors="replace") as fh:
            return Response(fh.read())
    except OSError as exc:
        return Response("error: " + str(exc), status=404)


# --- IDOR hedefi ---------------------------------------------------------
@app.route("/profile")
def profile() -> Response:
    uid = request.args.get("id", "2")
    con = sqlite3.connect(_DB_PATH)
    cur = con.cursor()
    # ZAFIYET: yetki kontrolu yok; herkes her id'yi gorebilir (IDOR).
    cur.execute("SELECT username, role, ssn FROM users WHERE id = ?", (uid,))
    row = cur.fetchone()
    con.close()
    if not row:
        return Response("bulunamadi", status=404)
    return Response("user=" + row[0] + " role=" + row[1] + " ssn=" + row[2])


# --- IDOR (path segment) hedefi -----------------------------------------
@app.route("/account/<int:uid>")
def account(uid: int) -> Response:
    con = sqlite3.connect(_DB_PATH)
    cur = con.cursor()
    # ZAFIYET: path'teki id icin yetki kontrolu yok (path-tabanli IDOR).
    cur.execute("SELECT username, role, ssn FROM users WHERE id = ?", (uid,))
    row = cur.fetchone()
    con.close()
    if not row:
        return Response("bulunamadi", status=404)
    return Response("account user=" + row[0] + " role=" + row[1] + " ssn=" + row[2])


# --- SSRF hedefi ---------------------------------------------------------
@app.route("/fetch")
def fetch() -> Response:
    url = request.args.get("url", "")
    # ZAFIYET: sunucu, kullanicinin verdigi herhangi bir URL'yi ceker (SSRF).
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
            return Response(resp.read(200).decode(errors="replace"))
    except Exception as exc:  # noqa: BLE001
        return Response("error: " + str(exc), status=500)


# --- XXE hedefi ----------------------------------------------------------
@app.route("/xml", methods=["POST"])
def xml_endpoint() -> Response:
    data = request.get_data(as_text=True)
    # ZAFIYET: dis varliklar (external entities) cozumleniyor (XXE).
    # Egitim icin basitlestirilmis bir entity cozumleyici kullaniyoruz.
    try:
        m = re.search(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"', data)
        if m:
            entity, uri = m.group(1), m.group(2)
            content = ""
            if uri.startswith("file://"):
                path = uri[len("file://"):]
                with open(path, "r", errors="replace") as fh:
                    content = fh.read(300)
            elif uri.startswith(("http://", "https://")):
                # ZAFIYET: dis http varlik cozumleniyor (XXE -> SSRF).
                with urllib.request.urlopen(uri, timeout=5) as resp:  # noqa: S310
                    content = resp.read(300).decode(errors="replace")
            data = data.replace("&" + entity + ";", content)
        body = re.search(r"<r>(.*?)</r>", data, re.S) or \
            re.search(r"<root>(.*?)</root>", data, re.S)
        return Response(unescape(body.group(1)) if body else "no root")
    except Exception as exc:  # noqa: BLE001
        return Response("error: " + str(exc), status=500)


# --- Open Redirect hedefi ------------------------------------------------
@app.route("/redirect")
def open_redirect() -> Response:
    url = request.args.get("url", "/")
    # ZAFIYET: hedef dogrulanmadan yonlendirme (Open Redirect).
    return redirect(url, code=302)


# --- CSRF hedefi ---------------------------------------------------------
@app.route("/transfer", methods=["POST"])
def transfer() -> Response:
    to = request.form.get("to", "")
    amount = request.form.get("amount", "0")
    # ZAFIYET: CSRF token'i yok; istek nereden gelirse gelsin isleniyor.
    return Response(amount + " TL '" + to + "' hesabina gonderildi (CSRF token yok!)")


# --- Insecure Deserialization hedefi ------------------------------------
@app.route("/deserialize", methods=["POST"])
def deserialize() -> Response:
    blob = request.get_data()
    # ZAFIYET: guvenilmeyen veri pickle ile aciliyor (RCE'ye yol acar).
    try:
        obj = pickle.loads(base64.b64decode(blob))  # noqa: S301
        return Response("deserialized: " + repr(obj))
    except Exception as exc:  # noqa: BLE001
        return Response("error: " + str(exc), status=500)


# --- Security Misconfiguration hedefi -----------------------------------
@app.route("/api/users")
def api_users() -> Response:
    con = sqlite3.connect(_DB_PATH)
    cur = con.cursor()
    # ZAFIYET: kimlik dogrulama yok; parola ve SSN gibi hassas alanlar
    # API'den oldugu gibi donuyor (Sensitive Data Exposure / Misconfig).
    cur.execute("SELECT username, password, role, ssn FROM users")
    rows = cur.fetchall()
    con.close()
    body = "\n".join(r[0] + ":" + r[1] + ":" + r[2] + ":" + r[3] for r in rows)
    return Response(body, mimetype="text/plain")


# --- SSTI (Server-Side Template Injection) hedefi -----------------------
@app.route("/greet")
def greet() -> Response:
    name = request.args.get("name", "misafir")
    # ZAFIYET: kullanici girdisi sablon dizesine gomuluyor (SSTI).
    return Response(render_template_string("<p>Merhaba " + name + "</p>"),
                    mimetype="text/html")


# --- Host Header Injection hedefi ---------------------------------------
@app.route("/reset")
def reset() -> Response:
    # ZAFIYET: Host basligi dogrulanmadan baglantiya gomuluyor
    # (sifre sifirlama zehirlemesi / cache poisoning).
    link = "http://" + request.host + "/reset?token=abc123"
    return Response("Sifre sifirlama baglantiniz: " + link)


# --- CRLF / Response Splitting hedefi -----------------------------------
@app.route("/setlang")
def setlang() -> Response:
    lang = request.args.get("lang", "tr")
    resp = Response("Dil ayarlandi: " + lang)
    # ZAFIYET: girdi dogrudan bir cevap basligina yaziliyor (CRLF denemesi).
    # (Not: werkzeug modern surumlerde CRLF'i engelleyebilir.)
    try:
        resp.headers["Content-Language"] = lang
    except ValueError:
        pass
    return resp


def create_app() -> Flask:
    _init_db()
    return app


if __name__ == "__main__":
    # Sadece localhost'a baglanir; dis aga acilmaz.
    _init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
