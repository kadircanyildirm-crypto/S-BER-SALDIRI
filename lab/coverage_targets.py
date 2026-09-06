"""
lab/coverage_targets.py - KAPSAM TAMAMLAYICI POLIGON HEDEFI (bilerek zayif).

Ana demo hedefi (vulnerable_app) enjeksiyon/erisim sinifina odaklidir; bu app
ise geri kalan kontrol siniflarini (yapilandirma, kesif, baslik, sir sizintisi,
NoSQL/LDAP/XPath enjeksiyonu, mass-assignment...) test edilebilir kilmak icin
her biri icin GERCEKTEN tetiklenebilir bir uc barindirir.

Kapali devre: yalnizca 127.0.0.1. ASLA gercek ortamda calistirmayin.
"""
from __future__ import annotations

import base64
import json

from flask import Flask, jsonify, make_response, request

app = Flask(__name__)


def _b64url(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


# alg=none JWT (imzasiz) + exp claim'i yok -> jwt kontrolu icin.
_JWT_NONE = _b64url({"alg": "none", "typ": "JWT"}) + "." \
    + _b64url({"user": "admin", "role": "admin"}) + "."

INDEX_HTML = """<!doctype html><html><head><title>Kapsam Hedefi</title>
<script src="/static/leak.js"></script></head><body>
<h1>Kapsam tamamlayici hedef</h1>
<ul>
  <li><a href="/setcookie">cerez</a></li>
  <li><a href="/debug">debug</a></li>
  <li><a href="/api/data">api-data</a></li>
  <li><a href="/api/token">api-token</a></li>
  <li><a href="/files/">files</a></li>
  <li><a href="/mongo?q=test">mongo</a></li>
  <li><a href="/ldap?u=test">ldap</a></li>
  <li><a href="/xpath?x=test">xpath</a></li>
  <li><a href="/reflect?ref=test">reflect</a></li>
  <li><a href="/parked">parked</a></li>
  <li><a href="/oldstack">oldstack</a></li>
  <li><a href="/upload">upload</a></li>
</ul>
<form method="post" action="/admin-login">
  <input name="username" value="">
  <input name="password" type="password" value="">
  <input type="submit" value="giris">
</form>
<form method="post" action="/redeem">
  <input name="code" value="PROMO">
  <input type="submit" value="redeem">
</form>
<script>
  // ZAFIYET (websocket): sifrelenmemis ws:// kullanimi (Origin dogrulamasi belirsiz)
  try { var s = new WebSocket("ws://127.0.0.1:9/live"); } catch (e) {}
</script>
</body></html>"""


@app.route("/", methods=["GET", "PUT", "DELETE"])
def index():
    # ZAFIYET (methods): kok, durum-degistiren PUT/DELETE metodlarina acik.
    return INDEX_HTML


@app.route("/static/leak.js")
def leak_js():
    # ZAFIYET (js_secrets): frontend JS'te sabit-kodlanmis AWS erisim anahtari.
    body = 'const AWS_KEY = "AKIAZ3NB7Q2K9WD4FR6T";\nexport default AWS_KEY;\n'
    resp = make_response(body)
    resp.headers["Content-Type"] = "application/javascript"
    return resp


@app.route("/setcookie")
def setcookie():
    # ZAFIYET (cookies): HttpOnly/SameSite bayraklari olmadan cerez.
    resp = make_response("<html><body>cerez ayarlandi</body></html>")
    resp.set_cookie("session_pref", "tr")  # bayrak yok
    return resp


@app.route("/debug")
def debug():
    # ZAFIYET (info): ayrintili hata/stack-trace ifsasi.
    return ("<pre>Traceback (most recent call last):\n"
            '  File "app.py", line 42, in handler\n'
            "    raise ValueError('db baglanti hatasi')\n"
            "ValueError: db baglanti hatasi</pre>")


@app.route("/api/data")
def api_data():
    # ZAFIYET (cors): gelen Origin aynen yansitiliyor + credentials acik.
    resp = jsonify(ok=True)
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/api/token")
def api_token():
    # ZAFIYET (jwt): alg=none + exp yok token'i cevap govdesinde sizar.
    return jsonify(token=_JWT_NONE)


@app.route("/files/")
def files():
    # ZAFIYET (dirlisting): autoindex benzeri dizin listeleme.
    return ("<html><head><title>Index of /files/</title></head><body>"
            "<h1>Index of /files/</h1><a href='../'>Parent Directory</a>"
            "<a href='backup.sql'>backup.sql</a></body></html>")


@app.route("/.env")
def dotenv():
    # ZAFIYET (exposure): hassas ortam dosyasi disaridan erisilebilir.
    return ("APP_KEY=base64:Zm9vYmFy\nDB_PASSWORD=s3cr3tpw\n"
            "API_KEY=sk_test_placeholder\n")


@app.route("/graphql", methods=["POST", "GET"])
def graphql():
    # ZAFIYET (graphql / graphql_injection): introspection acik + alan onerisi +
    # arguman enjeksiyonunda arka-uc hatasi + sinirsiz batch.
    j = request.get_json(silent=True)
    if isinstance(j, list):  # sorgu yigini (batch) kabul ediliyor
        return jsonify([{"data": {"__typename": "Query"}} for _ in j])
    q = ""
    if isinstance(j, dict):
        q = str(j.get("query", ""))
    if not q:
        q = request.get_data(as_text=True) or request.args.get("query", "")
    ql = q.lower()
    if "__schema" in ql:  # introspection acik -> sema sizar
        return jsonify(data={"__schema": {"queryType": {"name": "Query"},
                                          "types": [{"name": "User"}]}})
    if "usr" in ql:       # alan onerisi -> sema sizintisi
        return jsonify(errors=[{"message": 'Cannot query field "usr" on type '
                                '"Query". Did you mean "user"?'}])
    if "'" in q or "\\" in q or '"' in q:  # arguman enjeksiyonu -> DB hatasi
        return jsonify(errors=[{"message": "SQL syntax error near \"'\" at line 1"}])
    return jsonify(data={"__typename": "Query"})


@app.route("/parked")
def parked():
    # ZAFIYET (takeover): sahipsiz servis parmak izi (dangling CNAME benzeri).
    return ("<html><body><h1>404</h1>"
            "<p>There isn't a GitHub Pages site here.</p></body></html>"), 200


@app.route("/oldstack")
def oldstack():
    # ZAFIYET (cve_assess): eski/destek-disi bilesen surumu ifsa ediliyor.
    resp = make_response("<html><body>eski yigin</body></html>")
    resp.headers["X-Powered-By"] = "PHP/5.4.45"
    return resp


@app.route("/upload", methods=["GET", "POST"])
def upload():
    # ZAFIYET (defense_posture): kisitsiz dosya yukleme alani.
    if request.method == "POST":
        return jsonify(ok=True)  # tip/boyut/AV kontrolu yok
    return ("<html><body><form method='post' enctype='multipart/form-data'>"
            "<input type='file' name='f'><input type='submit'></form></body></html>")


@app.route("/redeem", methods=["POST"])
def redeem():
    # ZAFIYET (race): durum-degistiren uc; kilit/idempotency/rate-limit yok.
    return jsonify(ok=True, credited=True)


@app.route("/mongo")
def mongo():
    # ZAFIYET (nosqli): metakarakterde motor hatasi sizar.
    q = request.args.get("q", "")
    if any(ch in q for ch in "'\"{[\\"):
        return "MongoError: E11000 failed to parse: unexpected token in JSON", 500
    return jsonify(results=[])


@app.route("/ldap")
def ldap():
    # ZAFIYET (ldapi): filtre metakarakterinde LDAP hatasi sizar.
    u = request.args.get("u", "")
    if any(ch in u for ch in "*()|&"):
        return "javax.naming.LDAPException: [LDAP: error code 49 - invalid DN]", 500
    return jsonify(user=None)


@app.route("/xpath")
def xpath():
    # ZAFIYET (xpathi): tirnak/koseli parantezde XPath hatasi sizar.
    x = request.args.get("x", "")
    if any(ch in x for ch in "'\"]"):
        return "XPathException: unclosed token in expression", 500
    return jsonify(node=None)


@app.route("/reflect")
def reflect():
    # ZAFIYET (crlf): kullanici girdisi cevap basligina satirlara bolunerek
    # yaziliyor -> HTTP response splitting.
    ref = request.args.get("ref", "")
    resp = make_response("ok")
    for line in ref.split("\n"):
        line = line.strip("\r")
        if ":" in line and line.lower().startswith("x-"):
            key, val = line.split(":", 1)
            try:
                resp.headers[key.strip()] = val.strip()
            except (ValueError, TypeError):
                pass
    return resp


@app.route("/admin-login", methods=["POST"])
def admin_login():
    # ZAFIYET (defaultcreds): admin/admin varsayilan kimlik bilgisi kabul edilir.
    data = request.get_json(silent=True) or request.form
    u = data.get("username", "")
    p = data.get("password", "")
    if u == "admin" and p == "admin":
        return "<html><body>Welcome to the admin dashboard</body></html>"
    return "<html><body>hatali giris</body></html>", 200


@app.route("/api/profile", methods=["POST", "PUT", "PATCH"])
def api_profile():
    # ZAFIYET (massassign / protopollution): gelen JSON alanlari allow-list'siz
    # kabul edilip oldugu gibi yansitiliyor.
    data = request.get_json(silent=True) or {}
    return jsonify(data)


def create_app() -> Flask:
    return app


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5003)
