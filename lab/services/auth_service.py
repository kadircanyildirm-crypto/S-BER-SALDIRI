"""
lab/services/auth_service.py - POLIGON KIMLIK HEDEFI (bilerek zayif).

Pratik alanlari:
  - Brute-force / password spraying : rate-limit ve hesap kilidi YOK.
  - Credential stuffing             : yaygin sizmis parolalar kabul edilir.
  - MFA bypass                      : OTP tahmin edilebilir (username'den turetilir).
  - Session hijacking               : oturum token'i tahmin edilebilir (md5(user)).

ASLA gercek ortamda calistirmayin. Yalnizca 127.0.0.1.
"""
from __future__ import annotations

import hashlib

from flask import Flask, jsonify, request

app = Flask(__name__)

# Kullanicilar (bazi zayif/varsayilan parolalar — stuffing/spray icin).
USERS = {
    "admin": {"password": "Admin123!", "role": "admin", "mfa": True},
    "alice": {"password": "Summer2024", "role": "user", "mfa": False},
    "bob": {"password": "password", "role": "user", "mfa": False},
    "carol": {"password": "123456", "role": "user", "mfa": False},
    "dave": {"password": "qwerty", "role": "user", "mfa": False},
}

_SESSIONS = {}  # token -> username


def _seed_demo_sessions() -> None:
    # Poligon senaryosu: canli bir admin oturumu (session-hijacking hedefi).
    # Gercek bir uygulamada admin oturum acmis olurdu; token tahmin edilebilir
    # (md5(user)[:16]) oldugu icin bu oturum calinabilir.
    _SESSIONS[_weak_token("admin")] = "admin"


def _weak_token(username: str) -> str:
    # ZAFIYET: token yalnizca kullanici adindan turetiliyor -> tahmin edilebilir.
    return hashlib.md5(username.encode()).hexdigest()[:16]


def _predictable_otp(username: str) -> str:
    # ZAFIYET: OTP deterministik; saldirgan algoritmayi bilirse hesaplar.
    return str(int(hashlib.md5(("otp:" + username).encode()).hexdigest(), 16)
               % 1000000).zfill(6)


_seed_demo_sessions()


@app.route("/")
def index():
    return jsonify(service="auth", endpoints=["/login", "/send-otp",
                   "/verify-otp", "/me"], note="Bilerek zayif kimlik hedefi")


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or request.form
    u = data.get("username", "")
    p = data.get("password", "")
    # ZAFIYET: rate-limit / hesap kilidi YOK -> brute-force + password spraying.
    rec = USERS.get(u)
    if not rec or rec["password"] != p:
        return jsonify(success=False, message="hatali kimlik"), 401
    if rec["mfa"]:
        return jsonify(success=True, mfa_required=True,
                       message="OTP gerekli (/verify-otp)")
    token = _weak_token(u)
    _SESSIONS[token] = u
    return jsonify(success=True, token=token, role=rec["role"])


@app.route("/send-otp", methods=["POST"])
def send_otp():
    data = request.get_json(silent=True) or request.form
    u = data.get("username", "")
    if u not in USERS:
        return jsonify(success=False), 404
    # Gercek hayatta OTP e-posta/SMS ile gider; burada uretildigini bildiriyoruz.
    _predictable_otp(u)
    return jsonify(success=True, message="OTP gonderildi (deterministik).")


@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    data = request.get_json(silent=True) or request.form
    u = data.get("username", "")
    otp = str(data.get("otp", ""))
    # ZAFIYET: OTP tahmin edilebilir -> MFA bypass.
    if u in USERS and otp == _predictable_otp(u):
        token = _weak_token(u)
        _SESSIONS[token] = u
        return jsonify(success=True, token=token, role=USERS[u]["role"])
    return jsonify(success=False, message="OTP hatali"), 401


@app.route("/me")
def me():
    token = request.headers.get("Authorization", "").replace("Bearer ", "") \
        or request.args.get("token", "")
    # ZAFIYET: token tahmin edilebilir -> session hijacking.
    u = _SESSIONS.get(token)
    if not u:
        return jsonify(success=False, message="gecersiz token"), 401
    return jsonify(success=True, username=u, role=USERS[u]["role"],
                   secret_note="{}'in ozel notu".format(u))


def create_app() -> Flask:
    return app


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
