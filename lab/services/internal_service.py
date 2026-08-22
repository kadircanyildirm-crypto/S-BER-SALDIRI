"""
lab/services/internal_service.py - POLIGON IC SERVISI (SSRF hedefi).

"Yalnizca ic agdan erisilmeli" varsayilan bir servis; poligonda web hedefinin
SSRF ucu (/fetch) uzerinden erisilir. Sahte bir bulut metadata/IAM ucu icerir
-> SSRF -> gecici kimlik bilgisi calma -> bulut ele gecirme ZINCIRI pratigi.

Tamamen sahte/kapali devre veridir. Yalnizca 127.0.0.1.
"""
from __future__ import annotations

from flask import Flask, Response, jsonify

app = Flask(__name__)

# Sahte gecici IAM kimlik bilgileri (kapali devre; gercek degil).
_FAKE_IAM = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIA-LAB-FAKE-EXAMPLE",
    "SecretAccessKey": "labFAKEsecretDoNotUseExample0000000000",
    "Token": "FAKE-SESSION-TOKEN-lab-internal-metadata",
    "Expiration": "2099-01-01T00:00:00Z",
}


@app.route("/")
def index():
    return jsonify(service="internal",
                   note="Ic servis: disaridan erisilmemeli (SSRF hedefi)")


# Sahte bulut metadata servisi (AWS IMDS taklidi)
@app.route("/latest/meta-data/")
def meta_root():
    return Response("ami-id\ninstance-id\niam/\nhostname\n", mimetype="text/plain")


@app.route("/latest/meta-data/iam/security-credentials/")
def iam_list():
    return Response("lab-admin-role", mimetype="text/plain")


@app.route("/latest/meta-data/iam/security-credentials/lab-admin-role")
def iam_creds():
    # SSRF -> buraya ulasilirsa gecici IAM kimlik bilgisi "calinir".
    return jsonify(_FAKE_IAM)


# Ic yonetim ucu (yalnizca ic agdan erisilmeli varsayimi)
@app.route("/admin/users")
def admin_users():
    return jsonify(users=[
        {"user": "admin", "role": "admin", "api_key": "LAB-INTERNAL-APIKEY-123"},
        {"user": "svc-backup", "role": "service", "api_key": "LAB-BACKUP-KEY-456"},
    ])


def create_app() -> Flask:
    return app


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002)
