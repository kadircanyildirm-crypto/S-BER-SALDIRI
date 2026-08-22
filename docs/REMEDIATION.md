# Açıkları Kapatma Rehberi (önce / sonra)

Tarayıcının bulduğu her açık sınıfı için pratik düzeltmeler. Örnekler Python
ağırlıklı ama ilke her dilde aynıdır. Düzelttikten sonra `python scan.py ...`
komutunu tekrar çalıştır; bulgu kaybolduysa açığı kapatmışsındır.

---

## 1) SQL Injection (CWE-89)

**Kök neden:** kullanıcı girdisinin sorguya string olarak eklenmesi.

```python
# ÖNCE (açık)
query = "SELECT * FROM users WHERE username = '" + username + "'"
cur.execute(query)

# SONRA (parametreli sorgu — güvenli)
cur.execute("SELECT * FROM users WHERE username = ?", (username,))
```

- ORM kullan (SQLAlchemy, Django ORM); ham SQL'de **daima** parametre bağla.
- Girdiyi tip/biçim olarak doğrula, en az yetkili DB kullanıcısıyla çalış.
- Hata mesajlarını kullanıcıya gösterme (bilgi sızıntısını de kapatır).

## 2) OS Command Injection (CWE-78)

**Kök neden:** girdinin shell'e verilmesi (`shell=True`).

```python
# ÖNCE (açık)
subprocess.check_output("ping " + host, shell=True)

# SONRA (argüman listesi — shell yok)
subprocess.check_output(["ping", "-c", "1", host])  # host yine de doğrulanmalı
import ipaddress; ipaddress.ip_address(host)         # örn. sadece IP kabul et
```

- Mümkünse harici komut yerine dil kütüphanesi kullan.
- Girdiyi katı allow-list ile doğrula; `; | & $() \`\`` gibi karakterleri reddet.

## 2b) Template Injection — SSTI (CWE-1336)

**Kök neden:** kullanıcı girdisinin şablon **dizesine** gömülmesi.

```python
# ÖNCE (açık): girdi şablonun parçası oluyor -> RCE'ye kadar gider
render_template_string("<p>Merhaba " + name + "</p>")

# SONRA: sabit şablon + veri bağlama (autoescape açık)
render_template_string("<p>Merhaba {{ name }}</p>", name=name)
```

- Kullanıcıya asla şablon sözdizimi işletme; mümkünse sandbox'lı motor kullan.

## 2c) NoSQL / LDAP / XPath Injection (CWE-943 / 90 / 643)

Aynı ilke: sorgu dilini girdiden **ayır**.

```python
# NoSQL (Mongo) — ÖNCE: operatör enjeksiyonuna açık
db.users.find({"user": req["user"], "pass": req["pass"]})
# SONRA: tipi zorla (string bekle), $-operatörlerini reddet
assert isinstance(req["user"], str) and isinstance(req["pass"], str)

# LDAP: filtre metakarakterlerini kaçışla (RFC 4515): ( ) * \ NUL
# XPath: parametreli/precompiled ifade kullan, girdiyi değere bağla
```

## 3) Reflected / Stored XSS (CWE-79)

**Kök neden:** kullanıcı verisinin kaçış yapılmadan HTML'e basılması.

```python
# ÖNCE (açık)
return "<h2>Sonuc: " + q + "</h2>"

# SONRA (bağlama göre kodlama)
import html
return "<h2>Sonuc: " + html.escape(q) + "</h2>"
```

- Otomatik kaçış yapan şablon motoru kullan (Jinja2 autoescape, React JSX).
- `Content-Security-Policy` uygula (bkz. §7). Çerezlere `HttpOnly` ver.
- JS bağlamında `JSON.stringify`, URL bağlamında URL-encode kullan.

## 4) Path Traversal / LFI (CWE-22)

**Kök neden:** kullanıcı kontrollü yolun doğrulanmadan kullanılması.

```python
# ÖNCE (açık)
open(os.path.join(base, request.args["file"]))

# SONRA (kök dizin doğrulaması)
import os
base = os.path.realpath("/var/app/files")
target = os.path.realpath(os.path.join(base, request.args["file"]))
if not target.startswith(base + os.sep):
    abort(400)                      # kök dışına çıkmayı reddet
open(target)
```

- En güvenlisi: dosyayı bir **allow-list** (izinli adlar/ID) üzerinden seç.

## 4b) SSRF — Server-Side Request Forgery (CWE-918)

**Kök neden:** sunucunun, kullanıcı kontrollü bir URL'yi doğrulamadan çekmesi.

```python
# ÖNCE (açık)
requests.get(request.args["url"])

# SONRA (şema + host allow-list + iç IP engeli)
from urllib.parse import urlparse
import ipaddress, socket
u = urlparse(request.args["url"])
if u.scheme not in ("http", "https"): abort(400)
ip = ipaddress.ip_address(socket.gethostbyname(u.hostname))
if ip.is_private or ip.is_loopback or ip.is_link_local: abort(400)  # 169.254.169.254 vb.
if u.hostname not in ALLOWED_HOSTS: abort(400)
requests.get(u.geturl(), allow_redirects=False)   # yönlendirmeleri takip etme
```

- Bulut ortamında metadata servisini (`169.254.169.254`) mutlaka engelle.

## 4c) XXE — XML External Entity (CWE-611)

**Kök neden:** XML ayrıştırıcının dış varlıkları/DTD'yi işlemesi.

```python
# ÖNCE (açık): standart XML ayrıştırıcı dış varlıkları çözebilir
import xml.etree.ElementTree as ET
ET.fromstring(user_xml)

# SONRA (güvenli): defusedxml ile dış varlıklar kapalı
from defusedxml.ElementTree import fromstring
fromstring(user_xml)     # DTD/entity/bomba saldırılarına kapalı
```

- Java: `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`
- .NET: `XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit`
- Mümkünse XML yerine JSON kabul et.

## 5) Open Redirect (CWE-601)

```python
# ÖNCE (açık)
return redirect(request.args["url"])

# SONRA (yalnızca iç, göreli yollara izin ver)
nxt = request.args.get("next", "/")
if not nxt.startswith("/") or nxt.startswith("//"):
    nxt = "/"
return redirect(nxt)
```

- Tam dış URL kabul etme; gerekiyorsa host allow-list ile doğrula.

## 6) CSRF (CWE-352)

- Her **durum-değiştiren** istekte sunucu-doğrulamalı CSRF token kullan
  (Flask-WTF `CSRFProtect`, Django `{% csrf_token %}`, `SameSite=Lax/Strict`).

```python
from flask_wtf import CSRFProtect
CSRFProtect(app)     # tüm POST/PUT/DELETE'lerde token zorunlu olur
```

## 7) Eksik Güvenlik Başlıkları (CWE-693)

```python
@app.after_request
def secure_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp
```

## 8) Çerez Bayrakları (CWE-1004)

```python
resp.set_cookie("session", value, httponly=True, secure=True, samesite="Lax")
```

## 9) Bilgi Sızıntısı / Sürüm İfşası (CWE-200 / 209)

- Üretimde `debug=False`; kullanıcıya genel hata sayfası göster, detayı **logla**.
- `Server` / `X-Powered-By` gibi sürüm başlıklarını gizle (ör. ters proxy'de sil).

## 10) Hassas Dosya İfşası (CWE-538)

- `.git/`, `.env`, `*.bak`, `*.sql`, yedek arşivleri **web kökünden** kaldır.
- Web sunucusunda gizli dosyalara erişimi engelle (deny rules).

## 11) TLS / HTTPS (CWE-319 / 295)

- HTTPS'e geç, HTTP'yi 301 ile HTTPS'e yönlendir, HSTS uygula.
- TLS 1.2+ zorunlu kıl; sertifikayı otomatik yenile (ACME/Let's Encrypt).

## 12) CORS Yanlış Yapılandırması (CWE-942)

```python
# ÖNCE (açık): gelen Origin aynen yansıtılıyor
resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "*")
resp.headers["Access-Control-Allow-Credentials"] = "true"

# SONRA (allow-list)
origin = request.headers.get("Origin", "")
if origin in {"https://app.example", "https://admin.app.example"}:
    resp.headers["Access-Control-Allow-Origin"] = origin
    resp.headers["Access-Control-Allow-Credentials"] = "true"
```

- Kimlik bilgili isteklerde `ACAO: *` kullanma; `null` origin'i kabul etme.

## 13) Riskli HTTP Metodları (CWE-650)

- Kullanılmayan metodları kapat; `TRACE`'i devre dışı bırak (XST).
- `PUT`/`DELETE`'i yalnızca kimlik doğrulamalı API uçlarında aç.

```nginx
# nginx örneği: yalnızca GET/POST/HEAD'e izin ver
if ($request_method !~ ^(GET|POST|HEAD)$) { return 405; }
```

## 14) CRLF / HTTP Response Splitting (CWE-113)

- Başlığa/URL'ye yazılan girdilerden `\r` ve `\n` karakterlerini kaldır.
- Framework'ün güvenli başlık API'sini kullan (elle string birleştirme yapma).

## 15) Host Header Injection (CWE-644)

- Gelen `Host` başlığına güvenme; bir **allow-list** ile doğrula.
- Şifre-sıfırlama gibi mutlak bağlantıları **yapılandırılmış** sabit alan adından üret.

```python
ALLOWED_HOSTS = {"app.example", "www.app.example"}
if request.host not in ALLOWED_HOSTS: abort(400)
reset_link = "https://app.example/reset?token=" + token   # Host'tan üretme
```

## 16) Clickjacking (CWE-1021)

```
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
```

## 17) Dizin Listeleme (CWE-548)

- Apache: `Options -Indexes` · nginx: `autoindex off`.

## 18) GraphQL Introspection (CWE-200)

- Üretimde introspection'ı kapat; sorgu derinlik/karmaşıklık limiti uygula.

## 19) Varsayılan / Zayıf Kimlik Bilgileri (CWE-1392)

- Varsayılan hesapları kaldır/kilitle; güçlü parola politikası + rate-limit + MFA.

---

### Genel ilke
Girdiyi **doğrula** (allow-list), çıktıyı **bağlama göre kodla**, işlemleri **en az
yetki** ile yap, hataları **sızdırma**. Bu dört ilke, listedeki açıkların
çoğunu kaynağında kapatır.
