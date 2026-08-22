"""
sast/rules.py - Statik kaynak kod analizi (SAST) kural seti.

Her kural, tehlikeli bir kod desenini regex ile yakalar. SAST desen-tabanli
oldugu icin cogu bulgu "Olasi" guvenindedir: gercek risk baglama gore degisir,
elle dogrulanmalidir. Yine de bu desenler, gozden gecirilmesi gereken yerleri
hizla ortaya cikarir.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Tuple

# Dil gruplari (dosya uzantilarina gore)
PY = ("py",)
JS = ("js", "jsx", "ts", "tsx", "mjs", "cjs")
PHP = ("php", "php5", "phtml")
JAVA = ("java",)
RUBY = ("rb",)
GO = ("go",)
TPL = ("html", "htm", "jinja", "jinja2", "j2", "twig", "erb", "ejs", "hbs")
ANY = ("*",)


@dataclass
class Rule:
    id: str
    title: str
    severity: str          # Critical/High/Medium/Low/Info
    pattern: str           # regex (derlenir)
    langs: Tuple[str, ...]
    cwe: str
    remediation: str
    confidence: str = "Olasi"
    _rx: "re.Pattern" = field(default=None, repr=False)

    def compiled(self) -> "re.Pattern":
        if self._rx is None:
            self._rx = re.compile(self.pattern)
        return self._rx


# ---------------------------------------------------------------------------
# KURALLAR
# ---------------------------------------------------------------------------
RULES: List[Rule] = [
    # --- SQL Injection ---
    Rule("py-sqli-format", "SQL: string birlestirme/format ile sorgu", "High",
         r"(execute|executemany|cursor\.execute)\s*\(\s*(f?['\"].*(SELECT|INSERT|UPDATE|DELETE).*['\"]\s*(%|\+|\.format)|['\"].*['\"]\s*\+)",
         PY, "CWE-89",
         "Parametreli sorgu kullanin: execute(sql, (param,)). Girdiyi asla stringe gomeyin."),
    Rule("py-sqli-fstring", "SQL: f-string icinde sorgu", "High",
         r"(execute|raw|extra)\s*\(\s*f['\"].*(SELECT|INSERT|UPDATE|DELETE|WHERE).*\{",
         PY, "CWE-89", "Parametreli sorgu / ORM kullanin."),
    Rule("js-sqli-concat", "SQL: sorguya string birlestirme (Node)", "High",
         r"\.(query|execute)\s*\(\s*[`'\"].*(SELECT|INSERT|UPDATE|DELETE).*[`'\"]\s*\+|\$\{.*\}.*(SELECT|INSERT|UPDATE|DELETE)",
         JS, "CWE-89", "Parametreli sorgu (prepared statement) / query builder kullanin."),
    Rule("sql-strconcat", "SQL: sorgu dizesine string birlestirme (degisken)", "High",
         r"['\"][^'\"]*(SELECT|INSERT INTO|UPDATE|DELETE FROM|WHERE|FROM)\b[^'\"]*['\"]\s*\+\s*\w",
         PY + JS + JAVA + PHP, "CWE-89",
         "Sorguyu parametreli olustur (prepared statement); degiskeni stringe ekleme."),
    Rule("php-sqli", "SQL: PHP sorguya degisken gomme", "High",
         r"(mysqli_query|->query|mysql_query)\s*\(.*\$_(GET|POST|REQUEST|COOKIE)",
         PHP, "CWE-89", "PDO prepared statements kullanin."),

    # --- OS Command Injection ---
    Rule("py-cmd-shell", "Komut: subprocess shell=True", "High",
         r"(subprocess\.(call|run|Popen|check_output|check_call))\s*\([^)]*shell\s*=\s*True",
         PY, "CWE-78", "shell=True kullanmayin; komutu arguman listesi olarak verin."),
    Rule("py-cmd-ossystem", "Komut: os.system / os.popen", "High",
         r"\bos\.(system|popen)\s*\(",
         PY, "CWE-78", "os.system yerine subprocess'i argüman listesiyle kullanin."),
    Rule("py-eval", "Kod calistirma: eval/exec", "High",
         r"\b(eval|exec)\s*\(",
         PY, "CWE-95", "eval/exec kullanmayin; guvenli ayristirma (ast.literal_eval vb.) tercih edin."),
    Rule("js-cmd-exec", "Komut: child_process.exec", "High",
         r"child_process\.(exec|execSync)\s*\(",
         JS, "CWE-78", "exec yerine execFile/spawn kullanip argumanlari ayri verin."),
    Rule("js-eval", "Kod calistirma: eval / new Function", "High",
         r"\beval\s*\(|new\s+Function\s*\(",
         JS, "CWE-95", "eval/new Function kullanmayin."),
    Rule("php-cmd", "Komut: PHP system/exec/passthru", "High",
         r"\b(system|exec|passthru|shell_exec|popen|proc_open)\s*\(",
         PHP, "CWE-78", "Kullanici girdisini shell'e gecirmeyin; escapeshellarg kullanin veya hic cagirmayin."),
    Rule("java-cmd", "Komut: Runtime.exec / ProcessBuilder", "High",
         r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(",
         JAVA, "CWE-78", "Girdiyi dogrulayin; kabuk yerine dogrudan program+arguman calistirin."),

    # --- SSTI ---
    Rule("py-ssti", "SSTI: render_template_string + birlestirme", "Critical",
         r"render_template_string\s*\(\s*[^)]*(\+|%|\.format|f['\"])",
         PY, "CWE-1336", "Sabit sablon + veri baglama kullanin; girdiyi sablon dizesine gomeyin."),

    # --- XSS ---
    Rule("js-xss-innerhtml", "XSS: innerHTML/outerHTML atamasi", "Medium",
         r"\.(innerHTML|outerHTML)\s*=",
         JS, "CWE-79", "textContent kullanin veya guvenli sanitize (DOMPurify) uygulayin."),
    Rule("js-xss-docwrite", "XSS: document.write", "Medium",
         r"document\.write(ln)?\s*\(",
         JS, "CWE-79", "document.write kullanmayin; DOM API + kacis kullanin."),
    Rule("react-xss", "XSS: dangerouslySetInnerHTML", "Medium",
         r"dangerouslySetInnerHTML",
         JS, "CWE-79", "Kullanici HTML'ini basmadan once sanitize edin (DOMPurify)."),
    Rule("php-xss-echo", "XSS: echo ile dogrudan girdi basma", "Medium",
         r"\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE)",
         PHP, "CWE-79", "Ciktiyi htmlspecialchars() ile kodlayin."),
    Rule("tpl-jinja-safe", "XSS: sablonda |safe / autoescape kapali", "Medium",
         r"\|\s*safe\b|autoescape\s*(=|:)\s*(false|False|off)",
         TPL, "CWE-79", "|safe kullanmaktan kacinin; autoescape'i acik tutun."),

    # --- Deserialization ---
    Rule("py-pickle", "Deserialization: pickle/yaml.load", "High",
         r"\bpickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)",
         PY, "CWE-502", "Guvenilmeyen veride pickle kullanmayin; yaml.safe_load kullanin."),
    Rule("php-unserialize", "Deserialization: PHP unserialize", "High",
         r"\bunserialize\s*\(",
         PHP, "CWE-502", "Guvenilmeyen veride unserialize kullanmayin; JSON tercih edin."),
    Rule("java-deser", "Deserialization: ObjectInputStream", "High",
         r"new\s+ObjectInputStream\s*\(",
         JAVA, "CWE-502", "Guvenilmeyen veride Java serilesmesi kullanmayin."),

    # --- XXE ---
    Rule("py-xxe", "XXE: guvensiz XML ayristirici", "High",
         r"etree\.(parse|fromstring)|xml\.dom\.minidom|xml\.sax\.",
         PY, "CWE-611", "defusedxml kullanin; dis varlik/DTD islemeyi kapatin."),
    Rule("java-xxe", "XXE: XML factory (secure processing yok)", "High",
         r"DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|XMLInputFactory\.newInstance",
         JAVA, "CWE-611", "FEATURE_SECURE_PROCESSING acin; disallow-doctype-decl uygulayin."),

    # --- SSRF ---
    Rule("py-ssrf", "SSRF: kullanici URL'sini sunucu cekiyor", "Medium",
         r"(requests\.(get|post|put)|urllib\.request\.urlopen|httpx\.(get|post))\s*\([^)]*(request\.(args|form|values|GET|POST|json)|flask\.request)",
         PY, "CWE-918", "Cikis URL'lerini allow-list ile sinirlayin; ic IP araliklarini engelleyin."),

    # --- Path Traversal ---
    Rule("py-pathtrav", "Path Traversal: kullanici girdisiyle dosya acma", "Medium",
         r"open\s*\(\s*[^)]*(request\.(args|form|values|GET|POST|files)|flask\.request)",
         PY, "CWE-22", "Dosya adini allow-list ile sinirlayin; realpath ile kok dizini dogrulayin."),
    Rule("js-pathtrav", "Path Traversal: fs + istek parametresi", "Medium",
         r"fs\.(readFile|readFileSync|createReadStream)\s*\([^)]*(req\.(query|params|body))",
         JS, "CWE-22", "Yolu dogrulayin (path.resolve + kok dizin kontrolu)."),

    # --- Zayif Kripto ---
    Rule("crypto-md5-sha1", "Zayif kripto: MD5/SHA1", "Medium",
         r"\b(md5|sha1)\s*\(|hashlib\.(md5|sha1)\s*\(|MessageDigest\.getInstance\(\s*['\"](MD5|SHA-1)['\"]",
         PY + JS + JAVA + PHP, "CWE-327",
         "Parolalar icin bcrypt/scrypt/Argon2; butunluk icin SHA-256+ kullanin."),
    Rule("crypto-des-ecb", "Zayif kripto: DES / ECB modu", "Medium",
         r"\bDES\b|/ECB/|MODE_ECB|AES/ECB",
         ANY, "CWE-327", "AES-GCM gibi kimlik-dogrulamali sifreleme kullanin."),
    Rule("weak-random", "Guvenlik icin zayif rastgelelik", "Low",
         r"\bMath\.random\s*\(|\brandom\.random\s*\(|\brandom\.randint\s*\(",
         PY + JS, "CWE-330",
         "Guvenlik icin secrets (Python) / crypto.randomBytes (Node) kullanin."),

    # --- Yanlis Yapilandirma ---
    Rule("debug-on", "Yanlis yapilandirma: DEBUG acik", "Medium",
         r"DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|FLASK_DEBUG\s*=\s*1",
         PY, "CWE-489", "Uretimde DEBUG kapali olmali."),
    Rule("tls-verify-off", "TLS dogrulamasi kapali", "High",
         r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(0|false)",
         PY + JS + GO + PHP, "CWE-295", "TLS sertifika dogrulamasini kapatmayin."),
    Rule("cors-wildcard", "CORS: * origin + credentials", "Medium",
         r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*",
         ANY, "CWE-942", "Origin'i allow-list ile dogrulayin; credentials ile * kullanmayin."),
    Rule("csrf-disabled", "CSRF korumasi kapatilmis", "Medium",
         r"csrf\s*=\s*False|WTF_CSRF_ENABLED\s*=\s*False|@csrf_exempt|csrfProtection?\s*:\s*false",
         PY + JS, "CWE-352", "Durum-degistiren isteklerde CSRF korumasini acik tutun."),

    # --- Sabit Kodlanmis Sirlar ---
    Rule("secret-password", "Sabit kodlanmis parola/sir", "High",
         r"(password|passwd|pwd|secret|api[_-]?key|apikey|token|access[_-]?key)\s*[:=]\s*['\"][^'\"]{6,}['\"]",
         ANY, "CWE-798",
         "Sirlari koda gommeyin; ortam degiskeni / gizli yonetici (vault) kullanin.",
         "Olasi"),
    Rule("secret-aws", "AWS erisim anahtari (AKIA...)", "Critical",
         r"AKIA[0-9A-Z]{16}",
         ANY, "CWE-798", "Anahtari hemen iptal edin ve gizli yoneticiye tasiyin.", "Kesin"),
    Rule("secret-private-key", "Ozel anahtar blogu", "Critical",
         r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
         ANY, "CWE-798", "Ozel anahtari depodan cikarin ve iptal edin.", "Kesin"),
    Rule("secret-jwt-hardcoded", "Sabit JWT/HMAC sirri", "High",
         r"(jwt|hmac|sign)[^\n]{0,40}(secret|key)\s*[:=]\s*['\"][^'\"]{6,}['\"]",
         ANY, "CWE-798", "JWT sirrini ortam degiskeninden okuyun; koda gommeyin.", "Olasi"),
]
