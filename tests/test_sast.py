"""
tests/test_sast.py - Statik kod analizinin bilinen tehlikeli desenleri
yakaladigini ve temiz kodda yanlis-pozitif uretmedigini dogrular.
"""
from __future__ import annotations

from sast.engine import scan_path

VULN_PY = '''\
import os, subprocess, hashlib, pickle


def run(cmd):
    os.system("ping " + cmd)
    subprocess.call(cmd, shell=True)
    eval(cmd)


def q(uid):
    cur.execute("SELECT * FROM u WHERE id=" + uid)


password = "supersecret123"
h = hashlib.md5(b"x")
data = pickle.loads(blob)
AKIA_KEY = "AKIAIOSFODNN7EXAMPLE"
'''

VULN_JS = '''\
const cp = require('child_process');
document.getElementById('a').innerHTML = userInput;
eval(userData);
'''

CLEAN_PY = '''\
def add(a, b):
    """Iki sayiyi toplar."""
    return a + b


def greet(name):
    return "Merhaba, " + name
'''

# Ornek dosyalarda GERCEKTEN tetiklenen kurallar (calistirilarak dogrulandi).
EXPECTED_IDS = {
    "sast:py-cmd-ossystem",
    "sast:py-cmd-shell",
    "sast:py-eval",
    "sast:py-pickle",
    "sast:crypto-md5-sha1",
    "sast:secret-aws",
    "sast:secret-password",
    "sast:py-sqli-format",
    "sast:sql-strconcat",
    "sast:js-eval",
    "sast:js-xss-innerhtml",
}


def test_sast_detects_known_vulns(tmp_path):
    (tmp_path / "vuln.py").write_text(VULN_PY, encoding="utf-8")
    (tmp_path / "vuln.js").write_text(VULN_JS, encoding="utf-8")
    result = scan_path(str(tmp_path))
    found = {f.check_id for f in result.findings}
    missing = EXPECTED_IDS - found
    assert not missing, "SAST su kurallari kacirdi: {}".format(sorted(missing))


def test_sast_flags_aws_key_as_critical(tmp_path):
    (tmp_path / "vuln.py").write_text(VULN_PY, encoding="utf-8")
    result = scan_path(str(tmp_path))
    aws = [f for f in result.findings if f.check_id == "sast:secret-aws"]
    assert aws and aws[0].severity == "Critical"


def test_sast_clean_file_no_high_severity(tmp_path):
    (tmp_path / "clean.py").write_text(CLEAN_PY, encoding="utf-8")
    result = scan_path(str(tmp_path))
    high = [f for f in result.findings if f.severity in ("Critical", "High")]
    assert not high, "Temiz dosyada yanlis-pozitif: {}".format(
        [f.check_id for f in high])


def test_sast_finding_has_file_line_ref(tmp_path):
    (tmp_path / "vuln.py").write_text(VULN_PY, encoding="utf-8")
    result = scan_path(str(tmp_path))
    assert result.findings
    # Her SAST bulgusu 'dosya:satir' referansi tasimali.
    assert all(":" in f.url for f in result.findings)
