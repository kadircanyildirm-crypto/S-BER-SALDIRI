"""
tests/test_scope.py - Etik omurga: kapsam (scope) ve yetki kilidi.

Bu testler aracin en kritik guvencesini dogrular: kapsam disi bir hedefe TEK
BIR istek bile gitmemeli (OutOfScopeError), yetki onayi olmadan tarama
baslamamalidir.
"""
from __future__ import annotations

import pytest

from scanner.http_client import Client
from scanner.scope import (
    AuthorizationError,
    OutOfScopeError,
    Scope,
    confirm_authorization,
)


def test_in_scope_host_allowed():
    s = Scope(["127.0.0.1", "localhost"])
    assert s.contains_host("127.0.0.1")
    assert s.contains_host("localhost")
    assert not s.is_empty()


def test_out_of_scope_host_rejected():
    s = Scope(["127.0.0.1"])
    assert not s.contains_host("example.com")


def test_wildcard_subdomain_match():
    s = Scope(["*.example.com"])
    assert s.contains_host("api.example.com")
    assert s.contains_host("example.com")
    assert not s.contains_host("evil.com")


def test_empty_scope_is_empty():
    assert Scope([]).is_empty()
    assert Scope(["   ", "# yorum"]).is_empty()


def test_assert_url_raises_out_of_scope():
    s = Scope(["127.0.0.1"])
    with pytest.raises(OutOfScopeError):
        s.assert_url("http://example.com/path")


def test_client_blocks_out_of_scope_request():
    # Kutuphane duzeyinde kilit: istemci kapsam disi hedefe istek GONDERMEZ.
    s = Scope(["127.0.0.1"])
    client = Client(s, delay=0.0)
    with pytest.raises(OutOfScopeError):
        client.get("http://example.com/")
    assert client.request_count == 0


def test_authorization_flag_allows():
    # --i-am-authorized esdegeri: onay beyan edilince yukselmez.
    s = Scope(["127.0.0.1"])
    confirm_authorization(s, "http://127.0.0.1", assume_yes=True)


def test_authorization_denied_raises(monkeypatch):
    s = Scope(["127.0.0.1"])
    monkeypatch.setattr("builtins.input", lambda *_a, **_k: "no")
    with pytest.raises(AuthorizationError):
        confirm_authorization(s, "http://127.0.0.1", assume_yes=False)
