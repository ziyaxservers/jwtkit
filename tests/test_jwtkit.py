import io
import json

import pytest

import jwtkit as jk


def make_token(secret="s3cret", alg="HS256", payload=None):
    header = {"alg": alg, "typ": "JWT"}
    h = jk.b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = jk.b64url_encode(json.dumps(payload or {"sub": "1"}, separators=(",", ":")).encode())
    s = jk.sign(f"{h}.{p}".encode(), secret, alg)
    return f"{h}.{p}.{s}"


# --- base64url -------------------------------------------------------------

def test_b64url_round_trip():
    raw = b"\x00\x01\x02hello\xff"
    assert jk.b64url_decode(jk.b64url_encode(raw)) == raw


def test_b64url_encode_has_no_padding():
    assert "=" not in jk.b64url_encode(b"abc")


# --- split / parse ---------------------------------------------------------

def test_split_requires_three_parts():
    with pytest.raises(ValueError):
        jk.split("only.two")


def test_parse_decodes_header_and_payload():
    tok = make_token(payload={"sub": "42", "role": "admin"})
    header, payload, sig = jk.parse(tok)
    assert header["alg"] == "HS256"
    assert payload["role"] == "admin"
    assert isinstance(sig, bytes) and sig


def test_parse_rejects_garbage():
    with pytest.raises(ValueError):
        jk.parse("notbase64.alsonot.nope")


# --- sign / verify ---------------------------------------------------------

def test_sign_is_deterministic():
    a = jk.sign(b"x.y", "k", "HS256")
    b = jk.sign(b"x.y", "k", "HS256")
    assert a == b


def test_verify_accepts_correct_secret():
    assert jk.verify(make_token("hunter2"), "hunter2") is True


def test_verify_rejects_wrong_secret():
    assert jk.verify(make_token("hunter2"), "wrong") is False


def test_verify_rejects_non_hmac_alg():
    tok = make_token()
    # swap header alg to RS256 by rebuilding only the header segment
    _, payload, _ = jk.parse(tok)
    h = jk.b64url_encode(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = tok.split(".")[1]
    forged = f"{h}.{p}.{tok.split('.')[2]}"
    with pytest.raises(ValueError):
        jk.verify(forged, "x")


# --- _ts -------------------------------------------------------------------

def test_ts_absent_key():
    assert jk._ts({}, "exp") == ""


def test_ts_past_exp_is_expired():
    assert "expired" in jk._ts({"exp": 1}, "exp")


# --- read_token ------------------------------------------------------------

def test_read_token_plain():
    assert jk.read_token("  a.b.c  ") == "a.b.c"


def test_read_token_from_file(tmp_path):
    f = tmp_path / "t.jwt"
    f.write_text("a.b.c\n", encoding="utf-8")
    assert jk.read_token("@" + str(f)) == "a.b.c"


def test_read_token_from_stdin(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("a.b.c\n"))
    assert jk.read_token("-") == "a.b.c"


# --- CLI integration -------------------------------------------------------

def test_main_verify_exit_codes(capsys):
    tok = make_token("topsecret")
    assert jk.main(["verify", tok, "topsecret"]) == 0
    assert jk.main(["verify", tok, "nope"]) == 1


def test_main_forge_produces_verifiable_token(capsys):
    tok = make_token("orig")
    assert jk.main(["forge", tok, "newsecret", "--set", "admin=true"]) == 0
    forged = capsys.readouterr().out.strip()
    header, payload, _ = jk.parse(forged)
    assert payload["admin"] is True
    assert jk.verify(forged, "newsecret") is True
