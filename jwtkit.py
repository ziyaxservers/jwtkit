#!/usr/bin/env python3
"""jwtkit - inspect and stress-test JSON Web Tokens.

Subcommands:
  decode   show header + payload, flag expiry and weak algorithms
  forge    re-sign a token's payload with HS256 and a chosen secret (replay test)
  none     produce an alg:none variant (test for signature-stripping bugs)
  crack    brute-force an HS256 secret from a wordlist

Pure standard library: base64 + hmac, no external JWT dependency.
Only test tokens from systems you are authorised to assess.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import datetime as dt
import hashlib
import hmac
import json
import sys

ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def split(token: str) -> tuple[str, str, str]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("a JWT has three dot-separated parts")
    return parts[0], parts[1], parts[2]


def parse(token: str) -> tuple[dict, dict, bytes]:
    h, p, s = split(token)
    try:
        header = json.loads(b64url_decode(h))
        payload = json.loads(b64url_decode(p))
    except (ValueError, json.JSONDecodeError) as e:
        raise ValueError(f"cannot decode token: {e}")
    return header, payload, b64url_decode(s)


def sign(signing_input: bytes, secret: str, alg: str) -> str:
    mac = hmac.new(secret.encode(), signing_input, ALGS[alg]).digest()
    return b64url_encode(mac)


def read_token(arg: str) -> str:
    """A token argument may be the token itself, '@file' to read a file, or '-' for stdin."""
    if arg == "-":
        return sys.stdin.read().strip()
    if arg.startswith("@"):
        with open(arg[1:], encoding="utf-8") as f:
            return f.read().strip()
    return arg.strip()


def verify(token: str, secret: str, alg: str | None = None) -> bool:
    """True iff the token's HS signature matches secret. alg defaults to the header's."""
    header, _, _ = parse(token)
    alg = alg or header.get("alg", "")
    if alg not in ALGS:
        raise ValueError(f"alg {alg!r} is not HMAC-verifiable")
    h, p, s = split(token)
    return hmac.compare_digest(sign(f"{h}.{p}".encode(), secret, alg), s)


def _ts(payload: dict, key: str) -> str:
    if key not in payload:
        return ""
    try:
        when = dt.datetime.fromtimestamp(int(payload[key]), dt.timezone.utc)
    except (ValueError, OverflowError, OSError):
        return f"  ({key}={payload[key]!r}?)"
    delta = when - dt.datetime.now(dt.timezone.utc)
    state = "expired" if (key == "exp" and delta.total_seconds() < 0) else when.isoformat()
    return f"  [{key}: {state}]"


def cmd_decode(args) -> int:
    header, payload, sig = parse(args.token)
    print("[header]")
    print(json.dumps(header, indent=2))
    print("\n[payload]")
    print(json.dumps(payload, indent=2))
    print(f"\n[signature] {len(sig)} bytes")
    alg = header.get("alg", "")
    notes = []
    if alg.lower() == "none":
        notes.append("alg is 'none' - signature is not verified")
    if alg not in ALGS and alg.lower() != "none":
        notes.append(f"algorithm {alg!r} not HMAC; asymmetric keys not checked here")
    notes += [n for n in (_ts(payload, "exp").strip(), _ts(payload, "nbf").strip(), _ts(payload, "iat").strip()) if n]
    if args.secret is not None and alg in ALGS:
        h, p, s = split(args.token)
        ok = hmac.compare_digest(sign(f"{h}.{p}".encode(), args.secret, alg), s)
        notes.append(f"HS signature with given secret: {'VALID' if ok else 'invalid'}")
    if notes:
        print("\n[notes]")
        for n in notes:
            print(f"  - {n}")
    return 0


def cmd_forge(args) -> int:
    header, payload, _ = parse(args.token)
    for item in args.set or []:
        key, _, val = item.partition("=")
        try:
            payload[key] = json.loads(val)
        except json.JSONDecodeError:
            payload[key] = val
    header = {"alg": args.alg, "typ": "JWT"}
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    s = sign(f"{h}.{p}".encode(), args.secret, args.alg)
    print(f"{h}.{p}.{s}")
    return 0


def cmd_none(args) -> int:
    header, payload, _ = parse(args.token)
    header = {"alg": "none", "typ": header.get("typ", "JWT")}
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    print(f"{h}.{p}.")
    return 0


def cmd_crack(args) -> int:
    h, p, s = split(args.token)
    header, _, _ = parse(args.token)
    alg = header.get("alg", "HS256")
    if alg not in ALGS:
        print(f"[!] token uses {alg!r}; only HS256/384/512 are crackable here", file=sys.stderr)
        return 2
    signing_input = f"{h}.{p}".encode()

    def test(word: str) -> str | None:
        return word if hmac.compare_digest(sign(signing_input, word, alg), s) else None

    try:
        src = open(args.wordlist, encoding="utf-8", errors="ignore")
    except OSError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    count = 0
    with src, cf.ThreadPoolExecutor(args.threads) as ex:
        batch: list[str] = []
        for line in src:
            batch.append(line.rstrip("\r\n"))
            if len(batch) >= 20000:
                count += len(batch)
                for word in filter(None, ex.map(test, batch)):
                    print(f"[+] secret found: {word!r}  (after ~{count} tries)")
                    return 0
                batch.clear()
                print(f"    tried {count}...", file=sys.stderr)
        if batch:
            count += len(batch)
            for word in filter(None, ex.map(test, batch)):
                print(f"[+] secret found: {word!r}  (after ~{count} tries)")
                return 0
    print(f"[-] not found in {count} candidates")
    return 1


def cmd_verify(args) -> int:
    try:
        ok = verify(args.token, args.secret, args.alg)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    print("VALID" if ok else "invalid")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Inspect and test JSON Web Tokens.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("decode", help="decode and inspect a token")
    d.add_argument("token")
    d.add_argument("-s", "--secret", help="also verify the HS signature with this secret")
    d.set_defaults(func=cmd_decode)

    f = sub.add_parser("forge", help="re-sign the payload with a chosen secret")
    f.add_argument("token")
    f.add_argument("secret")
    f.add_argument("-a", "--alg", choices=list(ALGS), default="HS256")
    f.add_argument("--set", action="append", metavar="KEY=VALUE", help="override a claim (value parsed as JSON)")
    f.set_defaults(func=cmd_forge)

    n = sub.add_parser("none", help="build an alg:none variant")
    n.add_argument("token")
    n.set_defaults(func=cmd_none)

    c = sub.add_parser("crack", help="brute-force the HS secret from a wordlist")
    c.add_argument("token")
    c.add_argument("wordlist")
    c.add_argument("-t", "--threads", type=int, default=8)
    c.set_defaults(func=cmd_crack)

    v = sub.add_parser("verify", help="check the HS signature against a secret (exit 0 if valid)")
    v.add_argument("token")
    v.add_argument("secret")
    v.add_argument("-a", "--alg", choices=list(ALGS), help="force algorithm (default: read from header)")
    v.set_defaults(func=cmd_verify)

    args = ap.parse_args(argv)
    if getattr(args, "token", None) is not None:
        try:
            args.token = read_token(args.token)
        except OSError as e:
            print(f"[!] {e}", file=sys.stderr)
            return 2
    try:
        return args.func(args)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
