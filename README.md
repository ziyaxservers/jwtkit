# jwtkit

Inspect and stress-test JSON Web Tokens.

## Features

- decode with expiry / weak-alg flags and optional signature verification
- forge (re-sign HS256/384/512) and alg:none generation
- threaded HS-secret cracking — pure base64+hmac, no PyJWT dependency

## Usage

```
    python jwtkit.py decode <token>
    python jwtkit.py forge <token> <secret> --set role=\"admin\"
    python jwtkit.py none <token>
    python jwtkit.py crack <token> wordlist.txt
```

Run `python jwtkit.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [mazen160/jwt-pwn](https://github.com/mazen160/jwt-pwn) by Mazin Ahmed,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
