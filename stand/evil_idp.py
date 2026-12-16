#!/usr/bin/env python3
"""A deliberately broken OpenID provider for attack.py: it signs in anyone without a form and hands out
ID tokens that are wrong in a chosen way (no signature, someone else's key, another audience, expired ...).

    python3 evil_idp.py            # listens on 127.0.0.1:18181, issuer http://kc.local:18181

The test picks the next token with GET /control?scenario=<name>&user=<username>.
Pure Python (RSA PKCS#1 v1.5 by hand), no packages needed. Only for the stand.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ISSUER = "http://kc.local:18181"
CLIENT_ID = "jira"
CLIENT_SECRET = "evil-secret"
PORT = 18181


# ---------- RSA by hand ----------

def _probable_prime(bits):
    rnd = secrets.SystemRandom()
    while True:
        n = rnd.getrandbits(bits) | (1 << (bits - 1)) | 1
        if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and _miller_rabin(n, rnd):
            return n


def _miller_rabin(n, rnd, rounds=40):
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        x = pow(rnd.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


class RsaKey:
    def __init__(self, kid):
        e = 65537
        while True:
            p, q = _probable_prime(1024), _probable_prime(1024)
            phi = (p - 1) * (q - 1)
            if p != q and phi % e:
                break
        self.n, self.e, self.d, self.kid = p * q, e, pow(e, -1, phi), kid

    def sign(self, data):
        k = (self.n.bit_length() + 7) // 8
        t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(data).digest()
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(k, "big")

    def jwk(self):
        def b(i):
            return b64(i.to_bytes((i.bit_length() + 7) // 8, "big"))
        return {"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256", "n": b(self.n), "e": b(self.e)}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jws(header, claims, key=None, hs_secret=None):
    h = b64(json.dumps(header, separators=(",", ":")).encode())
    p = b64(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = (h + "." + p).encode()
    if header["alg"] == "none":
        sig = b""
    elif header["alg"] == "HS256":
        sig = hmac.new(hs_secret.encode(), signing_input, hashlib.sha256).digest()
    else:
        sig = key.sign(signing_input)
    return h + "." + p + "." + b64(sig)


print("generating keys ...", flush=True)
KEY = RsaKey("good")      # published in /jwks
OTHER = RsaKey("good")    # same kid, not published: a forged signature
ROGUE = RsaKey("rogue")   # published only in /evil-jwks (for jku / embedded jwk attempts)

STATE = {"scenario": "ok", "user": "alice"}
CODES = {}
LOCK = threading.Lock()


def make_token(nonce):
    now = int(time.time())
    user = STATE["user"]
    claims = {"iss": ISSUER, "sub": "sub-" + user, "aud": CLIENT_ID, "azp": CLIENT_ID, "exp": now + 300, "iat": now,
              "auth_time": now, "nonce": nonce, "preferred_username": user}
    hdr = {"alg": "RS256", "typ": "JWT", "kid": KEY.kid}
    s = STATE["scenario"]
    if s == "ok":
        return jws(hdr, claims, KEY)
    if s == "alg_none":
        return jws({"alg": "none", "typ": "JWT"}, claims)
    if s == "other_key":
        return jws(hdr, claims, OTHER)
    if s == "embedded_jwk":
        return jws({"alg": "RS256", "typ": "JWT", "jwk": ROGUE.jwk()}, claims, ROGUE)
    if s == "jku":
        return jws({"alg": "RS256", "typ": "JWT", "kid": ROGUE.kid, "jku": ISSUER + "/evil-jwks"}, claims, ROGUE)
    if s == "hs256_secret":
        return jws({"alg": "HS256", "typ": "JWT"}, claims, hs_secret=CLIENT_SECRET)
    if s == "tampered":
        good = jws(hdr, claims, KEY).split(".")
        forged = dict(claims, preferred_username="admin")
        return good[0] + "." + b64(json.dumps(forged, separators=(",", ":")).encode()) + "." + good[2]
    if s == "wrong_aud":
        claims.update(aud="other-client", azp="other-client")
    elif s == "wrong_iss":
        claims["iss"] = ISSUER + "/other"
    elif s == "expired":
        claims.update(exp=now - 600, iat=now - 900)
    elif s == "not_yet_valid":
        claims["nbf"] = now + 3600
    elif s == "wrong_nonce":
        claims["nonce"] = "not-the-one-sent"
    elif s == "no_nonce":
        del claims["nonce"]
    elif s == "no_username":
        del claims["preferred_username"]
    elif s == "no_sub":
        del claims["sub"]
    elif s == "no_exp":
        del claims["exp"]
    else:
        raise ValueError("unknown scenario " + s)
    return jws(hdr, claims, KEY)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        pass

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj):
        self._send(200, json.dumps(obj).encode())

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/.well-known/openid-configuration":
            return self._json({"issuer": ISSUER, "authorization_endpoint": ISSUER + "/auth",
                               "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/jwks",
                               "end_session_endpoint": ISSUER + "/logout",
                               "id_token_signing_alg_values_supported": ["RS256"]})
        if u.path == "/jwks":
            return self._json({"keys": [KEY.jwk()]})
        if u.path == "/evil-jwks":
            return self._json({"keys": [ROGUE.jwk()]})
        if u.path == "/control":
            STATE.update({k: v for k, v in q.items() if k in ("scenario", "user")})
            return self._json(STATE)
        if u.path == "/auth":
            code = secrets.token_urlsafe(16)
            with LOCK:
                CODES[code] = q.get("nonce", "")
            back = q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q.get("state", "")})
            return self._send(302, headers={"Location": back})
        if u.path == "/logout":
            return self._send(302, headers={"Location": q.get("post_logout_redirect_uri", "/")})
        return self._send(404, b"{}")

    def do_POST(self):
        if self.path != "/token":
            return self._send(404, b"{}")
        body = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()))
        with LOCK:
            nonce = CODES.pop(body.get("code", ""), None)
        if nonce is None:
            return self._send(400, b'{"error":"invalid_grant"}')
        return self._json({"access_token": "x", "token_type": "Bearer", "expires_in": 300,
                           "id_token": make_token(nonce)})


if __name__ == "__main__":
    srv = ThreadingHTTPServer((os.environ.get("KCSSO_BIND", "127.0.0.1"), PORT), Handler)
    print("evil IdP on", ISSUER, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)
