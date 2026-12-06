#!/usr/bin/env python3
"""Mint private_key_jwt client_credentials token from CIMD client (ES256)."""
import base64, json, subprocess, sys, time, uuid, urllib.request, os

SCRATCH = os.path.dirname(os.path.abspath(__file__))
KEY = os.path.join(SCRATCH, "es256.key")
CLIENT_ID = "https://vhailors.github.io/cimd-client/client.json"
ISSUER = "https://authentication.tangem.org"
TOKEN_EP = ISSUER + "/api/v1/mcp/token"

b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def der_to_raw(der):
    # minimal ASN.1 SEQUENCE { INTEGER r, INTEGER s } -> r||s (32,32)
    data = der[2:]  # skip SEQUENCE header assuming short form (0x30 0xNN)
    def read_int(buf):
        # buf starts with 0x02 len ...
        ln = buf[1]
        val = buf[2:2+ln]
        return buf[2+ln:], val
    buf, r = read_int(data)
    buf, s = read_int(buf)
    r = r.lstrip(b"\x00").rjust(32, b"\x00")
    s = s.lstrip(b"\x00").rjust(32, b"\x00")
    return r + s

def es256_sign(msg: bytes) -> bytes:
    # digest via openssl dgst -sha256 -sign
    d = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY], input=msg, capture_output=True)
    if d.returncode != 0:
        raise RuntimeError(d.stderr.decode())
    return der_to_raw(d.stdout)

def mint_assertion(aud):
    hdr = {"alg": "ES256", "typ": "JWT"}
    now = int(time.time())
    pl = {
        "iss": CLIENT_ID,
        "sub": CLIENT_ID,
        "aud": aud,
        "exp": now + 300,
        "iat": now,
        "jti": uuid.uuid4().hex,
    }
    si = b64u(json.dumps(hdr, separators=(",", ":")).encode()) + "." + b64u(json.dumps(pl, separators=(",", ":")).encode())
    sig = es256_sign(si.encode())
    return si + "." + b64u(sig)

def post_form(url, data):
    body = "&".join(f"{k}={urllib.parse.quote(v)}" for k, v in data.items())
    d = subprocess.run(["curl", "-sS", "--socks5-hostname", "127.0.0.1:9050", "-m", "40",
                        "-A", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
                        "-H", "Content-Type: application/x-www-form-urlencoded",
                        "-X", "POST", "-d", body, "-w", "\n%{http_code}", url], capture_output=True)
    out = d.stdout.decode(errors="replace")
    if "\n" in out:
        resp, code = out.rsplit("\n", 1)
    else:
        resp, code = out, "000"
    try:
        return int(code), resp
    except ValueError:
        return 0, out

if __name__ == "__main__":
    scope = sys.argv[1] if len(sys.argv) > 1 else None
    aud = sys.argv[2] if len(sys.argv) > 2 else TOKEN_EP
    data = {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": mint_assertion(aud),
    }
    if scope:
        data["scope"] = scope
    code, resp = post_form(TOKEN_EP, data)
    print("HTTP", code)
    print(resp[:2000])
