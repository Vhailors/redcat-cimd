#!/usr/bin/env python3
"""Try CIMD mint variants."""
import base64, json, subprocess, sys, time

W = "/home/devuser/.hermes/cache/scratch/cimd"

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

mod = subprocess.run(f"openssl rsa -in {W}/key.pem -noout -modulus", shell=True, capture_output=True, text=True).stdout.strip().split("=")[1]
n = b64u(bytes.fromhex(mod)); e = b64u(b"\x01\x00\x01")

def sign(payload):
    h = b64u(json.dumps({"alg": "RS256", "kid": "rc-k1", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64u(json.dumps(payload, separators=(",", ":")).encode())
    s = h + "." + p
    out = subprocess.run(f"openssl dgst -sha256 -sign {W}/key.pem", shell=True, input=s.encode(), capture_output=True)
    return s + "." + b64u(out.stdout)

now = int(time.time())
cid = "https://raw.githubusercontent.com/Vhailors/rc-cimd-main/main/client.json"
auds = [
    "https://authentication.tangem.org/api/v1/mcp/token",
    "https://authentication.tangem.org",
]
variants = []
for aud in auds:
    payload = {"iss": cid, "sub": cid, "aud": aud, "exp": now + 300, "iat": now, "jti": f"rc-{now}-{aud[-10:]}"}
    variants.append((f"aud={aud}", payload))
# minimal iss-only (some servers skip sub check)
payload = {"iss": cid, "sub": cid, "aud": auds[0], "exp": now + 300, "iat": now}
variants.append(("minimal", payload))

for name, payload in variants:
    req = {
        "grant_type": "client_credentials",
        "client_id": cid,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": sign(payload),
    }
    body = "&".join(f"{k}={base64.urlsafe_b64encode(v.encode()).decode().rstrip('=')}" if False else f"{k}={__import__('urllib.parse',fromlist=['quote']).quote(v,safe='')}" for k, v in req.items())
    open(f"{W}/req_{name.split('=')[0]}.txt", "w").write(body)
    print("WROTE", name)
