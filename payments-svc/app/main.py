"""
payments-svc (Service B) - Lecture 12 multi-service capstone.

Charges an order - but only after **OpenFGA** confirms the caller **owns** it. It has no
`if user == owner` logic and never sees the orders database: it is the PEP, OpenFGA is the PDP.

It also enforces **audience restriction**: it only accepts tokens whose `aud` is `payments-svc`.
A raw `orders-svc` token is rejected (401); the caller must token-exchange first.
"""
import os

import jwt
import requests
from fastapi import FastAPI, Header, HTTPException
from jwt.algorithms import RSAAlgorithm

KEYCLOAK_URL = os.environ.get("KEYCLOAK_URL", "https://keycloak.192.168.50.10.nip.io")
REALM = os.environ.get("REALM", "api-security")
AUDIENCE = os.environ.get("AUDIENCE", "payments-svc")        # tokens for THIS service only
OPENFGA_URL = os.environ.get("OPENFGA_URL", "https://openfga.192.168.50.10.nip.io")
OPENFGA_STORE_ID = os.environ.get("OPENFGA_STORE_ID", "")

JWKS_URL = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/certs"

requests.packages.urllib3.disable_warnings()  # noqa
VERIFY_TLS = os.environ.get("VERIFY_TLS", "false").lower() in ("1", "true", "yes")

app = FastAPI(title="payments-svc", version="1.0.0")

_jwks: dict[str, object] = {}


def _get_signing_key(kid: str):
    if kid not in _jwks:
        resp = requests.get(JWKS_URL, verify=VERIFY_TLS, timeout=10)
        resp.raise_for_status()
        for jwk in resp.json().get("keys", []):
            if jwk.get("use", "sig") == "sig" and jwk.get("kty") == "RSA":
                _jwks[jwk["kid"]] = RSAAlgorithm.from_jwk(jwk)
    if kid not in _jwks:
        raise HTTPException(status_code=401, detail="no signing key for token kid")
    return _jwks[kid]


def verify_token(authorization: str | None) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        kid = jwt.get_unverified_header(token).get("kid", "")
        key = _get_signing_key(kid)
        return jwt.decode(token, key, algorithms=["RS256"], audience=AUDIENCE,
                          options={"verify_aud": True, "verify_exp": True})
    except HTTPException:
        raise
    except jwt.InvalidAudienceError:
        # This is the audience restriction: an orders-svc token lands here.
        raise HTTPException(status_code=401, detail=f"token audience is not '{AUDIENCE}'")
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=401, detail=f"invalid token: {type(e).__name__}")


def user_of(claims: dict) -> str:
    return claims.get("preferred_username") or claims.get("sub", "")


def fga_check_can_charge(user: str, order_id: str) -> bool:
    if not OPENFGA_STORE_ID:
        raise HTTPException(status_code=500, detail="OPENFGA_STORE_ID not configured")
    body = {"tuple_key": {"user": f"user:{user}", "relation": "can_charge",
                          "object": f"order:{order_id}"}}
    r = requests.post(f"{OPENFGA_URL}/stores/{OPENFGA_STORE_ID}/check",
                      json=body, verify=VERIFY_TLS, timeout=10)
    if r.status_code != 200:
        raise HTTPException(status_code=502, detail=f"openfga check failed: {r.text}")
    return bool(r.json().get("allowed"))


@app.get("/api/health")
def health():
    return {"status": "UP", "service": "payments-svc", "audience": AUDIENCE}


@app.post("/api/payments/charge")
def charge(order: str, authorization: str | None = Header(default=None)):
    claims = verify_token(authorization)      # 401 here if aud != payments-svc (audience restriction)
    user = user_of(claims)
    if not fga_check_can_charge(user, order):
        # Authenticated, right audience - but not the owner. Cross-service authz denies it.
        raise HTTPException(status_code=403,
                            detail=f"user:{user} may not charge order:{order} (OpenFGA denied)")
    return {"charged": True, "order": order, "by": user,
            "note": "OpenFGA confirmed ownership across the service boundary"}
