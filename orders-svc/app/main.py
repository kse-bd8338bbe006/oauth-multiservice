"""
orders-svc (Service A) - Lecture 12 multi-service capstone.

A user creates an "order" they own. Ownership is recorded in OpenFGA
(`user:<name> owner order:<id>`). To charge an order, orders-svc does NOT forward the
user's token to payments-svc - it performs a Keycloak **token exchange** to get a token
whose audience is `payments-svc` (same subject, re-audienced), then calls payments-svc.

This shows the lecture's rules:
  - least privilege per hop: payments-svc only accepts tokens minted for it (audience)
  - token exchange (RFC 8693, Keycloak Standard Token Exchange): same `sub`, new `aud`, no `act`
  - cross-service authorization: orders-svc writes the ownership fact; payments-svc checks it
"""
import os
import time

import jwt
import requests
from fastapi import FastAPI, Header, HTTPException, Request
from jwt.algorithms import RSAAlgorithm

# --- config (env, with lab defaults) -----------------------------------------
KEYCLOAK_URL = os.environ.get("KEYCLOAK_URL", "https://keycloak.192.168.50.10.nip.io")
REALM = os.environ.get("REALM", "api-security")
AUDIENCE = os.environ.get("AUDIENCE", "orders-svc")          # tokens for THIS service
CLIENT_ID = os.environ.get("CLIENT_ID", "orders-svc")        # confidential client (token exchange)
CLIENT_SECRET = os.environ.get("CLIENT_SECRET", "orders-svc-secret-lab-2026")
PAYMENTS_URL = os.environ.get("PAYMENTS_URL", "https://payments-svc.192.168.50.10.nip.io")
PAYMENTS_AUDIENCE = os.environ.get("PAYMENTS_AUDIENCE", "payments-svc")
OPENFGA_URL = os.environ.get("OPENFGA_URL", "https://openfga.192.168.50.10.nip.io")
OPENFGA_STORE_ID = os.environ.get("OPENFGA_STORE_ID", "")

TOKEN_URL = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/token"
JWKS_URL = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/certs"
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"

# Lab uses a self-signed internal CA; teaching service, so TLS verification is off.
requests.packages.urllib3.disable_warnings()  # noqa
VERIFY_TLS = os.environ.get("VERIFY_TLS", "false").lower() in ("1", "true", "yes")

app = FastAPI(title="orders-svc", version="1.0.0")

# In-memory orders (teaching lab). id -> {id, owner, item, amount}.
ORDERS: dict[str, dict] = {}
_next_id = {"n": 0}

# --- JWKS cache with refetch-on-unknown-kid (this is what makes key rotation work) ---
_jwks: dict[str, object] = {}


def _get_signing_key(kid: str):
    if kid not in _jwks:
        # Unknown kid: (re)fetch the JWKS. During a key rotation the new key has a new kid,
        # so a verifier that refetches here keeps validating without downtime.
        resp = requests.get(JWKS_URL, verify=VERIFY_TLS, timeout=10)
        resp.raise_for_status()
        for jwk in resp.json().get("keys", []):
            if jwk.get("use", "sig") == "sig" and jwk.get("kty") == "RSA":
                _jwks[jwk["kid"]] = RSAAlgorithm.from_jwk(jwk)
    if kid not in _jwks:
        raise HTTPException(status_code=401, detail="no signing key for token kid")
    return _jwks[kid]


def verify_token(authorization: str | None) -> dict:
    """Verify the bearer JWT: RS256 signature via JWKS, plus exp and audience."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        kid = jwt.get_unverified_header(token).get("kid", "")
        key = _get_signing_key(kid)
        claims = jwt.decode(
            token, key, algorithms=["RS256"], audience=AUDIENCE,
            options={"verify_aud": True, "verify_exp": True},
        )
    except HTTPException:
        raise
    except jwt.InvalidAudienceError:
        raise HTTPException(status_code=401, detail=f"token audience is not '{AUDIENCE}'")
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=401, detail=f"invalid token: {type(e).__name__}")
    return claims


def user_of(claims: dict) -> str:
    return claims.get("preferred_username") or claims.get("sub", "")


# --- OpenFGA -----------------------------------------------------------------
def fga_write_owner(user: str, order_id: str) -> None:
    if not OPENFGA_STORE_ID:
        raise HTTPException(status_code=500, detail="OPENFGA_STORE_ID not configured")
    body = {"writes": {"tuple_keys": [
        {"user": f"user:{user}", "relation": "owner", "object": f"order:{order_id}"}]}}
    r = requests.post(f"{OPENFGA_URL}/stores/{OPENFGA_STORE_ID}/write",
                      json=body, verify=VERIFY_TLS, timeout=10)
    # 400 with "already exists" is fine on a re-run.
    if r.status_code >= 400 and "already exists" not in r.text:
        raise HTTPException(status_code=502, detail=f"openfga write failed: {r.text}")


# --- routes ------------------------------------------------------------------
@app.get("/api/health")
def health():
    return {"status": "UP", "service": "orders-svc", "audience": AUDIENCE}


@app.post("/api/orders")
async def create_order(request: Request, authorization: str | None = Header(default=None)):
    claims = verify_token(authorization)
    user = user_of(claims)
    body = await request.json()
    _next_id["n"] += 1
    oid = str(_next_id["n"])
    order = {"id": oid, "owner": user, "item": body.get("item", "item"),
             "amount": body.get("amount", 0)}
    ORDERS[oid] = order
    fga_write_owner(user, oid)  # ownership recorded in OpenFGA, checked later by payments-svc
    return order


@app.post("/api/orders/{order_id}/pay")
def pay_order(order_id: str, authorization: str | None = Header(default=None)):
    """The chained hop: exchange the user token for a payments-svc audience, then call it."""
    claims = verify_token(authorization)              # the user's token (aud=orders-svc)
    user_token = authorization.split(" ", 1)[1].strip()

    # 1) Token exchange (Standard Token Exchange): same sub, aud becomes payments-svc.
    ex = requests.post(TOKEN_URL, verify=VERIFY_TLS, timeout=10, data={
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
        "subject_token": user_token, "subject_token_type": ACCESS_TOKEN_TYPE,
        "audience": PAYMENTS_AUDIENCE,
    })
    if ex.status_code != 200:
        raise HTTPException(status_code=502, detail=f"token exchange failed: {ex.text}")
    exchanged = ex.json()["access_token"]

    # 2) Call payments-svc with the re-audienced token (never the raw user token).
    pr = requests.post(f"{PAYMENTS_URL}/api/payments/charge", params={"order": order_id},
                       headers={"Authorization": f"Bearer {exchanged}"},
                       verify=VERIFY_TLS, timeout=10)
    return {"order": order_id, "requested_by": user_of(claims),
            "payments_status": pr.status_code,
            "payments_body": pr.json() if pr.headers.get("content-type", "").startswith("application/json") else pr.text}
