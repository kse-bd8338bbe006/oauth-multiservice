#!/usr/bin/env python3
"""
Configure Keycloak for the Lecture 12 capstone (idempotent).

Creates two confidential clients - `orders-svc` (with Standard Token Exchange enabled, the
requester of the exchange) and `payments-svc` (the exchange target audience) - and adds an
audience mapper on `spa-token-demo` so a login token lists `orders-svc` in `aud`.

Usage:
  KC_BASE=https://keycloak.192.168.50.10.nip.io REALM=api-security \
  ADMIN_USER=admin ADMIN_PASS=admin python setup/create_multiservice_clients.py
"""
import os
import sys

import requests

requests.packages.urllib3.disable_warnings()  # noqa

KC = os.environ.get("KC_BASE", "https://keycloak.192.168.50.10.nip.io")
REALM = os.environ.get("REALM", "api-security")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin")
ORDERS_SECRET = os.environ.get("ORDERS_SECRET", "orders-svc-secret-lab-2026")
PAYMENTS_SECRET = os.environ.get("PAYMENTS_SECRET", "payments-svc-secret-lab-2026")
V = False  # self-signed lab CA


def admin_token() -> str:
    r = requests.post(f"{KC}/realms/master/protocol/openid-connect/token", verify=V, data={
        "grant_type": "password", "client_id": "admin-cli",
        "username": ADMIN_USER, "password": ADMIN_PASS})
    r.raise_for_status()
    return r.json()["access_token"]


def upsert_client(h, client_id, secret, *, token_exchange=False):
    rep = {
        "clientId": client_id, "enabled": True, "protocol": "openid-connect",
        "publicClient": False, "serviceAccountsEnabled": True,
        "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
        "secret": secret,
        "attributes": {"standard.token.exchange.enabled": "true" if token_exchange else "false"},
    }
    found = requests.get(f"{KC}/admin/realms/{REALM}/clients",
                         headers=h, params={"clientId": client_id}, verify=V).json()
    if found:
        cid = found[0]["id"]
        requests.put(f"{KC}/admin/realms/{REALM}/clients/{cid}", headers=h, json=rep, verify=V)
        print(f"  updated client {client_id} (token_exchange={token_exchange})")
    else:
        requests.post(f"{KC}/admin/realms/{REALM}/clients", headers=h, json=rep, verify=V)
        print(f"  created client {client_id} (token_exchange={token_exchange})")


def add_audience_mapper(h, host_client_id, audience_client_id):
    found = requests.get(f"{KC}/admin/realms/{REALM}/clients",
                         headers=h, params={"clientId": host_client_id}, verify=V).json()
    if not found:
        print(f"  ! {host_client_id} not found - run the earlier lab setup first")
        return
    cid = found[0]["id"]
    name = f"aud-{audience_client_id}"
    existing = requests.get(f"{KC}/admin/realms/{REALM}/clients/{cid}/protocol-mappers/models",
                            headers=h, verify=V).json()
    if any(m.get("name") == name for m in existing):
        print(f"  audience mapper {name} already on {host_client_id}")
        return
    mapper = {
        "name": name, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
        "config": {"included.client.audience": audience_client_id,
                   "access.token.claim": "true", "id.token.claim": "false"},
    }
    r = requests.post(f"{KC}/admin/realms/{REALM}/clients/{cid}/protocol-mappers/models",
                      headers=h, json=mapper, verify=V)
    print(f"  added audience mapper {name} on {host_client_id} -> HTTP {r.status_code}")


def main() -> int:
    h = {"Authorization": f"Bearer {admin_token()}"}
    print(f"Keycloak {KC} realm {REALM}")
    upsert_client(h, "orders-svc", ORDERS_SECRET, token_exchange=True)
    upsert_client(h, "payments-svc", PAYMENTS_SECRET, token_exchange=False)
    # A login via spa-token-demo must produce a token with aud=orders-svc (the requester
    # must be within the subject token's audience for Standard Token Exchange).
    add_audience_mapper(h, "spa-token-demo", "orders-svc")
    print("done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
