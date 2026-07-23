#!/usr/bin/env python3
"""
End-to-end driver for the Lecture 12 capstone.

  login (aud=orders-svc) -> create order -> orders-svc pays it (token exchange to
  aud=payments-svc, then OpenFGA can_charge check) -> response.

  python demo/e2e.py --user alice
  python demo/e2e.py --user bob --order-of alice     # bob tries to charge alice's order -> 403

Env: ORDERS_URL, PAYMENTS_URL, KC_BASE, REALM.
"""
import argparse
import os
import sys

import requests

requests.packages.urllib3.disable_warnings()  # noqa
V = False

KC = os.environ.get("KC_BASE", "https://keycloak.192.168.50.10.nip.io")
REALM = os.environ.get("REALM", "api-security")
ORDERS = os.environ.get("ORDERS_URL", "https://orders-svc.192.168.50.10.nip.io")
PAYMENTS = os.environ.get("PAYMENTS_URL", "https://payments-svc.192.168.50.10.nip.io")


def login(user: str) -> str:
    r = requests.post(f"{KC}/realms/{REALM}/protocol/openid-connect/token", verify=V, data={
        "grant_type": "password", "client_id": "spa-token-demo",
        "username": user, "password": user, "scope": "openid"})
    r.raise_for_status()
    return r.json()["access_token"]


def create_order(token: str) -> str:
    r = requests.post(f"{ORDERS}/api/orders", verify=V,
                      headers={"Authorization": f"Bearer {token}"},
                      json={"item": "laptop", "amount": 1200})
    r.raise_for_status()
    return r.json()["id"]


def pay(token: str, order_id: str):
    return requests.post(f"{ORDERS}/api/orders/{order_id}/pay", verify=V,
                         headers={"Authorization": f"Bearer {token}"})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default="alice")
    ap.add_argument("--order-of", default=None,
                    help="create the order as this user, then --user tries to pay it")
    args = ap.parse_args()

    owner = args.order_of or args.user
    print(f"1. login as {owner} and create an order")
    order_id = create_order(login(owner))
    print(f"   order:{order_id} owned by {owner}")

    print(f"2. {args.user} asks orders-svc to pay order:{order_id}")
    print("   (orders-svc exchanges the token to aud=payments-svc, then payments-svc checks OpenFGA)")
    r = pay(login(args.user), order_id)
    print(f"   orders-svc -> HTTP {r.status_code}")
    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text
    print(f"   {body}")

    expected = 200 if owner == args.user else "403 inside payments_status"
    print(f"3. expected: {expected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
