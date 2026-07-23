#!/usr/bin/env python3
"""
Create the OpenFGA store and authorization model for the Lecture 12 capstone (idempotent-ish).

Model:
  type user
  type order
    relations
      define owner: [user]
      define can_charge: owner

Prints the store id - set it as OPENFGA_STORE_ID on both services' deployments.

Usage:
  OPENFGA_URL=https://openfga.192.168.50.10.nip.io python setup/openfga_apply_model.py
"""
import os
import sys

import requests

requests.packages.urllib3.disable_warnings()  # noqa

FGA = os.environ.get("OPENFGA_URL", "https://openfga.192.168.50.10.nip.io")
STORE_NAME = os.environ.get("OPENFGA_STORE_NAME", "lecture12-orders")
V = False

MODEL = {
    "schema_version": "1.1",
    "type_definitions": [
        {"type": "user"},
        {"type": "order", "relations": {
            "owner": {"this": {}},
            "can_charge": {"computedUserset": {"relation": "owner"}},
        }, "metadata": {"relations": {
            "owner": {"directly_related_user_types": [{"type": "user"}]},
            "can_charge": {"directly_related_user_types": []},
        }}},
    ],
}


def main() -> int:
    # Reuse a store of the same name if it exists.
    stores = requests.get(f"{FGA}/stores", verify=V, timeout=10).json().get("stores", [])
    store = next((s for s in stores if s.get("name") == STORE_NAME), None)
    if store:
        store_id = store["id"]
        print(f"  reusing store {STORE_NAME} = {store_id}")
    else:
        r = requests.post(f"{FGA}/stores", json={"name": STORE_NAME}, verify=V, timeout=10)
        r.raise_for_status()
        store_id = r.json()["id"]
        print(f"  created store {STORE_NAME} = {store_id}")

    r = requests.post(f"{FGA}/stores/{store_id}/authorization-models",
                      json=MODEL, verify=V, timeout=10)
    r.raise_for_status()
    print(f"  applied authorization model {r.json().get('authorization_model_id')}")
    print()
    print(f"OPENFGA_STORE_ID={store_id}")
    print("Set this on both services (applications/orders-svc + applications/payments-svc).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
