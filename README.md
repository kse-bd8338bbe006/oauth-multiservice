# oauth-multiservice

Two backend services for the **API Security course, Lecture 12** (multi-service capstone).
A user authenticates via **Keycloak**; the services call each other with **token exchange
(audience restriction)** and enforce **cross-service authorization with OpenFGA**. Used to
demonstrate **live Keycloak signing-key rotation** with no downtime.

```
alice logs in (token aud=orders-svc)
  -> POST /api/orders              (orders-svc: create order, write OpenFGA tuple: alice owner order:N)
  -> POST /api/orders/N/pay        (orders-svc: token exchange -> aud=payments-svc, same sub)
     -> POST /api/payments/charge  (payments-svc: Check(alice, can_charge, order:N) at OpenFGA)
  -> 200 charged                   (or 403 if the caller is not the owner)
```

| Service | Role | Deployed at |
|---------|------|-------------|
| `orders-svc` (Service A) | user creates an order they own; performs the token exchange and calls payments | `https://orders-svc.192.168.50.10.nip.io` |
| `payments-svc` (Service B) | charges an order only after OpenFGA confirms ownership; PEP to OpenFGA's PDP | `https://payments-svc.192.168.50.10.nip.io` |

> Teaching material - intentionally simple (in-memory orders, TLS verification off for the
> lab's self-signed CA). Do not copy the config into production.

## Deploy (in your lab)

Same GitOps model as every other course service (`dpop-rs`, `uma-rs`, `authz-demo`):

1. **Fork** this repo into your org and enable Actions. CI builds two images
   (`ghcr.io/<your-org>/orders-svc`, `.../payments-svc`) and, with the org `DEPLOYMENT_PAT`,
   bumps `applications/orders-svc` and `applications/payments-svc` in your `kse-labs-deployment`
   fork.
2. **Sync your `kse-labs-deployment` fork** so ArgoCD deploys `svc-orders-svc`,
   `svc-payments-svc` (OpenFGA `svc-openfga` comes from Lecture 9).

## Configure the lab

```bash
pip install requests
# Keycloak: orders-svc (+ Standard Token Exchange), payments-svc, audience mapper on spa-token-demo
KC_BASE=https://keycloak.192.168.50.10.nip.io REALM=api-security \
  ADMIN_USER=admin ADMIN_PASS=admin python setup/create_multiservice_clients.py
# OpenFGA: store + model. Prints OPENFGA_STORE_ID - set it on both deployments.
OPENFGA_URL=https://openfga.192.168.50.10.nip.io python setup/openfga_apply_model.py
```

## Run it

```bash
python demo/e2e.py --user alice                 # allowed: charge your own order (200)
python demo/e2e.py --user bob --order-of alice  # denied: OpenFGA blocks it (403)
```

## Configuration (env)

| Var | Used by | Default |
|-----|---------|---------|
| `KEYCLOAK_URL`, `REALM` | both | lab Keycloak, `api-security` |
| `AUDIENCE` | both | `orders-svc` / `payments-svc` (the token audience this service accepts) |
| `CLIENT_ID`, `CLIENT_SECRET` | orders-svc | `orders-svc` (used for the token exchange) |
| `PAYMENTS_URL`, `PAYMENTS_AUDIENCE` | orders-svc | payments-svc URL, `payments-svc` |
| `OPENFGA_URL`, `OPENFGA_STORE_ID` | both | lab OpenFGA + the store id from `openfga_apply_model.py` |
| `VERIFY_TLS` | both | `false` (lab self-signed CA) |
