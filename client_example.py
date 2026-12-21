"""Minimal x402 v2 client probe for x402-bounty-shield.

Inspects the HTTP 402 `PAYMENT-REQUIRED` header (Base64-encoded JSON) returned
by a deployed x402-bounty-shield worker and prints the Base USDC pricing and
Bazaar discovery metadata.
"""

from __future__ import annotations

import base64
import json
import sys
import requests


def inspect_402(endpoint_url: str) -> dict:
    resp = requests.get(endpoint_url, timeout=15)
    if resp.status_code != 402:
        return {"status": resp.status_code, "body": resp.text[:500]}

    hdr = resp.headers.get("PAYMENT-REQUIRED")
    if hdr:
        decoded = json.loads(base64.b64decode(hdr).decode("utf-8"))
        return {"source": "PAYMENT-REQUIRED header", "payload": decoded}
    return {"source": "response body", "payload": resp.json()}


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8787/v1/audit/github-issue?owner=SigNoz&repo=signoz&number=99"
    print(json.dumps(inspect_402(target), indent=2))
