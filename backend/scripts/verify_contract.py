import argparse
import json
import urllib.error
import urllib.request


def request(method, url, body=None, tenant_id=None, api_key=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if tenant_id:
        headers["X-Tenant-Id"] = tenant_id
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--tenant-id", default="verify-tenant")
    parser.add_argument("--api-key", default="verify-api-key")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    status, health = request("GET", f"{base}/health")
    assert status == 200 and health["status"] == "ok" and health["data"]

    status, schema = request("GET", f"{base}/config-schema")
    assert status == 200 and schema["status"] == "ok"

    status, activated = request(
        "POST",
        f"{base}/tenant/activate",
        {"config": {"dry_run": True, "notifications": True, "alert_min_severity": "medium"}},
        args.tenant_id,
        args.api_key,
    )
    assert status == 200 and activated["data"]["activated"] is True

    status, tenant_status = request(
        "GET",
        f"{base}/tenant/{args.tenant_id}/status",
        tenant_id=args.tenant_id,
        api_key=args.api_key,
    )
    assert status == 200 and tenant_status["data"]["state"] == "running"

    status, missing = request(
        "GET",
        f"{base}/incidents/missing",
        tenant_id=args.tenant_id,
        api_key=args.api_key,
    )
    assert status == 404 and missing["status"] == "error"

    status, deactivated = request(
        "POST",
        f"{base}/tenant/deactivate",
        tenant_id=args.tenant_id,
        api_key=args.api_key,
    )
    assert status == 200 and deactivated["data"]["data_purged"] is True
    print("Contract verification passed.")


if __name__ == "__main__":
    main()
