#!/usr/bin/env python3
"""End-to-end test for keycloak-event-webhook. Python 3 standard library only.

Runs a receiver that checks every request's Standard Webhooks signature, creates a throwaway realm
with the `webhook` listener and brute-force detection, then through the Admin REST API and the
token endpoint: creates a user (admin event), signs in (LOGIN), fails the password until the
account is locked (LOGIN_ERROR, USER_DISABLED_BY_TEMPORARY_LOCKOUT) and signs out (LOGOUT, which
is left out of include-events and must not arrive). Checks what arrived and the counters under
Server info. Deletes the realm afterwards (unless --keep).

Keycloak must run with the jar and these options (see the `integration` job in ci.yml):

  --spi-events-listener--webhook--url=http://127.0.0.1:8090/hook
  --spi-events-listener--webhook--secret=<the --secret given here>
  --spi-events-listener--webhook--include-events=LOGIN,LOGIN_ERROR,USER_DISABLED_BY_TEMPORARY_LOCKOUT
  --spi-events-listener--webhook--include-admin-events=true
  --spi-events-listener--webhook--include-representation=true

  python3 src/it/e2e.py --base-url http://127.0.0.1:8080 --admin-user admin --admin-password admin \\
      --secret whsec_... [--receiver-port 8090] [--realm webhook-e2e] [--keep]
"""

import argparse
import base64
import hashlib
import hmac
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER_AGENT = "webhook-e2e/1.0"
PASSWORD = "Correct-horse-1"
FAILURE_FACTOR = 3


# ---------------------------------------------------------------- receiver

class Receiver:
    """Collects verified payloads; counts requests whose signature or timestamp is wrong."""

    def __init__(self, port, secret):
        self.key = base64.b64decode(secret.removeprefix("whsec_"))
        self.events, self.rejected, self.lock = [], [], threading.Lock()
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                problem = receiver.verify(self.headers, body)
                with receiver.lock:
                    if problem:
                        receiver.rejected.append(problem)
                    else:
                        receiver.events.append({"headers": dict(self.headers), "body": json.loads(body)})
                self.send_response(401 if problem else 204)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def verify(self, headers, body):
        msg_id, ts, sig = (headers.get(h) for h in ("webhook-id", "webhook-timestamp", "webhook-signature"))
        if not (msg_id and ts and sig):
            return "missing webhook-* headers"
        if abs(time.time() - int(ts)) > 300:
            return f"timestamp {ts} too far from now"
        expected = base64.b64encode(hmac.new(self.key, f"{msg_id}.{ts}.".encode() + body, hashlib.sha256).digest())
        if not any(hmac.compare_digest(s.removeprefix("v1,").encode(), expected) for s in sig.split()):
            return f"bad signature for {msg_id}"
        return None

    def wait_for(self, predicate, what, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                found = [e["body"] for e in self.events if predicate(e["body"])]
            if found:
                return found
            time.sleep(0.2)
        raise AssertionError(f"timed out waiting for {what}")

    def bodies(self):
        with self.lock:
            return [e["body"] for e in self.events]


# ---------------------------------------------------------------- Keycloak

def call(method, url, token=None, body=None, form=None):
    headers = {"User-Agent": USER_AGENT}
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors="replace")


def admin_token(base, user, password):
    status, body = call("POST", f"{base}/realms/master/protocol/openid-connect/token",
                        form={"grant_type": "password", "client_id": "admin-cli", "username": user, "password": password})
    assert status == 200, (status, body)
    return body["access_token"]


def password_grant(base, realm, password):
    return call("POST", f"{base}/realms/{realm}/protocol/openid-connect/token",
                form={"grant_type": "password", "client_id": "e2e-cli", "username": "alice", "password": password,
                      "scope": "openid"})


def setup_realm(base, token, realm):
    admin = f"{base}/admin/realms"
    status, _ = call("GET", f"{admin}/{realm}", token)
    if status != 404:
        sys.exit(f"realm {realm} already exists; pick another with --realm")
    status, body = call("POST", admin, token, {
        "realm": realm, "enabled": True,
        "eventsListeners": ["jboss-logging", "webhook"],
        "adminEventsEnabled": True, "adminEventsDetailsEnabled": True,
        "bruteForceProtected": True, "permanentLockout": False, "failureFactor": FAILURE_FACTOR,
        "waitIncrementSeconds": 60, "maxFailureWaitSeconds": 300, "quickLoginCheckMilliSeconds": 1,
    })
    assert status == 201, (status, body)
    status, body = call("POST", f"{admin}/{realm}/clients", token, {
        "clientId": "e2e-cli", "publicClient": True, "directAccessGrantsEnabled": True,
    })
    assert status == 201, (status, body)
    status, body = call("POST", f"{admin}/{realm}/users", token, {
        "username": "alice", "email": "alice@example.com", "emailVerified": True, "enabled": True,
        "firstName": "Alice", "lastName": "Example",
        "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}],
    })
    assert status == 201, (status, body)


# ---------------------------------------------------------------- test

class Checks:
    def __init__(self):
        self.failed = 0

    def check(self, name, ok, detail=""):
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))
        self.failed += not ok

    def note(self, text):
        print(f"NOTE  {text}")


def run(args):
    receiver = Receiver(args.receiver_port, args.secret)
    base = args.base_url.rstrip("/")
    token = admin_token(base, args.admin_user, args.admin_password)
    c = Checks()
    setup_realm(base, token, args.realm)
    try:
        def ours(e, **match):
            return e.get("realmName") == args.realm and all(e.get(k) == v for k, v in match.items())

        created = receiver.wait_for(
            lambda e: e["kind"] == "admin" and e["operationType"] == "CREATE" and e["resourceType"] == "USER"
            and e["realmName"] == args.realm, "admin event CREATE USER")[0]
        c.check("admin event: CREATE USER arrives", True)
        c.check("admin event: carries the representation (include-representation=true)",
                created["representation"] is not None and "alice" in created["representation"])
        c.check("admin event: carries the caller's User-Agent",
                created["request"]["headers"].get("User-Agent") == USER_AGENT, created["request"])
        # authDetails.clientId is the client's internal id, not its clientId
        c.check("admin event: authDetails name the acting admin's realm and user",
                created["authDetails"]["realmName"] == "master" and created["authDetails"]["userId"],
                created["authDetails"])

        status, tokens = password_grant(base, args.realm, PASSWORD)
        assert status == 200, (status, tokens)
        login = receiver.wait_for(lambda e: ours(e, type="LOGIN"), "LOGIN")[0]
        c.check("LOGIN: arrives with userId, sessionId, IP", all(login[k] for k in ("userId", "sessionId", "ipAddress")),
                login)
        c.check("LOGIN: carries the User-Agent", login["request"]["headers"].get("User-Agent") == USER_AGENT,
                login["request"])

        for _ in range(FAILURE_FACTOR + 1):
            password_grant(base, args.realm, "wrong-password")
            time.sleep(0.1)
        errors = receiver.wait_for(lambda e: ours(e, type="LOGIN_ERROR"), "LOGIN_ERROR")
        c.check("LOGIN_ERROR: arrives with the user, the error and the User-Agent",
                errors[0]["userId"] == login["userId"] and errors[0]["error"]
                and errors[0]["request"]["headers"].get("User-Agent") == USER_AGENT, errors[0])
        locked = receiver.wait_for(lambda e: ours(e, type="USER_DISABLED_BY_TEMPORARY_LOCKOUT"),
                                   "USER_DISABLED_BY_TEMPORARY_LOCKOUT")[0]
        c.check("USER_DISABLED_BY_TEMPORARY_LOCKOUT: arrives for the user", locked["userId"] == login["userId"], locked)
        c.note(f"lockout event: ipAddress={locked['ipAddress']!r} "
               f"User-Agent={locked['request']['headers'].get('User-Agent')!r} details={locked['details']}")

        status, _ = call("POST", f"{base}/realms/{args.realm}/protocol/openid-connect/logout",
                         form={"client_id": "e2e-cli", "refresh_token": tokens["refresh_token"]})
        c.check("logout succeeds", status in (200, 204), status)
        time.sleep(3)
        types = {e.get("type") for e in receiver.bodies() if ours(e)}
        c.check("events outside include-events are not sent (LOGOUT)", "LOGOUT" not in types, types)
        c.check("every request had a valid signature", not receiver.rejected, receiver.rejected)
        ids = [e["id"] for e in receiver.bodies()]
        c.check("event ids are unique", len(ids) == len(set(ids)), ids)

        status, info = call("GET", f"{base}/admin/serverinfo", token)
        op = info["providers"]["eventsListener"]["providers"]["webhook"].get("operationalInfo", {})
        c.check("server info: shows the url", op.get("url") == f"http://127.0.0.1:{args.receiver_port}/hook", op)
        c.check("server info: does not show the secret", args.secret not in json.dumps(op), op)
        c.check("server info: counts the deliveries", int(op.get("sent", 0)) >= len(ids)
                and op.get("failed") == "0" and op.get("dropped") == "0", op)
    finally:
        if not args.keep:
            call("DELETE", f"{base}/admin/realms/{args.realm}", admin_token(base, args.admin_user, args.admin_password))
        receiver.server.shutdown()
    print(f"\n{'FAILED: ' + str(c.failed) if c.failed else 'all checks passed'}")
    return 1 if c.failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--secret", required=True, help="the secret Keycloak signs with")
    parser.add_argument("--receiver-port", type=int, default=8090)
    parser.add_argument("--realm", default="webhook-e2e")
    parser.add_argument("--keep", action="store_true", help="keep the realm afterwards")
    sys.exit(run(parser.parse_args()))


if __name__ == "__main__":
    main()
