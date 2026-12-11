# keycloak-event-webhook

A Keycloak event listener that posts user and admin events, signed, to an HTTP endpoint of your
own, so your application can act on what happens inside Keycloak: tell users about failed sign-ins
or a locked account, warn the old address when an e-mail changes, feed an audit trail.

- **Signed like [Standard Webhooks](https://www.standardwebhooks.com/).** HMAC-SHA256 with the
  `webhook-id`, `webhook-timestamp` and `webhook-signature` headers, so the receiver can verify
  requests with an existing library.
- **Adds what Keycloak does not store.** Selected request headers (by default `User-Agent`) are
  copied into the payload while the request is still at hand.
- **Never slows down a login.** Events are sent only after the transaction that raised them has
  committed, from a background thread, with a bounded queue.
- **No dependencies.** JDK `HttpClient`, and the Jackson library Keycloak already ships.
- **Read-only status in the admin console.** Server info → Providers shows the settings and the
  delivery counters.

## Compatibility

| | |
|---|---|
| Keycloak | 26.8.x (built and integration-tested against the version in `pom.xml`) |
| Java | 21 |

## Build

```bash
mvn -B verify
# without a local JDK:
docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v "$PWD":/w -w /w \
  maven:3.9-eclipse-temurin-21 mvn -B -Dmaven.repo.local=/w/.m2 verify
```

`mvn verify` also checks formatting (Spotless with palantir-java-format) and member order
(Checkstyle `DeclarationOrder`). `mvn spotless:apply` fixes the formatting.

The jar is `target/keycloak-event-webhook-<version>.jar`. Released jars and their `.sha256` files
are attached to the [GitHub releases](https://github.com/allen0099/keycloak-event-webhook/releases).

## Install and enable

1. Copy the jar into Keycloak's `providers/` directory (run `kc.sh build` afterwards if you use an
   optimized image).
2. Set at least the URL and the secret, and restart:

   ```bash
   kc.sh start ... \
     --spi-events-listener--webhook--url=https://receiver.example.com/hooks/keycloak \
     --spi-events-listener--webhook--secret=whsec_$(head -c 32 /dev/urandom | base64)
   ```

   Keep the secret: the receiver needs the same value.

3. Add `webhook` to the realm's event listeners: **Realm settings → Events → Event listeners**, or

   ```bash
   kcadm.sh update events/config -r myrealm -s 'eventsListeners=["jboss-logging","webhook"]'
   ```

   List every listener the realm should keep: the value replaces the whole list.

Without a URL the listener is installed but sends nothing. Keycloak logs a `KC-SERVICES0047`
warning at startup because event listeners are an internal SPI; see [Upgrading](#upgrading).

**Rollback:** remove `webhook` from the realm's event listeners. The jar can stay installed.

## Configuration

Server-level options, the same for every realm that enables the listener. As command-line options
they are `--spi-events-listener--webhook--<name>`; as environment variables
`KC_SPI_EVENTS_LISTENER__WEBHOOK__<NAME>` (upper case, `-` becomes `_`).

| Option | Meaning | Default |
|---|---|---|
| `url` | Receiver URL, `http` or `https` | unset: nothing is sent |
| `secret` | Signing secret: base64 of 24–64 bytes, optionally prefixed with `whsec_` | required with `url` |
| `include-events` | Comma-separated [user event types](https://www.keycloak.org/docs-api/latest/javadocs/org/keycloak/events/EventType.html) to send | every type |
| `include-admin-events` | Also send admin events | `false` |
| `include-representation` | Include the admin event's representation (only recorded when the realm has *Include representation* on). It can hold personal data | `false` |
| `capture-headers` | Comma-separated request headers to copy into the payload; empty for none | `User-Agent` |
| `connect-timeout-millis` | Connect timeout | `2000` |
| `request-timeout-millis` | Timeout of one attempt | `5000` |
| `max-retries` | Retries after a connection error, 408, 429 or 5xx; waits 1 s, 2 s, 4 s, … in between | `3` |
| `queue-size` | Events waiting for delivery; when full, new events are dropped | `1000` |

Once `url` is set, an invalid value (unknown event type, malformed secret, non-numeric timeout)
stops Keycloak at startup with a message naming the option, rather than losing events quietly.

The realm's *Save events* setting is independent: listeners receive events whether or not the realm
stores them.

## Requests

```http
POST /hooks/keycloak HTTP/1.1
Content-Type: application/json
User-Agent: keycloak-event-webhook/0.1.0
webhook-id: 3f6c2a5e-…            (the event id; the same on every retry)
webhook-timestamp: 1765432100     (seconds, set per attempt)
webhook-signature: v1,<base64 HMAC-SHA256>
```

Any 2xx response counts as delivered. A connection error, 408, 429 or 5xx is retried; any other
status is not.

### User event

```json
{
  "version": 1,
  "kind": "user",
  "id": "3f6c2a5e-…",
  "time": 1765432100123,
  "type": "LOGIN_ERROR",
  "realmId": "…",
  "realmName": "myrealm",
  "clientId": "account-console",
  "userId": "…",
  "sessionId": null,
  "ipAddress": "203.0.113.7",
  "error": "invalid_user_credentials",
  "details": { "username": "alice", "auth_method": "openid-connect" },
  "request": { "headers": { "User-Agent": "Mozilla/5.0 …" } }
}
```

### Admin event (`include-admin-events=true`)

```json
{
  "version": 1,
  "kind": "admin",
  "id": "…",
  "time": 1765432100123,
  "operationType": "UPDATE",
  "resourceType": "USER",
  "resourcePath": "users/…",
  "realmId": "…",
  "realmName": "myrealm",
  "error": null,
  "details": {},
  "authDetails": { "realmId": "…", "realmName": "master", "clientId": "…", "userId": "…", "ipAddress": "198.51.100.1" },
  "representation": null,
  "request": { "headers": { "User-Agent": "…" } }
}
```

- Every key is always present; a value Keycloak does not have is `null`. `version` changes only
  when the shape does.
- `time` is in epoch milliseconds. `authDetails.clientId` is the client's internal id, not its
  `clientId`.
- `details` is whatever Keycloak recorded for the event, for example `username` and `auth_method`,
  or `reason`, `num_failures` and `not_before` for `USER_DISABLED_BY_TEMPORARY_LOCKOUT`.
- `request.headers` has one key per `capture-headers` entry, `null` when the request did not send it
  or the event was not raised by an HTTP request (a background job).

### Verifying a request

With the [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks) library for
your language, for example Python:

```python
from standardwebhooks.webhooks import Webhook

payload = Webhook(secret).verify(request_body, request_headers)  # raises if invalid or older than 5 min
```

Or by hand: base64-decode the secret (after `whsec_`), compute HMAC-SHA256 over
`{webhook-id}.{webhook-timestamp}.{raw body}`, base64-encode it, and compare it in constant time
with the part after `v1,` of `webhook-signature`. Reject timestamps more than a few minutes away
from now, and use `webhook-id` to ignore a retry of an event you already handled.

## Delivery

- An event is queued only when the transaction that raised it commits. Events of a rolled-back
  transaction are never sent.
- One background thread per Keycloak node sends the queue in order. The request that raised the
  event does not wait for it.
- Nothing is persisted. An event is lost when every retry fails, when the queue is full, or when
  Keycloak stops before sending it. Each loss is logged at `WARN` or `ERROR` with the event id
  only, and counted under Server info. If you need every event, also keep *Save events* on and
  reconcile from Keycloak's events API by id.
- In a cluster each node sends the events it raised.

## Server info

**Server info → Providers → eventsListener → webhook** shows, read only: the URL (without user
info or query), whether a secret is configured (never its value), the event selection, and the
`sent`, `failed`, `dropped` and `queued` counters since the node started.

## Security notes

- The payload can hold personal data (user names, e-mail addresses, IP addresses, User-Agent).
  Use `https` for receivers outside the host or private network, and `include-events` to send
  only what you need. Payloads are never logged.
- The receiver must verify the signature and the timestamp; the endpoint is otherwise open to
  anyone who can reach it.
- `https` uses the JVM's default trust store.
- Redirects are not followed.

## Upgrading

`EventListenerProvider` is an internal Keycloak SPI, so Keycloak logs `KC-SERVICES0047` at startup.
**Retest on every Keycloak upgrade.** CI runs the end-to-end test against the Keycloak version in
`pom.xml`, and Renovate bumps that version.

## Testing

- `mvn verify` runs the unit tests and the formatting and member-order checks.
- [`src/it/e2e.py`](src/it/e2e.py) (Python 3, standard library only) runs a receiver that verifies
  every signature, creates a throwaway realm, raises admin, `LOGIN`, `LOGIN_ERROR`,
  `USER_DISABLED_BY_TEMPORARY_LOCKOUT` and `LOGOUT` events through the Admin REST API and the token
  endpoint, and checks what arrived and the Server info counters:

  ```bash
  secret="whsec_$(head -c 32 /dev/urandom | base64)"
  docker run -d --name kc --network host \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    -v "$PWD/target/keycloak-event-webhook-<version>.jar:/opt/keycloak/providers/keycloak-event-webhook.jar:ro" \
    "quay.io/keycloak/keycloak:$(mvn -B -q help:evaluate -Dexpression=keycloak.version -DforceStdout)" start-dev \
    --spi-events-listener--webhook--url=http://127.0.0.1:8090/hook \
    --spi-events-listener--webhook--secret="$secret" \
    --spi-events-listener--webhook--include-events=LOGIN,LOGIN_ERROR,USER_DISABLED_BY_TEMPORARY_LOCKOUT \
    --spi-events-listener--webhook--include-admin-events=true \
    --spi-events-listener--webhook--include-representation=true
  python3 src/it/e2e.py --base-url http://127.0.0.1:8080 --admin-user admin --admin-password admin --secret "$secret"
  ```

  The realm (default `webhook-e2e`, refused if it exists) is deleted afterwards unless `--keep`.

## Releasing

Commits follow [Conventional Commits](https://www.conventionalcommits.org/).
[release-please](https://github.com/googleapis/release-please) keeps a release PR open that bumps
the version in `pom.xml` and updates `CHANGELOG.md`. Merging it tags `vX.Y.Z`, creates the GitHub
release, and attaches `keycloak-event-webhook-X.Y.Z.jar` and its `.sha256`.

- Before 1.0.0, `feat` bumps the minor version, `fix` the patch version, and breaking changes the
  minor version.
- Release PRs are opened with `GITHUB_TOKEN`, so they do not trigger CI by themselves. They only
  change the version and changelog of a commit that already passed CI on `main`, and the release job
  runs `mvn verify` again at the tag. To run CI on the release PR anyway, start the **CI** workflow
  manually on the release-please branch.

## License

[Apache License 2.0](LICENSE)
