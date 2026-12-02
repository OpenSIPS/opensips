# HTTP health probes

The `http_health` module adds two GET endpoints to the `httpd` listener:

| Endpoint | Response |
| --- | --- |
| `/healthz` | `200 ok` while the HTTP handler can respond, including during draining. |
| `/readyz` | `200 ready` when the core is running and the configured readiness group has a positive status; otherwise `503 not ready`. |

Use `/healthz` for liveness and `/readyz` for readiness. Liveness does not check
SIP worker responsiveness. Neither endpoint changes SIP routing or OPTIONS replies.

Only GET requests to the exact paths are supported. A trailing slash or other
path suffix returns `404`; other methods are rejected.

## Configuration

Load `httpd` and `http_health` to enable the endpoints. They share the listener
configured by `httpd`.

```opensips
loadmodule "httpd.so"
modparam("httpd", "ip", "127.0.0.1")
modparam("httpd", "port", 8888)

loadmodule "http_health.so"
modparam("http_health", "readiness_group", "drain")
```

`readiness_group` names a Status/Report group and checks its default identifier.
It defaults to an empty string, which checks only the core status. A configured
group that is missing or has a non-positive status makes `/readyz` return `503`.

To use `drain` as shown above, also load and configure the `drain` module and its
dependencies. Enabling drain makes `/readyz` return `503`; disabling drain restores
`200` once the core is running. `/healthz` continues to return `200` in both cases.

Keep the HTTP listener accessible only to trusted health checkers, particularly
if other loaded modules expose management operations on the same listener.

If `httpd` authentication is enabled, health checkers must send the credentials.
