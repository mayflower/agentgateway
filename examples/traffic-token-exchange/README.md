## Token exchange

These examples show three ways to have agentgateway exchange an inbound user
credential for a per-upstream token at an OAuth authorization server before
forwarding the request:

| Example | Mechanism | Grant |
|---|---|---|
| [extauthz](extauthz/README.md) | `extAuthz` + CEL — builds the token request by hand in YAML | RFC 8693 token exchange, RFC 6749 client credentials |
| [oauth-rfc8693](oauth-rfc8693/README.md) | built-in `backendAuth.oauthTokenExchange` and `backendAuth.oauthClientCredentials` policies | RFC 8693 token exchange, RFC 6749 client credentials |
| [jwt-authz-grant](jwt-authz-grant/README.md) | built-in `backendAuth.oauthTokenExchange` policy | RFC 7523 JWT bearer (including the Microsoft Entra on-behalf-of shape) |

Each sub-example is self-contained with its own Keycloak stack. The stacks use
the same ports (`7080`, `18080`), so run one example's stack at a time.

## Inbound JWT and MCP authentication

Use strict mode and set `jwtValidationOptions.requireDpop` under `jwtAuth`
or `mcpAuthentication` to require DPoP for an issuer.

```yaml
mcpAuthentication:
  issuer: https://id.example.org
  jwks:
    url: https://id.example.org/keys
  audiences: [https://gateway.example.org/mcp]
  jwtValidationOptions:
    requireDpop: true
  resourceMetadata:
    resource: https://gateway.example.org/mcp
```

Without this flag, ordinary bearer JWTs still work. JWTs with `cnf.jkt`
always require a valid proof. The gateway checks the original request URI.
Preserve the original authority and path. When TLS terminates at a trusted
proxy, configure its direct peer networks in the gateway bootstrap config.
The proxy must replace any incoming `X-Forwarded-Proto` with a single
`http` or `https` value.

```yaml
config:
  oauthTrustedProxies: ["192.0.2.0/24"]
```

By default both DPoP validation and MCP OAuth metadata use the original
connection scheme. Deployments previously relying on forwarded headers
for MCP metadata must explicitly configure their trusted proxies.

Proof verification supports ES256 and accepts issuance times up to 120 seconds
in the past or 60 seconds in the future. Replay tracking is process-local
and rejects new proofs when full. Replicas and restarts do not share this
state. The gateway does not issue resource nonces.
