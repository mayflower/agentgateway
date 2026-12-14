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

## DPoP (RFC 9449)

The gateway can act as an OAuth client towards a backend and as a resource
server for incoming requests. Configure each hop separately. Use HTTPS and
the default Authorization header location. A proof covers one HTTP method
and target URI. The gateway cannot reuse the caller's proof at the backend.

### Token exchange and JWT bearer grants

Set `dpop: true` in a standalone `backendAuth.oauthTokenExchange` policy.
This example requests a DPoP-bound token using an RFC 7523 assertion.
Omit `grantType` for RFC 8693 token exchange.

```yaml
backendAuth:
  oauthTokenExchange:
    host: https://id.example.org/token
    grantType: jwtBearer
    resources: [https://tasks.example.org/api]
    scopes: [tasks.read]
    dpop: true
```

The gateway generates an ES256 signing key in memory per policy and keeps it
with the token cache. It requires a final `token_type` of `DPoP`. Each backend
request gets a fresh proof covering the access token hash and the effective
request method and URI after rewriting, excluding query and fragment.

The gateway retries one explicit `use_dpop_nonce` challenge at the token
endpoint. It stores nonces separately for each token endpoint and resource
origin, including values supplied with successful responses. On a resource
401 with a DPoP `use_dpop_nonce` challenge and a valid `DPoP-Nonce`, the
gateway signs one more attempt if the body is replayable. Unknown-length
streams and requests above the configured buffer limit are never retried by
this mechanism. The backend must verify the proof and token binding.

### Cross App Access

Set `dpop: true` inside [backendAuth.crossAppAccess](../traffic-cross-app-access/README.md).
Both servers must support the [ID-JAG key binding extension](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-9.11.1).
The gateway checks the assertion's `cnf.jkt` and uses the same key with the
[JWT-DPoP grant](https://datatracker.ietf.org/doc/html/draft-parecki-oauth-jwt-dpop-grant-02)
at the resource authorization server. Both extensions are Internet-Drafts.

### Inbound JWT and MCP authentication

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

### Kubernetes

Upgrade the CRDs, controller and proxy together. In an `AgentgatewayPolicy`,
set the applicable boolean fields to `true`. All default to `false`.

| Policy | Field |
| --- | --- |
| Token exchange | `spec.backend.auth.oauthTokenExchange.dpop` |
| Cross App Access | `spec.backend.auth.crossAppAccess.dpop` |
| JWT provider | `spec.traffic.jwtAuthentication.providers[].validation.requireDpop` |
| MCP | `spec.backend.mcp.authentication.validation.requireDpop` |

For a managed gateway, set `spec.rawConfig.config.oauthTrustedProxies`
on its `AgentgatewayParameters` when TLS terminates at a trusted proxy.
