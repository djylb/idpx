# idpx

Go clients for OpenID Connect providers and LDAP directories. Requires Go 1.26.0 or later.

| Package | Contents |
| --- | --- |
| `github.com/djylb/idpx/oidc` | Discovery, cached signing keys, authorization code with PKCE, ID tokens, UserInfo and back-channel logout |
| `github.com/djylb/idpx/ldap` | StartTLS and LDAPS, simple binds, user and group lookups, paged directory reads |

The application supplies trusted provider configuration, selects network policy,
manages sessions and stores any directory synchronization state.

## Install

```sh
go get github.com/djylb/idpx/oidc
go get github.com/djylb/idpx/ldap
```

## OpenID Connect

Use one `oidc.Client` across requests. Its zero value uses the standard HTTP
transport and system clock. Use `oidc.New(oidc.Options{Transport: tr, Now: now})`
to control network access and time. Custom transports and clocks must support
concurrent calls. The client starts no background workers. The owner of an
injected transport closes idle connections when appropriate.

```go
var client oidc.Client

cfg := oidc.Config{
    Issuer:      "https://issuer.example",
    ClientID:    "web-client",
    RedirectURL: "https://app.example/callback",
    Scopes:      []string{"profile", "email"},
}
request := oidc.AuthRequest{
    State:    oidc.GenerateState(),
    Nonce:    oidc.GenerateNonce(),
    Verifier: oidc.GenerateVerifier(),
}
authorizationURL, err := client.AuthURL(ctx, cfg, request)
// Save request before redirecting to authorizationURL.
```

On the callback, check the returned state against the saved request and
consume the request once. Pass the saved request to the exchange.

```go
token, err := client.Exchange(ctx, cfg, code, storedRequest)
if err != nil {
    return err
}
info, err := client.UserInfo(ctx, token) // Optional.
```

- `AuthURL` always requests `openid` and uses PKCE S256. Public clients send
  their ID in the token request body. Confidential clients use
  `client_secret_basic` unless `Config.ClientSecretPost` selects
  `client_secret_post`.
- `Exchange` checks signature, issuer, audience, authorized party, subject,
  time claims, nonce, optional ACR and any access token hash. For an ID token
  received separately, `VerifyIDToken` takes the expected nonce. Claims keep
  JSON numbers as `json.Number`. Read-only use of the returned map may be
  concurrent. Synchronize changes to the map.
- `Token.Expiry` is the expiry of the access token used for UserInfo. It is
  calculated with the client clock and is zero when the provider supplies
  no lifetime. Applications can use it to schedule reauthorization.
  A future `Client.Refresh` can accept the existing
  `*Token` and return a new `*Token` with updated claims and expiry. This
  release supports the authorization-code grant.
- `UserInfo` uses the token from `Exchange` on the same client and compares
  the returned subject with the verified ID token. For a signed response it
  also checks the signature, issuer and audience. Keep tokens and claims
  private.
- `VerifyLogout` verifies a signed back-channel logout token. The application
  checks replay using `Logout.TokenID` through `Logout.Expiry` plus any
  configured clock skew and identifies which sessions to close.
- The signing algorithm allowlist for ID tokens, logout tokens and signed
  UserInfo is `RS256`, `RS384`, `RS512`, `PS256`, `ES256`, `ES384`
  and `EdDSA`.
- `Discover` returns the required authorization, token and JWKS endpoints
  and any advertised UserInfo, end-session, revocation, device authorization
  and PKCE-method metadata. Code flow always sends an S256 challenge.
- Issuers and discovered endpoints use HTTPS. HTTP redirects are disabled.
  Supply a transport with your application's outbound policy when issuer
  configuration or discovered destinations need further restrictions.

The following `oidc.Options` fields use their corresponding `Default*`
constants when zero. Invalid limits return `ErrConfig` from client operations.

| Field | Default | Purpose |
| --- | --- | --- |
| `Timeout` | 10 seconds | Per-request HTTP timeout, including the response body |
| `MaxBody` | 1 MiB | Maximum response size in bytes, including token responses |
| `DiscoveryTTL` | 1 hour | Fresh lifetime of a discovery document |
| `JWKSMinTTL` | 10 minutes | Minimum key-set lifetime, used when no valid HTTP `max-age` is supplied |
| `JWKSMaxTTL` | 24 hours | Maximum key-set lifetime |
| `RefreshGap` | 1 minute | Minimum gap between early JWKS refreshes and between retries while serving stale data |
| `StaleGrace` | 15 minutes | Maximum additional lifetime after a cache entry expires |

A failed discovery or JWKS refresh can use the corresponding last successfully
validated entry until its original expiry plus `StaleGrace`. A failed attempt
never extends that deadline. Client context cancellation returns an error.
`Check(ctx, cfg)` uses only `cfg.Issuer`, checks discovery and the available
public signing keys, and may request an early JWKS refresh. It returns
`KeyStatus.Count` and `KeyStatus.Expires`. An `Expires` time in the past
indicates a key set served within the grace period.

## LDAP

Create a `Dir` for each directory and share it across requests. The default
schema is Active Directory. Use `SchemaOpenLDAP` for OpenLDAP presets or
`SchemaCustom` for explicit attributes and filters.
Use named fields when constructing an `ldap.Config`, as in this example.

```go
dir, err := ldap.New(ldap.Config{
    URL:      "ldaps://directory.example",
    Schema:   ldap.SchemaOpenLDAP,
    BindDN:   "cn=lookup,dc=example",
    UserBase: "ou=people,dc=example",
}, servicePassword, ldap.Options{})
if err != nil {
    return err
}

conn, err := dir.Connect(ctx)
if err != nil {
    return err
}
defer conn.Close()

if err := conn.BindService(ctx); err != nil {
    return err
}
entry, found, err := conn.FindLogin(ctx, login, nil)
if err != nil {
    return err
}
if !found || !entry.Active {
    return ldap.ErrCredentials
}
return conn.BindUser(ctx, entry.DN, password)
```

- `ldap://` uses StartTLS by default and `ldaps://` negotiates TLS before
  LDAP. For plaintext, set `Config.Plaintext` and supply
  `Options.ValidateEndpoint` to explicitly approve the destination before
  any dial. An injected `Options.DialContext` can apply policy to resolved
  addresses. `Options.Now` affects only TLS verification.
- `Options.MaxConns` limits the number of concurrent connections per `Dir`.
  Each `Connect` opens a fresh connection and holds its slot until `Close`.
  A `Dir` supports concurrent calls. Use bind, lookup and pull operations serially on a
  single `Conn`. `Close` is idempotent, returns the socket close error if
  one occurs, and can interrupt a concurrent operation. Cancellation or a
  deadline during an in-flight request closes the session. A successful user
  bind changes the session identity.
- `FindSubject` uses the configured identity attribute. For a binary identity
  attribute, set `BinaryID` and pass the hexadecimal subject returned in
  `Entry.Subject`. Active Directory's `objectGUID` selects this mode
  automatically. `Conn.TLSState` exposes the negotiated TLS connection state.
- After a service bind, `Pull(ctx, ldap.PullOptions{...})` reads users page by
  page. Leave `Since` empty for a full read or set it to
  `ldap.Since(previousCursor)` for an incremental read with overlap. Set
  `Groups: true` to include membership. Nested and group-search pulls enumerate
  groups under `Config.GroupBase`. An optional `OnPhase` callback runs
  synchronously just before each applicable phase in order. `PhaseUsers` is
  the user read, `PhaseActive` applies any active filter to returned users, and
  `PhaseGroups` performs additional nested or group-side membership searches.
  Direct `memberOf` attributes are read during `PhaseUsers`.
- An unsuccessful pull returns no entries. The caller decides when to commit
  the cursor, how to schedule reads and how to interpret absent users. The
  incremental bound applies to user change times. Plan full reads when
  membership changes may leave user timestamps unchanged.
- Group-search presets use `(objectClass=group)` for AD and
  `(objectClass=groupOfNames)` for OpenLDAP. Group-side membership uses the
  `member` attribute. OpenLDAP `groupOfUniqueNames` and `uniqueMember` are
  currently unsupported. Nested matching needs the AD matching rule and is
  rejected with the OpenLDAP preset. Returned group DNs are parsed,
  case-folded and serialized in normalized LDAP syntax.
- Searches use local results and ignore continuation references
  (`SearchResultReference`). Search errors returned in the final LDAP result
  still apply.

## Errors

Use `errors.Is` with each package's sentinel values. The same names in
different packages have the same category and distinct sentinel values.

| Sentinel | Package | Meaning |
| --- | --- | --- |
| `ErrConfig` | LDAP and OIDC | Invalid configuration or arguments, including LDAP endpoint policy rejection |
| `ErrUnavailable` | LDAP and OIDC | Network failure, unavailable service or connection, temporary provider failure, timeout or cancellation |
| `ErrProviderResponse` | LDAP and OIDC | Malformed or unsupported provider data, or another unexpected provider result |
| `ErrCredentials` | LDAP | Empty user credentials or credentials rejected by a bind |
| `ErrAuthorization` | OIDC | OAuth authorization rejected by the provider, including a denied code exchange or UserInfo request |
| `ErrInvalidToken` | OIDC | Signature or token claims failed verification |

Cancellation and context deadlines also match `context.Canceled` or
`context.DeadlineExceeded` respectively. OIDC UserInfo on a provider without
that endpoint also matches `errors.ErrUnsupported`. A zero LDAP `Dir`
reports `ErrConfig` on connect. Operations on a closed LDAP `Conn` report
`ErrUnavailable`.

## Dependencies

- [go-oidc](https://github.com/coreos/go-oidc) validates OpenID token and
  back-channel logout structure and claims.
- [go-jose](https://github.com/go-jose/go-jose) handles JOSE signatures and
  JWK decoding for the shared key cache.
- [oauth2](https://pkg.go.dev/golang.org/x/oauth2) provides PKCE helpers
  and builds OAuth authorization URLs.
- [go-ldap](https://github.com/go-ldap/ldap) supplies LDAPv3 wire encoding,
  StartTLS, binds, search and paging controls.
- [asn1-ber](https://github.com/go-asn1-ber/asn1-ber) is also used directly
  by the LDAP test peer to encode and inspect protocol messages.

## Verification

```sh
gofmt -l .
go vet ./...
staticcheck -checks all ./...
golangci-lint run ./...
go test -race ./...
```

CI runs the race tests on Linux, macOS and Windows, vets and builds tests
across Go targets, and runs the protocol fixtures under Node.js on js/wasm.
Real network availability follows the platform and the transport in use.

## License

[Apache License 2.0](LICENSE).
