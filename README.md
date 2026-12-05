# idpx

Go clients for OpenID Connect providers and LDAP directories, a SCIM 2.0
service provider and an in-memory device authorization broker. Requires Go 1.26.0 or later.

| Package | Contents |
| --- | --- |
| `github.com/djylb/idpx/oidc` | Discovery, cached signing keys, authorization code with PKCE, ID tokens, UserInfo and back-channel logout |
| `github.com/djylb/idpx/ldap` | StartTLS and LDAPS, simple binds, user and group lookups, paged directory reads |
| `github.com/djylb/idpx/scim` | SCIM 2.0 Users and Groups endpoints (RFC 7644) over an application-supplied directory: full filter grammar, offset paging, PATCH, ETags and discovery |
| `github.com/djylb/idpx/scim/scimtest` | In-memory SCIM directory and a conformance check for application directories |
| `github.com/djylb/idpx/devicegrant` | Short-code device authorization with approval from a second terminal and one-time grant collection |
| `github.com/djylb/idpx/oidc/oidctest` | In-process OpenID Connect provider double for tests |
| `github.com/djylb/idpx/ldap/ldaptest` | In-memory LDAPv3 directory double for tests |

The application supplies trusted provider configuration, selects network policy,
manages sessions and stores any directory synchronization state.

## Install

```sh
go get github.com/djylb/idpx/oidc
go get github.com/djylb/idpx/ldap
go get github.com/djylb/idpx/devicegrant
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

## Device authorization

A `devicegrant.Broker` pairs a human-readable short code with a private
device code, waits for an authenticated user's decision, and lets the device
collect the grant once. It runs in memory in one process. Requests and grants
can be application-defined Go types.

```go
b := devicegrant.New[string, string](devicegrant.Config{})
codes, err := b.Start("workstation")
if err != nil {
    return err
}

// Display codes.UserCode. Keep codes.DeviceCode private for polling.
// On the approval page, show the request to an authenticated user.
request, ok := b.Lookup(codes.UserCode)
if !ok {
    return devicegrant.ErrNotPending
}
showForConfirmation(request.Value, request.ExpiresAt)

// After confirmation, authorize this request and issue its grant.
if err := b.Approve(codes.UserCode, func(current devicegrant.Request[string]) (string, error) {
    return authorizeAndIssue(current.Value)
}); err != nil {
    return err
}

// On the device, poll through the application's transport.
reply := b.Poll(codes.DeviceCode)
if reply.Status == devicegrant.Approved {
    use(reply.Grant)
}
```

The display, authorization, transport and grant handling belong to the
application. Keep both codes and grants out of logs. Rate-limit public start
and approval endpoints and authenticate the approver before allowing lookup
or decision.

- `New[R, G](Config{})` creates a broker. Defaults are a ten-minute
  lifetime, five-second minimum polling interval, 1024 outstanding requests,
  system clock and cryptographic randomness. Supply `Clock` (a
  `timeshim.Clock`) and `Rand` for deterministic tests. `SetLimit(n)`
  replaces `Config.Limit` at run time. Lowering it never evicts a request;
  new ones are refused until occupancy falls below it.
- `Start(request)` returns a private 32-byte code encoded as unpadded
  base64url and an eight-letter short code. On reaching the limit it returns
  `ErrFull`. A failing random reader returns its error. `MaxAttempts` bounds
  retries on collisions or rejected samples (default eight); exhaustion
  returns `ErrEntropy`.
- `Lookup(userCode)` returns the request, creation and expiry times, and
  whether the request is pending. Input ignores ASCII case, spaces and hyphens.
- `Approve(userCode, mint)` and `Deny(userCode)` serialize decisions for that
  request. A mint error passes back to the approver and leaves the request
  available for retry until expiry. Missing and already decided requests
  return `ErrNotPending`. Other requests can proceed during minting.
- `Poll(deviceCode)` returns a `Reply` with the status, original request and
  grant. A first poll can be immediate. Every pending poll restarts the
  interval; an early poll yields `SlowDown`. Approval or denial is
  immediately collectable, once. Unknown, expired and consumed codes all
  return `Expired`: a collected entry is removed at once, and the device
  starts over in every case.
- `Active()` prunes expired entries and reports live occupancy without
  exposing payloads. Operations reclaim expired entries as they run. A host
  that stays idle can call `Active` periodically. The broker starts no
  goroutines or timers. Restarting the process ends all outstanding sessions.
- `Wait(ctx, poll, WaitOptions{Interval, Clock})` drives the device. It waits
  before the first poll and adds five seconds after each `SlowDown`. Zero
  options use a five-second interval and the system clock; give the context a
  deadline. It returns the approved grant, a context or transport error, or
  `ErrDenied`, `ErrExpired` or `ErrStatus` for a denial, expiry or
  unrecognized reply.

A mint callback may operate on other requests. Reentering an operation on the
same request waits for the callback to finish. The deadline applies to
collection even if minting started just before expiry. Arrange for external
credentials to have their own lifetime. Request and grant values are shallow
copies; synchronize access to shared data.

## Test doubles

`oidctest` and `ldaptest` are test helpers for programs that use `oidc` and
`ldap`. They are doubles, not conformant servers.

`oidctest.Provider` serves discovery, a signing-key set, a token endpoint that
accepts one fixed code (`Code`) and returns an ID token signed over the claims
set by `SetClaims`, and UserInfo. `oidctest.New(issuer)` is in-process: use the
provider as the client's `http.RoundTripper` and no socket is needed.
`oidctest.NewTLS()` starts an `httptest` TLS server whose certificate
`Certificate` returns for a root pool. `SetKid`, `SetAlg`, `SetJWKSStatus` and
`RequireClientSecretPost` shape failures; `Verifier`, `DiscoveryRequests` and
`JWKSRequests` report what the client sent.

```go
p, _ := oidctest.New("https://issuer.example")
client := oidc.New(oidc.Options{Transport: p})
p.SetClaims(map[string]any{"iss": p.URL(), "aud": "web", "sub": "u1" /* ... */})
```

`ldaptest.Server` answers simple bind, subtree and base searches with and,
or, not, equality, ordering, presence and extensible-match filters, RFC 2696
paging, AD member ranges (`SetMemberRange`), search result references
(`SetReference`), StartTLS (`SetStartTLS`) and unbind. Serve a `net.Listener`
with `Serve`, one connection with `ServeConn`, or hand an in-memory
connection to the client through `Dial` and `DialTLS`. `Binds` and `Pages`
count requests; `FailSearch` and `FailPage` inject a busy result.

```go
srv := ldaptest.New(ldaptest.Entry{DN: "cn=svc,dc=example", Password: "pw"})
dir, _ := ldap.New(cfg, "pw", ldap.Options{DialContext: srv.Dial})
```

## Errors

Use `errors.Is` with each package's sentinel values. The `devicegrant`
sentinels are described in its section above. The same names in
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
  by `ldaptest` to encode and inspect protocol messages.
- [timeshim](https://github.com/djylb/timeshim) supplies the injectable
  clock used by `devicegrant`.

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
