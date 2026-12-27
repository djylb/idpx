# idpx

**Let people sign in to your Go program with the account they already have at
work: through OpenID Connect or LDAP.**

An identity provider is the service that knows the users of a company and checks
their passwords. idpx has the four connections between it and your program, as
separate packages.

Use it when

- your web application needs a "Sign in with your company account" button;
- users should log in with their Active Directory or OpenLDAP password, and their
  groups decide what they may do;
- a company wants to create and disable the users of your application from its own
  directory (SCIM);
- a command line program or a TV has no browser, so the user confirms a short code
  on another device.

It is not an identity provider and has no login page, user table or sessions.
SAML is not covered. If all your users have an account in your own database, you
need a password hash and not this library.

What sets it apart from putting protocol libraries together:

- Every sign-in uses PKCE and a nonce, and there is no switch to turn them off.
  A provider at an `https` address is only ever asked over HTTPS; an `http`
  address works for a provider in your own network.
- Signing keys are cached and renewed when the provider changes them. A short
  outage of the provider does not stop logins.
- LDAP covers what directories do differently: nested groups, groups with
  thousands of members, pages, and disabled accounts.
- Errors come in a few kinds, so that you can tell a wrong password from an
  unreachable server.
- Each client has a fake server for your tests, in the same process.

```sh
go get github.com/djylb/idpx
```

Requires Go 1.26.

## Sign in with OpenID Connect

`client` is an `oidc.Client`. Use one for the whole program; its zero value works.

```go
cfg := oidc.Config{
	Issuer:      "https://login.example",
	ClientID:    "web-client",
	RedirectURL: "https://app.example/callback",
	Scopes:      []string{"profile", "email"},
}

// Start: build the authorization URL and save the request.
request := oidc.AuthRequest{
	State:    oidc.GenerateState(),
	Nonce:    oidc.GenerateNonce(),
	Verifier: oidc.GenerateVerifier(),
}
authorizationURL, err := client.AuthURL(ctx, cfg, request)
if err != nil {
	return err
}
```

Send the browser there. When it comes back to `RedirectURL`, compare the `state`
with the saved one and exchange the `code`:

```go
token, err := client.Exchange(ctx, cfg, code, request)
if err != nil {
	return err
}
fmt.Println(token.Claims["sub"])
```

## Check a password with LDAP

```go
conn, err := dir.Connect(ctx)
if err != nil {
	return err
}
defer func() { _ = conn.Close() }()

if err := conn.BindService(ctx); err != nil {
	return err
}
found, err := conn.FindLogin(ctx, "alice")
if err != nil {
	return err
}
if err := conn.Complete(ctx, found, nil); err != nil {
	return err
}
fmt.Println(found.DN, found.Subject, found.Email, found.Active)
```

Then `conn.BindUser(ctx, found.DN, password)` checks the password. The
[runnable example](ldap/example_test.go) shows how to create `dir`.

| You want | Package |
| --- | --- |
| Sign-in and back-channel logout with OpenID Connect | [`oidc`](https://pkg.go.dev/github.com/djylb/idpx/oidc) |
| Passwords, groups and a full read of a directory | [`ldap`](https://pkg.go.dev/github.com/djylb/idpx/ldap) |
| A SCIM server on top of your user table | [`scim`](https://pkg.go.dev/github.com/djylb/idpx/scim) |
| Sign-in with a short code from another device | [`devicegrant`](https://pkg.go.dev/github.com/djylb/idpx/devicegrant) |
| Fakes for tests | [`oidctest`](https://pkg.go.dev/github.com/djylb/idpx/oidc/oidctest), [`ldaptest`](https://pkg.go.dev/github.com/djylb/idpx/ldap/ldaptest), [`scimtest`](https://pkg.go.dev/github.com/djylb/idpx/scim/scimtest) |

## Good to know

- Save the `AuthRequest` in the session of the browser and use it once. Without
  the check of `state`, another site can log your user in to a foreign account.
- Identify a user by `sub` and the issuer, not by the email address, which can
  change hands.
- Check `Entry.Active` before `BindUser`. Some directories accept the password of
  a disabled account.
- LDAP uses TLS unless you set `Plaintext`, and then you must also say which
  servers are allowed.
- `scim.Server` does not check who is calling. Put your authentication in front.

See the [API reference](https://pkg.go.dev/github.com/djylb/idpx) for the rest.

## License

[Apache-2.0](LICENSE)
