# Sample OAuth 2.0 authorization server

A runnable authorization server built on the authorization server APIs of `micronaut-security-oauth2`.
It is a test suite and a sample, not a product: read [What it leaves out](#what-it-leaves-out) before you copy from it.

| Concern | How |
|---|---|
| Persistence | H2, Liquibase (`src/main/resources/db/changelog`), Micronaut Data JDBC |
| Pages | Micronaut Views Thymeleaf, Bootstrap from a WebJar |
| Resource owner login | `micronaut-security-session`, passwords hashed with `micronaut-security-password-argon2-bouncycastle` |
| Forms | `micronaut-security-csrf` |
| Copy of the pages | `src/main/resources/i18n/messages.properties`, in the language of the `Accept-Language` header |
| Access tokens | JWTs signed with RS256 by `micronaut-security-jwt`; the public key is at `/keys` |

## What the sample implements and what Micronaut Security provides

| Micronaut Security | The sample |
|---|---|
| `AuthorizationController`, `GET /oauth/authorize`: validates the request, issues the code, redirects | `JdbcOauthApplicationProvider`: looks up registered applications |
| `AuthorizationCodeStore` API | `JdbcAuthorizationCodeStore`: saves the SHA-256 digest of the code and consumes it once |
| `AuthorizationConsentHandler` API, which denies by default | `DatabaseAuthorizationConsentHandler`, `ConsentController`: the consent page and the saved consents |
| `ReactiveTokenController`, `POST /oauth/token`: reads the client credentials, picks the handler of the `grant_type` | `AuthorizationCodeGrantTypeHandler`, `RefreshTokenGrantTypeHandler`, `ClientAuthenticator` |
| `CodeChallengeVerifierResolver`: PKCE | Used by `AuthorizationCodeGrantTypeHandler` |
| `ClientIdGenerator` API, `ClientSecretGenerator` | `RandomClientIdGenerator`, `OauthApplicationService`: saves the SHA-256 digest of the secret |
| `AccessRefreshTokenGenerator`, `RefreshTokenPersistence` API | `TokenIssuer`, `JdbcRefreshTokenPersistence`, `RandomRefreshTokenGenerator` |
| `OauthAuthorizationServerController`, `GET /.well-known/oauth-authorization-server` | Configuration only |

## Run it

```
./gradlew :test-suite-oauth-server:run
```

The server listens on http://localhost:8080 and creates these fixtures at startup (`DemoData`).
Set `sample.demo-data.enabled=false` to skip them.

| | |
|---|---|
| User | `sherlock` / `elementary` |
| Application | client id `demo-client`, client secret `demo-client-secret`, redirect URL `http://localhost:9090/callback` |

The database is in memory: everything is lost when the server stops. So is the signing key, which is generated at startup.

## Try the authorization code flow

The example uses the code verifier and the code challenge of RFC 7636, Appendix B.

1. Open this URL in a browser. Log in as `sherlock` and allow the request.

   ```
   http://localhost:8080/oauth/authorize?response_type=code&client_id=demo-client&redirect_uri=http%3A%2F%2Flocalhost%3A9090%2Fcallback&scope=profile&state=af0ifjsldkj&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
   ```

2. The browser is sent to `http://localhost:9090/callback?code=...&state=af0ifjsldkj&iss=...`. Nothing listens
   there, so the browser reports an error. Copy the value of `code` from the address bar. It is valid for 60 seconds.

3. Redeem the code:

   ```
   curl -u demo-client:demo-client-secret http://localhost:8080/oauth/token \
     -d grant_type=authorization_code \
     -d code=PASTE_THE_CODE \
     -d redirect_uri=http://localhost:9090/callback \
     -d code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
   ```

4. Use the refresh token of the response. Each refresh token works once: the response has a new one.

   ```
   curl -u demo-client:demo-client-secret http://localhost:8080/oauth/token \
     -d grant_type=refresh_token \
     -d refresh_token=PASTE_THE_REFRESH_TOKEN
   ```

Then visit http://localhost:8080/consents to withdraw the authorization, which also revokes the refresh tokens, and
http://localhost:8080/applications to register an application of your own.

## Tests

```
./gradlew :test-suite-oauth-server:test
```

`AuthorizationCodeFlowTest` covers the flow and the requests the server has to reject. `ApplicationsTest` covers
registration, ownership and withdrawing an authorization.

## What it leaves out

- The login form is not protected against login CSRF: the CSRF token lives in the HTTP session, and there is none
  before the user logs in.
- No rate limiting or lockout on the login form and on the token endpoint.
- Using a revoked refresh token again does not revoke the tokens issued from it, which RFC 9700 Section 4.14.2
  recommends.
- Access tokens cannot be revoked. They expire.
- The signing key is generated at startup and is not rotated. `issuer` is fixed in `application.properties`.
- Sessions are kept in memory, and expired authorization codes are only deleted when someone tries to use them.
- Scopes are just names: there is no user info endpoint and no OpenID Connect.
