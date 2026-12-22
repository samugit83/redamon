# OpenID Connect sign-in

RedAmon can sign in through one OpenID Connect (OIDC) issuer using the authorization code flow with PKCE. It discovers the provider from the issuer URL and verifies the ID token before issuing a normal RedAmon session. This is opt-in; local password login is unchanged.

## Configure the provider

1. Create a confidential web client with authorization code flow and PKCE (`S256`). Register the exact redirect URI `<RedAmon public origin>/api/auth/oidc/callback`. Do not use a wildcard redirect URI.
2. Configure the provider for the `openid email profile` scopes. For first sign-in it must put `email` and the boolean `email_verified: true` in the ID token. `name` is optional.
3. Restrict who can use the client in the provider. Any assigned identity with a verified, unused email can provision a RedAmon account. Use a tenant-specific issuer rather than a multi-tenant discovery endpoint.
4. Set these values in the deployment's `.env` and recreate the webapp after building the updated image. Its entrypoint applies the additive Prisma schema change.

| Setting | Value |
| --- | --- |
| `OIDC_ENABLED` | `true`; requires `RBAC_IDENTITY_ENABLED=true`. |
| `OIDC_ISSUER` | Exact HTTPS issuer (`iss`), not the discovery document URL. |
| `OIDC_BASE_URL` | RedAmon's public HTTPS origin with no path, query or fragment. |
| `OIDC_CLIENT_ID` | The confidential web client's identifier. |
| `OIDC_CLIENT_SECRET` | The client's secret. Keep it out of version control. |
| `OIDC_CLIENT_AUTH_METHOD` | `client_secret_basic` (default), or `client_secret_post` if required by the provider. |

On `/login`, select **Sign in with SSO**. Configure any ingress proxy or telemetry to omit query strings for `/api/auth/oidc/callback`; the query contains a short-lived authorization code. Rate-limit the public SSO endpoints at ingress.

## Account and session behavior

- First sign-in creates a passwordless standard member under the instance's normal member permission defaults. A preexisting email, including a case variant, is never linked automatically. Contact an administrator if the user already has a local account.
- Returning users are identified by issuer and subject, not email. RedAmon does not overwrite the local email or name. Disabled accounts cannot sign in. To block future sign-ins for an existing identity, disable the account rather than deleting it while the identity still has access to the IdP client.
- Sessions follow RedAmon's normal lifetime and revocation rules. Signing out ends the RedAmon session, not the provider session. Blocking an identity at the provider or turning off `OIDC_ENABLED` does not by itself revoke existing RedAmon sessions; use RedAmon's account and session controls as well.
- Downgrading to a release without OIDC can drop the identity mapping table while leaving the passwordless accounts. Back up the database before downgrading.
- Group-to-role mapping, linking existing accounts, provider-initiated logout and enforcing SSO-only login with a local recovery exception are not implemented.

## Local validation

For local development only, running Next.js in development mode allows plain HTTP if **both** the issuer and RedAmon use loopback URLs. Set the same URL that the browser and the Next.js container can reach, e.g. `http://127.0.0.1:8180/realms/redamon-local` for a Keycloak realm and `http://127.0.0.1:3100` for the webapp, using Docker host networking on Linux. Register `http://127.0.0.1:3100/api/auth/oidc/callback` and create a test user in Keycloak with **Email verified** enabled. Use a scratch Postgres database and apply the Prisma schema before starting the webapp. No scan or agent services are needed to verify authentication: sign in, then visit `/api/auth/me` to verify the local account. Sign out and repeat to verify that the same account ID is returned.
