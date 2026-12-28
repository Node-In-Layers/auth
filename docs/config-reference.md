# Configuration & Model Reference

Complete configuration slices and core data types for `@node-in-layers/auth`. Every domain exports a Zod `config.schema` that validates the post-globals system config during `loadSystem`.

---

## `AuthNamespace.Core` (`@node-in-layers/auth/core`)

```typescript
type AuthCoreConfigValue = Readonly<{
  /** Optional replacement user model in "domain.PluralModelName" format. */
  userModel?: string

  /** System-level authorization policies (optional). */
  systemLevelPolicies?: readonly Policy[]

  /** PropertyConfig overrides applied to the built-in Users model. */
  userPropertyOverrides?: Record<string, PropertyConfig<object>>

  /** When true, Users require passwordHash and basic auth is enabled. */
  allowPasswordAuthentication?: boolean
}>
```

---

## `AuthNamespace.Api` (`@node-in-layers/auth/api`)

```typescript
type ApiConfig = Readonly<{
  authorization?: {
    skipAllAuthorization?: boolean
  }

  authentication: Readonly<{
    /**
     * Login approaches tried in order (e.g. LoginApproachServiceName.*).
     * Use [] only when oauth.passthrough.enabled is true.
     */
    loginApproaches: ReadonlyArray<LoginApproachServiceName | string>

    /** Optional override Zod schema for login request payloads. */
    loginPropsSchema?: z.ZodType<JsonObj>

    /** Bypass authentication middleware where honored. Use with caution. */
    skipAllAuthentication?: boolean

    /** Route paths and HTTP methods (defaults: POST /login, POST /token/refresh). */
    loginPath?: string
    loginMethod?: string
    refreshPath?: string
    refreshMethod?: string

    /** Basic auth settings. */
    basicAuthIdentifiers?: ReadonlyArray<'email' | 'username'>
    /** Required when AuthNamespace.Core.allowPasswordAuthentication is true. */
    passwordHashSecretKey?: string

    /** Skip persisting LoginAttempts rows when true. */
    noSaveLoginAttempts?: boolean

    /** System JWT signing & verification settings. */
    jwtSecret?: string
    jwtIssuer?: string
    jwtAudience?: string
    jwtExpiresInSeconds?: number
    jwtAlgorithms?: readonly string[]

    /** Refresh token lifetime & cleanup bounds. */
    refreshTokens?: Readonly<{
      ttlDays?: number
      expiresInMinutes?: number
      cleanupBatchSize?: number
      cleanupMaxQueries?: number
    }>

    /** Server-to-server shared secret login (single secret XOR multi-service map). */
    sharedSecret?: SharedSecretAuthConfig

    /** OAuth / OIDC login, pass-through, token exchange, and client credentials. */
    oauth?: Readonly<{
      tokenEndpoint?: string
      scopes?: readonly string[]
      clientId?: string
      clientSecret?: string
      clientAuth?: TokenExchangeClientAuth
      oidc?: Readonly<{
        issuer?: string
        jwksUris: readonly string[]
        parsePayloadIdentifiers?: (payload: JsonObj) => {
          iss?: string
          sub?: string
        }
      }>
      passthrough?:
        | Readonly<{ enabled: false }>
        | Readonly<{
            enabled: true
            validateMode?: OAuthPassthroughValidateMode // 'jwks' | 'opaque'
            autoProvision?: boolean
            claimMapping?: Readonly<{
              email?: string
              firstName?: string
              lastName?: string
              username?: string
            }>
          }>
      tokenExchange?:
        | Readonly<{ enabled: false }>
        | Readonly<{
            enabled: true
            tokenEndpoint?: string
            clientId?: string
            clientSecret?: string
            clientAuth?: TokenExchangeClientAuth
            defaultAudience?: string
            defaultResource?: string
            defaultScope?: string
            targets?: Readonly<
              Record<
                string,
                Readonly<{
                  tokenEndpoint?: string
                  audience?: string
                  resource?: string
                  scope?: string
                  extraParams?: Readonly<Record<string, string>>
                }>
              >
            >
            extraParams?: Readonly<Record<string, string>>
          }>
      clientCredentials?:
        | Readonly<{ enabled: false }>
        | Readonly<{
            enabled: true
            tokenEndpoint?: string
            clientId?: string
            clientSecret?: string
            clientAuth?: TokenExchangeClientAuth
            scopes?: readonly string[]
            extraParams?: Readonly<Record<string, string>>
          }>
    }>

    /** Legacy fallback settings read by @node-in-layers/auth/client when [AuthNamespace.Client] is omitted. */
    clientBaseUrl?: string
    clientHeaders?: Readonly<Record<string, string>>
    clientRefreshBufferMs?: number
  }>
}>
```

### `SharedSecretAuthConfig`

Single-service and multi-service configurations are mutually exclusive (`XOR`):

```typescript
type SharedSecretAuthConfig = Readonly<{
  enabled?: boolean
  /** Auto-provision a database User record if it does not exist yet (default: true). */
  autoProvision?: boolean
}> &
  XOR<
    Readonly<{
      secret: string | readonly string[]
      defaultServiceName?: string
    }>,
    Readonly<{
      services: Record<
        string,
        | Readonly<{
            secret: string | readonly string[]
            user?: Partial<User>
            roles?: readonly string[]
          }>
        | string
        | readonly string[]
      >
    }>
  >
```

---

## `AuthNamespace.Client` (`@node-in-layers/auth/client`)

```typescript
type AuthClientConfig = Readonly<{
  /** Base URL of the NIL backend (optional when using mcp-client or rest-client wrappers). */
  baseUrl: string
  headers?: Readonly<Record<string, string>>
  loginPath?: string
  refreshPath?: string
  refreshBufferMs?: number
  credentials?: Readonly<{
    basicAuth?: Readonly<{ identifier: string; password: string }>
    apiKeyAuth?: Readonly<{ key: string }>
    oidcAuth?: Readonly<{ token: string }>
    sharedSecretAuth?: Readonly<{ secret: string; serviceName?: string }>
    oauth?: ApiAuthenticationOAuthConfig
  }>
}>
```

---

## `AuthNamespace.HttpClient` (`@node-in-layers/auth/http-client`)

Optional root slice used only to override `sanitizeLogging` on `services.createClient`. Individual client configurations (`HttpClientConfig`) belong inside your own domain configs—see [docs/http-client.md](./http-client.md).

```typescript
type HttpClientDomainConfigValue = Readonly<{
  logging?: Readonly<{
    createClient?: FunctionLoggingOptions<
      readonly [HttpClientConfig],
      AuthenticatedHttpClient
    >
  }>
}>
```

---

## Default Login Request Shape (`DefaultLoginRequestSchema`)

Exactly one built-in login payload must be provided per login request unless `authentication.loginPropsSchema` overrides it:

```typescript
type DefaultLoginRequest = Readonly<{
  basicAuth?: Readonly<{ identifier: string; password: string }>
  apiKeyAuth?: Readonly<{ key: string }>
  oidcAuth?: Readonly<{ token: string }>
  sharedSecretAuth?: Readonly<{ secret: string; serviceName?: string }>
}>
```

---

## Core Models (`src/core/models/`)

| Model                    | Purpose                                                                                 | Key Fields                                                                                          |
| ------------------------ | --------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `Users`                  | Local user accounts (including service/NPE users)                                       | `id`, `email`, `username?`, `firstName`, `lastName`, `passwordHash?`, `enabled`, `npeOrganization?` |
| `ApiKeys`                | User-scoped API keys                                                                    | `id`, `userId`, `key`, `name?`, `description?`, `expiresAt?`                                        |
| `RefreshTokens`          | One-time-use rotating refresh tokens                                                    | `id?`, `token`, `userId`, `expiresAt`, `ttlSeconds`, `usedAt?`, `revokedAt?`                        |
| `UserAuthIdentities`     | Links external OIDC `iss` + `sub` to a local `userId`                                   | `id`, `userId`, `iss`, `sub`, `email?`, `username?`                                                 |
| `LoginAttempts`          | Audit trail for login attempts                                                          | `id`, `startedAt`, `endedAt?`, `ip?`, `userAgent?`, `userId?`, `result?`, `loginApproach?`          |
| `Organizations`          | Multi-tenant organization records                                                       | `id`, `name`, `ownerUserId`                                                                         |
| `OrganizationAdmins`     | Admin memberships for an organization                                                   | `id`, `organizationId`, `userId`                                                                    |
| `OrganizationAttributes` | Key/value attributes (roles, tags) for a user in an org                                 | `id`, `organizationId`, `userId`, `key`, `value`                                                    |
| `Policies`               | Authorization policy rules (see [authorization-concept.md](./authorization-concept.md)) | `id`, `name`, `description?`, `organizationId?`, `action`, `resources`, `userIds?`, `attributes?`   |
