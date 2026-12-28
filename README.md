# Node in Layers Auth - an Official Node in Layers Package

![Unit Tests](https://github.com/node-in-layers/auth/actions/workflows/ut.yml/badge.svg?branch=main)
[![Coverage Status](https://coveralls.io/repos/github/Node-In-Layers/auth/badge.svg?branch=main)](https://coveralls.io/github/Node-In-Layers/auth?branch=main)

<img src="./public/nil.png" width="160" height="150" />

Drop in, fully featured, Authentication and Authorization library for Node In Layers Systems.

This package contains common authentication and authorization types, models and routines. This includes important system building models such as users and organizations as well as resuable and extensible logic for doing authentication and authorization on features and model functions.

## Auth + MCP Client Composition (direct import)

If you want a composed client that merges:

- `@node-in-layers/mcp-client` features/models client, and
- `@node-in-layers/auth/client` features (`login`, `refresh`, `logout`, `getState`, `setState`)

use the auth package's mcp-client entries helper via a **direct path import**:

```typescript
import { createClient } from '@node-in-layers/auth/mcp-client/entries.js'
```

Important:

- Do **not** add `@node-in-layers/auth/mcp-client` to `domains` in core config.
- This is an entries helper, not a domain you register in system config.
- Pass the MCP client config you want to use. The helper adds the auth client domain and auth adapter wiring for you.

### Services layer usage

```typescript
import { ServicesContext } from '@node-in-layers/core'
import { createClient } from '@node-in-layers/auth/mcp-client/entries.js'
import { McpClientNamespace } from '@node-in-layers/mcp-client/types.js'
import * as mcp from '@node-in-layers/mcp-client/mcp/index.js'
import * as yourDomain from '../yourDomain/index.js'
import { AppConfig } from '../types.js'

export const create = (context: ServicesContext<AppConfig>) => {
  const buildClient = async () => {
    return createClient({
      [McpClientNamespace.client]: {
        ...context.config[McpClientNamespace.client],
        domains: [mcp, yourDomain],
      },
    })
  }

  return {
    buildClient,
  }
}
```

### Features layer usage

```typescript
import { FeaturesContext } from '@node-in-layers/core'
import { createClient } from '@node-in-layers/auth/mcp-client/entries.js'
import { McpClientNamespace } from '@node-in-layers/mcp-client/types.js'
import { AppConfig } from '../types.js'

export const create = (context: FeaturesContext<AppConfig, any>) => {
  const getSdk = async () =>
    createClient({
      [McpClientNamespace.client]: context.config[McpClientNamespace.client],
    })

  return { getSdk }
}
```

# Big System Features

- Ability to login a User with basic auth, OIDC, or Api Keys.
- Ability to have protected / unprotected routes for REST and MCP servers
- Treeshakeable Functionality, for backend / frontend uses
- Control who can access a feature
- Control who can access a model, any specific method on that model, and even the individual rows themselves.
- **OAuth 2.0 token exchange (RFC 8693)** for calling downstream services **on behalf of** the caller, using **`getOnBehalfOfHttpClient`** (and optionally **`exchangeAccessToken`**).

## OAuth pass-through

When pass-through is enabled, clients send an upstream Bearer (e.g. OIDC access or ID token). The API can validate it via JWKS, resolve an existing user by `iss` + `sub`, or **auto-provision** a local user and `UserAuthIdentity` on first sight if `autoProvision` is on. **`getPassthroughHttpClient`** (on API services) builds an HTTP client that forwards the same `Authorization` header from the incoming request—useful for proxying to upstream tools or APIs without swapping credentials.

## OAuth token exchange (on-behalf-of)

When **`authentication.oauth.tokenExchange`** is enabled, API services expose **`getOnBehalfOfHttpClient(props?, crossLayerProps)`** and **`exchangeAccessToken(props?, crossLayerProps)`**. These perform an OAuth 2.0 token exchange at your configured token endpoint: the **subject token** is the incoming request’s Bearer (from `crossLayerProps`), unless you pass **`subjectToken`** in `props`. The result is a **downstream access token** you can use to call another API as that user.

**From a feature:** resolve auth API services from your features context (same pattern as other API services), pass **`crossLayerProps`** from the feature invocation, and use an empty props object when the defaults (or a named **target**) already describe the exchange:

```typescript
import { AuthNamespace } from '@node-in-layers/auth'

// Inside a feature implementation (signature simplified):
const http = await context.services[AuthNamespace.Api].getOnBehalfOfHttpClient(
  {},
  crossLayerProps
)
const { data } = await http.get('https://downstream.example/api/v1/resource')
```

`getOnBehalfOfHttpClient` returns an Axios instance whose default `Authorization` header is `Bearer <exchanged access token>`. Use **`exchangeAccessToken`** instead if you only need the token or want to handle HTTP yourself.

You can configure **multiple named targets** (see `authentication.oauth.tokenExchange.targets` in the config reference): each target can point at a different token endpoint and/or audience, resource, and scope for a specific downstream service. To exchange for a **different** service than the default, pass **`target`** with the key used in config:

```typescript
const http = await context.services[AuthNamespace.Api].getOnBehalfOfHttpClient(
  { target: 'billingApi' },
  crossLayerProps
)
```

That run uses the `billingApi` entry’s `tokenEndpoint`, `audience` / `resource` / `scope`, and any `extraParams` merged with the global exchange settings—so one app can broker on-behalf-of access to several backends without duplicating feature code.

## QUICK: How To Use

```bash
1. Install
npm install @node-in-layers/auth
```

2. Configure Your Existing Node-in-Layers system.

```typescript
import { CoreNamespace } from '@node-in-layers/core'
import { DataNamespace } from '@node-in-layers/data'
import * as dataDomain from '@node-in-layers/data'
import { AuthNamespace, LoginApproachServiceName } from '@node-in-layers/auth'
import * as authCore from '@node-in-layers/auth/core/index.js'

// The following are for Backends Only
import * as mcpServerDomain  from '@node-in-layers/mcp-server'
// If using rest api instead of MCP use the following
//import * as restServerDomain  from '@node-in-layers/rest-api'
import * as authApi, { authModelCrudsOverrides } from '@node-in-layers/auth/api/index.js'

const config = {
  [CoreNamespace.root]: {
    domains: [
      dataDomain,

      // Backends Only
      // Add "Transport" Layer (rest-api or mcp-server)
      mcpServerDomain,
      // restServerDomain,

      // ALWAYS needed. (Front or backend)
      authCore, // core models + core services/features

      // Backend Only
      // contains login/authenticate + transport auth wiring
      authApi,
    ],
    layerOrder: ['services', 'features', 'mcp'], // or ['services', 'features', 'express']
    modelFactory: '@node-in-layers/data',
    modelCruds: true,

    // FOR API/BACKENDS ONLY:
    // AUTHORIZATION: Add this as a drop-in replacement to the default cruds factory.
    modelCrudsFactory: authModelCrudsOverrides(),
  },
  // ...
  // Core Configurations
  [AuthNamespace.Core]: {
    systemLevelPolicies: [],
    allowPasswordAuthentication: true,
  },

  // API Configurations (ONLY for backend Apis)
  [AuthNamespace.Api]: {
    // Optional: skip policy middleware (see Authorization section).
    // authorization: { skipAllAuthorization: true },

    // Everything for authentication lives under authentication (like authorization).
    authentication: {
      loginApproaches: [
        // Choose approved authentications
        LoginApproachServiceName.ApiKeyAuthLogin,
        LoginApproachServiceName.BasicAuthLogin,
        LoginApproachServiceName.OidcAuthLogin,
        LoginApproachServiceName.SharedSecretAuthLogin,
      ],
      passwordHashSecretKey: process.env.PASSWORD_HASH_SECRET_KEY!,
      jwtSecret: process.env.AUTH_JWT_SECRET!,
      jwtIssuer: 'my-system',
      jwtAudience: 'my-system-clients',
      jwtExpiresInSeconds: 3600,
      refreshTokens: {
        ttlDays: 30,
        expiresInMinutes: 600,
        cleanupBatchSize: 500,
        cleanupMaxQueries: 20,
      },
      oauth: {
        oidc: {
          jwksUris: ['https://your-provider/.well-known/jwks.json'],
        },
        // Optional upstream Bearer (often with loginApproaches: [] on MCP).
        passthrough: {
          enabled: true,
          validateMode: 'jwks',
          autoProvision: true,
          claimMapping: {},
        },
      },

      // loginPath: '/login',
      // loginMethod: 'POST',
      // refreshPath: '/token/refresh',
      // refreshMethod: 'POST',
    },
  },
}
```

## At A Glance

- Provides core auth models (`Users`, `ApiKeys`, `UserAuthIdentities`, `LoginAttempts`, org/policy models).
- Provides backend auth features: `login()`, `authenticate()`, `refresh()`, and `cleanupRefreshTokens()`.
- Supports multiple login approaches out of the box: Basic Auth, API Key, and OIDC.
- Issues a system JWT + refresh token after successful login, validates JWT on protected requests, and supports token refresh/rotation.
- Works with both REST API and MCP transports.
- Supports custom user models via `AuthNamespace.Core.userModel`.

## Server-to-Server Shared Secret Login

For server-to-server authentication, the shared secret is used only for the
initial login handshake. The API verifies the secret, resolves or
auto-provisions a service user, and returns the same system JWT and refresh
token used by every other login approach. Subsequent requests use the normal
`Authorization: Bearer <jwt>` header.

Add `LoginApproachServiceName.SharedSecretAuthLogin` to
`authentication.loginApproaches`, then configure either one shared secret or a
service dictionary. These configuration shapes are mutually exclusive through
the exported `XOR` type.

### Single service

```typescript
import { AuthNamespace, LoginApproachServiceName } from '@node-in-layers/auth'

const config = {
  [AuthNamespace.Api]: {
    authentication: {
      loginApproaches: [LoginApproachServiceName.SharedSecretAuthLogin],
      sharedSecret: {
        secret: process.env.INTERNAL_API_SECRET!,
        defaultServiceName: 'public-api',
        autoProvision: true,
      },
      jwtSecret: process.env.AUTH_JWT_SECRET!,
      jwtIssuer: 'my-system',
      jwtAudience: 'my-system-clients',
      jwtExpiresInSeconds: 3600,
    },
  },
}
```

The caller posts to the normal login endpoint:

```json
{
  "sharedSecretAuth": {
    "secret": "the-configured-secret"
  }
}
```

### Multiple services

Use a service dictionary when each calling server needs a distinct identity,
secret, and optional user metadata:

```typescript
sharedSecret: {
  services: {
    publicApi: {
      secret: process.env.PUBLIC_API_SECRET!,
      user: {
        firstName: 'Public',
        lastName: 'API',
      },
    },
    billingWorker: {
      secret: [process.env.BILLING_SECRET_CURRENT!, process.env.BILLING_SECRET_OLD!],
    },
  },
  autoProvision: true,
}
```

The caller may include `serviceName` when using a service dictionary. If it is
omitted, the API checks the configured services until it finds the matching
secret:

```json
{
  "sharedSecretAuth": {
    "secret": "the-billing-secret",
    "serviceName": "billingWorker"
  }
}
```

Secrets may be configured as a string or an array of active strings to support
zero-downtime rotation. Secret comparison is performed in constant time.
When `autoProvision` is enabled (the default), the API creates a persistent
enabled `User` for the service when one does not already exist. The generated
service username is `service:<serviceName>`. This gives service calls normal
user IDs for policies, audit records, and foreign-key relationships.

### Auth client

The auth client can perform the handshake automatically. `baseUrl` is required
because it identifies the API where `/login` and `/token/refresh` are hosted:

```typescript
[AuthNamespace.Client]: {
  baseUrl: 'https://private-api.example.com',
  credentials: {
    sharedSecretAuth: {
      secret: process.env.PRIVATE_API_SECRET!,
      serviceName: 'publicApi',
    },
  },
}
```

The first `getAuth()` call logs in with the shared secret. Later calls use the
cached JWT and automatically refresh it using the normal refresh-token flow.

# Core Feature Implementations

## User

A user model respresents a single user of the system.

They always have full control over their own model, and the only other users that can "write" to their user are system admins.

There are aspects to the user that are public read to users within the system, which is controlled by the configuration of this package.

```typescript
type User = Readonly<{
  email: string
  firstName: string
  lastName: string
  /**
   * Is this "person" a non-person entity? If so, the organization id that this non-person entity is part of, is placed here.
   * This adds the ability for your system to support having "systems" as a user. This is completely optional, and your system
   * can just make system-system connections using an actual user's credentials.
   * If there is a value here, these non-person entities, should not show up in normal user queries.
   */
  npeOrganization?: boolean
}>
```

## Organization

An organization is a non-person entity that is managed by users.
An organization can own data that users can then manipulate based on attribute policies (see below).

```typescript
export type Organization = Readonly<{
  id: PrimaryKey
  name: string
  /**
   * The owner of the organization, (not in reality, just in terms of the user)
   */
  ownerUserId: PrimaryKey
}>
```

### OrganizationAdmins

This model says explicitly who are the admins of an organization. By default the person who creates an organization is automatically made an admin as well as the owner. No admin can remove themselves of being an admin of an organization, and only an owner (or system admin) can transfer ownership of the organization to someone else.

```typescript
type OrganizationAdmins = Readonly<{
  id: PrimaryKey
  organizationId?: PrimaryKey
  userId: PrimaryKey
}>
```

NOTE: An organizationId of null/undefined is a SYSTEM level admin. These can only be created by a system level admin.

### OrganizationAttributes

This model holds key:value pairs for a user with an organization. This is a more expressive representation of a "role" concept, but could expand to multiple different kinds of attributes.

These attributes are created/managed by admins of an organization.

NOTE: An organizationId of null/undefined is a SYSTEM attribute. These can only be created by a system level admin.

```typescript
type OrganizationAttributes = Readonly<{
  id: PrimaryKey
  organizationId?: PrimaryKey
  userId: PrimaryKey
  key: string
  value: string
}>
```

### OrganizationReferenceProperty

This property for a model adds a Foreign Key to an organization. This is a critical property that should be used throughout a system to control organization level access. All data that is associated with an organization should have this property. If it doesn't have this, then it is assumed that the data is system level, rather than user data.

In addition to just providing a number/string as a foreign key, it includes metadata in the PropertyConfig that is used by authorization code to decide if a user should have access to the data.

```typescript
type OrganizationReferenceProperty = Readonly<{
  /**
   * Defaults to "organizationId"
   */
  propertyKey?: string
}>
```

## Auth Config Reference

### `AuthNamespace.Core`

```typescript
{
  // Required by policy features.
  systemLevelPolicies: readonly Policy[]

  // When true, Users require passwordHash and basic auth is usable.
  allowPasswordAuthentication?: boolean

  // Optional replacement for default Users model.
  // Format: "domain.PluralModelName"
  userModel?: string

  // Optional property overrides for default Users model.
  userPropertyOverrides?: Record<string, PropertyConfig<any>>
}
```

### `AuthNamespace.Api`

```typescript
{
  authorization?: {
    skipAllAuthorization?: boolean
  }

  /** Required. All login/JWT/refresh/OIDC/pass-through settings. */
  authentication: {
    loginApproaches: ReadonlyArray<LoginApproachServiceName | string>
    loginPropsSchema?: ZodType<JsonObj>
    skipAllAuthentication?: boolean
    basicAuthIdentifiers?: ReadonlyArray<'email' | 'username'>
    passwordHashSecretKey?: string
    noSaveLoginAttempts?: boolean
    jwtSecret?: string
    jwtIssuer?: string
    jwtAudience?: string
    jwtExpiresInSeconds?: number
    jwtAlgorithms?: readonly string[]
    refreshTokens?: {
      ttlDays?: number
      expiresInMinutes?: number
      cleanupBatchSize?: number
      cleanupMaxQueries?: number
    }
    oauth?: {
      tokenEndpoint?: string
      scopes?: readonly string[]
      clientId?: string
      clientSecret?: string
      clientAuth?: 'client_secret_basic' | 'client_secret_post'
      oidc?: {
        issuer?: string
        jwksUris: readonly string[]
        parsePayloadIdentifiers?: (payload: JsonObj) => { iss?: string; sub?: string }
      }
      passthrough?: {
        enabled: boolean
        validateMode?: 'jwks' | 'opaque'
        autoProvision?: boolean
        claimMapping?: {
          email?: string
          firstName?: string
          lastName?: string
          username?: string
        }
      }
      /**
       * RFC 8693 token exchange for getOnBehalfOfHttpClient / exchangeAccessToken.
       * Requires endpoint + client credentials when enabled, resolved from tokenExchange first, then oauth root.
       */
      tokenExchange?: {
        enabled: boolean
        tokenEndpoint?: string
        clientAuth?: 'client_secret_basic' | 'client_secret_post'
        clientId?: string
        clientSecret?: string
        defaultAudience?: string
        defaultResource?: string
        defaultScope?: string
        targets?: Record<
          string,
          {
            tokenEndpoint?: string
            audience?: string
            resource?: string
            scope?: string
            extraParams?: Record<string, string>
          }
        >
        extraParams?: Record<string, string>
      }
      /**
       * Client credentials support for auth/client getAuth().
       */
      clientCredentials?: {
        enabled: boolean
        tokenEndpoint?: string
        clientId?: string
        clientSecret?: string
        clientAuth?: 'client_secret_basic' | 'client_secret_post'
        scopes?: readonly string[]
        extraParams?: Record<string, string>
      }
    }
    loginPath?: string
    loginMethod?: string
    refreshPath?: string
    refreshMethod?: string
  }
}
```

## Authentication Flow (System View)

```mermaid
flowchart LR
  A[Client requests protected endpoint] --> B{Has valid system JWT?}
  B -- No --> C{JWT missing or expired?}
  C -- Missing/invalid --> D[Call login endpoint]
  C -- Expired --> E[Call refresh endpoint]
  D --> F[Authenticate via Basic/API Key/OIDC]
  F --> G[Issue system JWT + refresh token]
  E --> H[Validate + rotate refresh token]
  H --> I[Issue new system JWT + refresh token]
  G --> J[Client retries protected endpoint with Bearer token]
  I --> J
  B -- Yes --> K[Authenticate middleware validates token]
  K --> L[Protected route handler]
```

## `login()` Flow

`login()` tries configured `loginApproaches` in order and returns the first success:

- Basic Auth: looks up user by configured identifier(s), verifies password hash.
- API Key: resolves API key to user.
- OIDC: validates provider token against JWKS, resolves local user by `iss + sub`.

On success:

- Returns `{ user, token, refreshToken, loginApproach }`
- `token` is your system JWT (not the provider token).
- `refreshToken` is an opaque system refresh token.
- Persists a `LoginAttempts` row (`result: success`).

On failure:

- Returns an error object (`LOGIN_FAILED` or schema/auth errors).
- Persists a `LoginAttempts` row (`result: failure`).

```mermaid
flowchart TD
  A[login request] --> B[Validate optional loginSchema]
  B --> C[Try approach #1]
  C -->|user found| D[Build system JWT]
  D --> E[Build refresh token + persist RefreshTokens row]
  E --> F[Return login payload with token + refreshToken]
  C -->|no user| G[Try next approach]
  G -->|exhausted| H[Return LOGIN_FAILED]
  F --> I[Save LoginAttempts success]
  H --> J[Save LoginAttempts failure]
```

### Default Login Request Shape

```typescript
type LoginRequest = {
  basicAuth?: { identifier: string; password: string }
  apiKeyAuth?: { key: string }
  oidcAuth?: { token: string }
}
```

## `authenticate()` Flow

Without pass-through: `authenticate()` validates a **system** JWT and returns the user.

With **OAuth pass-through** (`authentication.oauth.passthrough.enabled` on `[AuthNamespace.Api]`): the same Bearer is verified per `validateMode` (**jwks** → OIDC JWT + optional **autoProvision**; **opaque** → any non-empty Bearer, no user). API services expose **`getPassthroughHttpClient(crossLayerProps)`** so features can call outbound HTTP with the same Authorization header.

With **token exchange** (`authentication.oauth.tokenExchange.enabled`), **`getOnBehalfOfHttpClient(props, crossLayerProps)`** uses that same incoming Bearer as the RFC 8693 subject token (unless `props.subjectToken` is set) and returns an Axios client authorized for a downstream API—see **OAuth token exchange (on-behalf-of)** above.

- Success: user object (or `void` in opaque mode when no user is attached).
- Failure: returns `AUTH_FAILED`.

```mermaid
flowchart TD
  A[Bearer system JWT] --> B[validateJwt]
  B -->|valid| C[User returned]
  B -->|invalid| D[AUTH_FAILED]
```

## `refresh()` Flow

`refresh()` accepts an existing refresh token, validates it, rotates it, and returns a new token pair.

- Request shape: `{ refreshToken: string }`
- Success:
  - Finds refresh token row.
  - Verifies token is not expired.
  - Resolves user.
  - Deletes old refresh token row (one-time-use rotation).
  - Creates and returns a new refresh token.
  - Issues and returns a new system JWT.
- Failure: returns `REFRESH_FAILED` (or `REFRESH_TOKEN_MISSING` when request is missing the token).

```mermaid
flowchart TD
  A[refresh request with refreshToken] --> B[Find refresh token row]
  B -->|missing| C[REFRESH_FAILED]
  B --> D{expired?}
  D -->|yes| C
  D -->|no| E[Resolve user from refresh token]
  E -->|missing| C
  E --> F[Delete old refresh token row]
  F --> G[Create new refresh token row]
  G --> H[Build new system JWT]
  H --> I[Return user + token + refreshToken]
```

## `cleanupRefreshTokens()` Flow

`cleanupRefreshTokens()` is a manual cleanup hook intended for cron/scheduled jobs.

- Deletes refresh tokens where `expiresAt <= now - ttlDays`.
- Runs in bounded batches:
  - `cleanupBatchSize` controls rows deleted per query.
  - `cleanupMaxQueries` bounds total queries per call.
- Returns `{ deletedCount }`.

## REST + MCP Transport Behavior

When integrated with REST or MCP servers:

- If OAuth pass-through is enabled with no login approaches, login/refresh routes and the login tool are omitted; cleanup and protected routes still apply.
- Otherwise: login (`POST /login`) and refresh (`POST /token/refresh`) routes are registered as unprotected.
- A pre-route auth middleware is registered.
- Protected routes require `Authorization: Bearer <system-jwt>`.
- You can add unprotected and protected routes explicitly.

REST responses preserve HTTP status codes and return the standard
`ErrorObject` JSON shape for authentication and execution failures. The
`@node-in-layers/rest-client` feature services normalize those responses so
REST consumers receive an `ErrorObject` result, just as MCP consumers do.

### Additional Route Registration

Both transport adapters (REST/MCP) support:

- `addUnprotectedRoute(path, method, handler)`
- `addCustomProtectedRoute(path, method, handler)`
- `addPreRouteMiddleware(middleware)`

Use these to keep health/login/public endpoints open while protecting business
endpoints. The route rule is the same for REST and MCP; the transport adapter
handles the Express or MCP registration details:

1. Routes are protected by the authentication middleware by default.
2. Register a route with `addUnprotectedRoute` when it must be callable without
   a Bearer token, such as health checks or a custom public endpoint.
3. Register a route with `addCustomProtectedRoute` when it must require
   authentication.
4. Login and refresh are registered as unprotected automatically when normal
   login approaches are configured. OAuth pass-through mode omits those routes.

#### Examples:

##### Rest Api:

For example, register a public health endpoint from the application layer:

```typescript
// src/yourDomain/express.ts
import { ExpressContext } from '@node-in-layers/rest-api'
import { AuthNamespace, type ApiExpressLayer } from '@node-in-layers/auth'

export const create = (context: ExpressContext<ApiExpressLayer>) => {
  context.express[AuthNamespace.Api].addUnprotectedRoute(
    '/health',
    'GET',
    async (_req, res) => {
      res.json({ ok: true })
    }
  )
  return {}
}
```

For a protected route, use the normal REST API route registration. When the
authentication middleware is enabled, routes are protected by default:

```typescript
// src/yourDomain/express.ts
import { ExpressContext, RestApiNamespace } from '@node-in-layers/rest-api'
import { type ApiExpressLayer } from '@node-in-layers/auth'

export const create = (context: ExpressContext<ApiExpressLayer>) => {
  context.express[RestApiNamespace.express].addRoute(
    'get',
    '/orders/:id',
    async (req, res) => {
      res.json({ orderId: req.params.id })
    }
  )
  return {}
}
```

`GET /orders/:id` requires a valid `Authorization: Bearer <system-jwt>`
header. `addCustomProtectedRoute` is also available through the auth adapter,
but should not be used together with a direct `addRoute()` registration for
the same endpoint.

##### MCP

For example, register a public health endpoint from the application layer:

```typescript
// src/yourDomain/mcp.ts
import type { Config } from '@node-in-layers/core'
import type { McpContext } from '@node-in-layers/mcp-server'
import { AuthNamespace, type ApiMcpLayer } from '@node-in-layers/auth'

export const create = (
  context: McpContext<Config, object, ApiMcpLayer['mcp']>
) => {
  context.mcp[AuthNamespace.Api].addUnprotectedRoute(
    '/health',
    'GET',
    async (_req, res) => {
      res.json({ ok: true })
    }
  )
  return {}
}
```

Requests to `GET /health` will reach the handler without a Bearer token. The
same `addUnprotectedRoute` operation is available through the MCP transport
adapter; the adapter handles the transport-specific registration.

This route protection is authentication only. It does not provide
feature-specific policy authorization.

## Custom User Model Support

If your system uses a custom user model, configure:

- `AuthNamespace.Core.userModel = 'domain.PluralModelName'`

Helper functions exported by this package:

- `buildCustomUserModelReference(domain, modelName)`
- `parseCustomUserModelReference(reference)`

---

# Generic Authenticated HTTP Client (`@node-in-layers/auth/http-client`)

`@node-in-layers/auth/http-client` is a **general-purpose, provider-agnostic authenticated HTTP client** domain built on Axios. It serves as a reusable foundation for Node In Layers systems as well as for calling **any external or third-party service** that follows standard authentication patterns (OAuth2 client credentials, username/password, client certificates / mTLS, API keys, or custom token flows).

> **When NOT to use this domain:** If you are only authenticating to another Node In Layers system running `@node-in-layers/auth`, you do **not** need `@node-in-layers/auth/http-client`. Use `@node-in-layers/auth/client` (or `@node-in-layers/auth/mcp-client/entries.js`) instead, which is already wired to NIL's built-in login, refresh, and user model contracts.

## Key Characteristics

- **Frontend-safe (Universal):** The main domain and pure helpers contain zero Node built-ins. You can use it identically on a backend, in a frontend / browser app, or when building an SDK/client. Node-only helpers (such as mTLS `https.Agent` creation from PEM files) live under a separate import path (`@node-in-layers/auth/http-client/libs/mtls.js`) so browser bundles stay clean.
- **Reusable Auth Configurations:** Real applications rarely talk to just one external system. They can integrate with `systemA`, `systemB`, `systemC`, each with its own endpoint, credentials, and token lifecycle. This package gives you a **composable `HttpClientConfig` type and Zod schema (`httpClientConfigSchema`)** to embed directly inside each of your own domain configs, and a focused `createClient(config)` service function.
- **Simple Interface:** This domain exposes a single function `services.createClient(config)` which provides an axios client based on the configuration passed in. Everything else is handled behind the scenes.
- **Automatic token lifecycle & fail-fast safety:** Handles initial login, flexible expiry parsing (`Date`, ISO datetime, Unix seconds/ms, `expiresIn` seconds, `expiresInMs`, or JWT `exp` claim), single-flight coalesced refresh (on-request by default, or opt-in background timer), single 401 retry, secret-safe logging (`sanitizeLogging`), and fail-fast errors if refresh fails.

## Composing Config Across Your System

Embed `HttpClientConfig` in your domain types and `httpClientConfigSchema` in your domain Zod config schema:

```typescript
// src/systemA/types.ts
import type { ConfigWith } from '@node-in-layers/core'
import type { HttpClientConfig } from '@node-in-layers/auth'

export type SystemAConfig = Readonly<{
  systemA: Readonly<{
    auth: HttpClientConfig
  }>
}>

export type AppConfig = ConfigWith<[SystemAConfig]>
```

```typescript
// src/systemA/config.ts
import { z } from 'zod'
import { httpClientConfigSchema } from '@node-in-layers/auth'

export const schema = z.looseObject({
  systemA: z.object({
    auth: httpClientConfigSchema,
  }),
})
```

Register the `httpClient` domain in your NIL system's `domains` array

```typescript
import { CoreNamespace } from '@node-in-layers/core'
import { AuthMethodType, httpClient } from '@node-in-layers/auth'
import * as systemA from './systemA/index.js'

const config = {
  [CoreNamespace.root]: {
    // Add domain here
    domains: [httpClient, systemA],
    layerOrder: ['services', 'features'],
  },
  systemA: {
    // Set the authentication configurations
    auth: {
      baseUrl: 'https://api.system-a.example.com',
      login: {
        baseUrl: 'https://auth.system-a.example.com',
        path: '/oauth/token',
        method: {
          type: AuthMethodType.ClientCredentials,
          clientId: process.env.SYSTEM_A_CLIENT_ID!,
          clientSecret: process.env.SYSTEM_A_CLIENT_SECRET!,
          scopes: ['orders:read', 'orders:write'],
        },
      },
    },
  },
}
```

### Nested Configuration Structure (`HttpClientConfig`)

```typescript
type HttpClientConfig = Readonly<{
  /** Base URL for target API requests on `client.http`. */
  baseUrl?: string

  /** Target API Axios client settings (`headers`, `timeoutMs`, `axiosConfig`). */
  http?: Readonly<{
    headers?: Readonly<Record<string, string>>
    timeoutMs?: number
    axiosConfig?: Readonly<AxiosRequestConfig>
  }>

  /** Initial authentication / login endpoint, strategy, headers, and response parsing. */
  login?: Readonly<{
    baseUrl?: string
    path?: string
    httpMethod?: HttpMethod
    headers?: Readonly<Record<string, string>>
    axiosConfig?: Readonly<AxiosRequestConfig>
    method?: HttpClientAuthMethod
    parseResponse?: ParseTokenResponseFn
    autoAuthenticateOnRequest?: boolean
  }>

  /** How the active token is attached to outgoing API requests. */
  authorization?: Readonly<{
    header?: string
    formatHeader?: FormatAuthorizationHeaderFn
    applyToRequest?: ApplyAuthToRequestFn
  }>

  /** Token refresh endpoint, strategy, timing, retry, and error handling. */
  refresh?: Readonly<{
    path?: string
    httpMethod?: HttpMethod
    headers?: Readonly<Record<string, string>>
    tokenField?: string
    buildRequest?: (args: BuildRefreshRequestArgs) => AxiosRequestConfig
    parseResponse?: ParseTokenResponseFn
    strategy?: RefreshStrategy
    bufferMs?: number
    retryOn401?: boolean
    reauthenticateWhenNoRefreshToken?: boolean
    fallbackToAuthenticateOnFailure?: boolean
    minBackgroundDelayMs?: number
    onError?: (error: ErrorObject) => void
  }>
}>
```

---

## Situations & Flows

### 1. The 99% Case: Backend Service Calling an Authenticated External API

Call `createClient(context.config.systemA.auth)` once when your domain's services layer initializes, then use `client.http` (a standard `AxiosInstance`) for all requests.

On the first request, the client automatically authenticates, attaches `Authorization: Bearer <token>`, refreshes ahead of expiry on subsequent requests (coalescing concurrent calls into a single refresh), retries once on a `401`, and throws immediately if refresh fails.

```typescript
// src/systemA/services.ts
import type { ServicesContext } from '@node-in-layers/core'
import {
  AuthNamespace,
  type HttpClientServicesLayer,
} from '@node-in-layers/auth'
import type { AppConfig } from './types.js'

export const create = (
  context: ServicesContext<AppConfig, HttpClientServicesLayer>
) => {
  // NOTE: This does not "do" anything, it is just setup and ready to be used throughout the lifetime of the system
  const client = context.services[AuthNamespace.HttpClient].createClient(
    context.config.systemA.auth
  )

  const getOrder = async (orderId: string) => {
    // If this is the first time its called, it will run through authentication.
    const { data } = await client.http.get(`/orders/${orderId}`)
    return data
  }

  return {
    getOrder,
  }
}
```

### 2. Integrating with Multiple External Systems (`systemA`, `systemB`, `systemC`)

Because `createClient(config)` takes the config object directly, a single NIL application can talk to any number of unrelated external systems, each with completely isolated Axios instances, token state, refresh locks, and auth strategies:

```typescript
// System config
const config = {
  [CoreNamespace.root]: {
    domains: [httpClient, systemA, systemB, systemC],
    layerOrder: ['services', 'features'],
  },
  systemA: {
    // Oauth Example
    auth: {
      baseUrl: 'https://api.system-a.example.com',
      login: {
        path: '/oauth/token',
        method: {
          type: AuthMethodType.ClientCredentials,
          clientId: process.env.SYSTEM_A_ID!,
          clientSecret: process.env.SYSTEM_A_SECRET!,
        },
      },
    },
  },
  systemB: {
    // Username and passwords
    auth: {
      baseUrl: 'https://api.system-b.example.com',
      login: {
        path: '/v1/sessions',
        method: {
          type: AuthMethodType.UsernamePassword,
          username: process.env.SYSTEM_B_USER!,
          password: process.env.SYSTEM_B_PASSWORD!,
        },
      },
      refresh: {
        path: '/v1/sessions/refresh',
      },
    },
  },
  systemC: {
    // API Keys
    auth: {
      baseUrl: 'https://api.system-c.example.com',
      authorization: {
        header: 'X-API-Key',
        formatHeader: token => token,
      },
      login: {
        method: {
          type: AuthMethodType.ApiKey,
          apiKey: process.env.SYSTEM_C_KEY!,
          exchangeForToken: false,
        },
      },
    },
  },
}
```

Each domain creates its own client once in its `services.create()` using its own slice (`context.config.systemA.auth`, `context.config.systemB.auth`, `context.config.systemC.auth`), so all callers within that domain share the same client instance and token cache without any cross-system coupling.

### 3. Frontend / Browser Interactive Login, Session Hydration, and SDKs

In a browser app or user-facing SDK, credentials are not known at startup. The user enters them at runtime (or you hydrate an existing session from storage). To do this, omit static credentials from `login.method` in the configuration and use the client handle's lifecycle methods (`authenticate`, `getState`, `setState`, `logout`):

```typescript
import {
  AuthMethodType,
  AuthNamespace,
  type HttpClientServicesLayer,
} from '@node-in-layers/auth'

export const create = (
  context: ServicesContext<AppConfig, HttpClientServicesLayer>
) => {
  const client = context.services[AuthNamespace.HttpClient].createClient({
    baseUrl: 'https://api.example.com',
    authorization: {
      header: 'X-Auth-Token',
      formatHeader: token => `Token ${token}`,
    },
    login: {
      path: '/auth/login',
      method: {
        type: AuthMethodType.UsernamePassword,
      },
    },
    refresh: {
      path: '/auth/refresh',
    },
  })

  // Interactive login with runtime credentials
  const login = async (username: string, password: string) =>
    client.authenticate({ username, password })

  // Hydrate an existing session (e.g. from storage on page load)
  const restoreSession = (accessToken: string, expiresAt: string) => {
    client.setState({ accessToken, expiresAt })
  }

  // Clear tokens and stop any timers on logout
  const logout = () => {
    client.logout()
  }

  const getProfile = async () => {
    const { data } = await client.http.get('/me')
    return data
  }

  return {
    login,
    restoreSession,
    logout,
    getProfile,
    getAuthState: () => client.getState(),
  }
}
```

### 4. Node mTLS Client Certificate Auth with Custom Initial Login Headers & Form Body

For backend-to-backend services that authenticate with a client TLS certificate/key (e.g. an mTLS token endpoint requiring `application/x-www-form-urlencoded` form fields and custom `login.headers`), import the **Node-only** mTLS helper from `@node-in-layers/auth/http-client/libs/mtls.js`:

```typescript
import { AuthMethodType, AuthNamespace } from '@node-in-layers/auth'
import { createMtlsHttpsAgentFromFiles } from '@node-in-layers/auth/http-client/libs/mtls.js'

const mtlsAgent = createMtlsHttpsAgentFromFiles({
  certPath: '/path/to/client.crt',
  keyPath: '/path/to/client.key',
  // Set false only when connecting to internal/self-signed endpoints (equivalent to curl -k)
  rejectUnauthorized: false,
})

const client = context.services[AuthNamespace.HttpClient].createClient({
  baseUrl: 'https://api.internal.example.com',
  login: {
    path: 'https://auth.internal.example.com/token',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    method: {
      type: AuthMethodType.ClientCertificate,
      httpsAgent: mtlsAgent,
      // Also attach the mTLS agent to API requests on client.http (default: true)
      useCertForApiRequests: true,
      clientId: 'npe-direct-grant',
      sendAsFormUrlEncoded: true,
      body: {
        grant_type: 'password',
        scope: 'openid profile email',
      },
    },
  },
})

const { data } = await client.http.get('/secure-resource')
```

### 5. Proactive Background Token Refresh

By default, tokens are checked and refreshed **on-request** (`RefreshStrategy.OnRequest`). If you prefer to refresh proactively on a timer ahead of expiry—so user/API requests never pay refresh latency—opt into `RefreshStrategy.Background`:

```typescript
import {
  AuthMethodType,
  AuthNamespace,
  RefreshStrategy,
} from '@node-in-layers/auth'

const client = context.services[AuthNamespace.HttpClient].createClient({
  baseUrl: 'https://api.example.com',
  login: {
    path: '/oauth/token',
    method: {
      type: AuthMethodType.ClientCredentials,
      clientId: process.env.CLIENT_ID!,
      clientSecret: process.env.CLIENT_SECRET!,
    },
  },
  refresh: {
    path: '/oauth/refresh',
    strategy: RefreshStrategy.Background,
    bufferMs: 60_000, // refresh 60s before expiry
    onError: error => {
      // Observe background refresh failures (token state is cleared on failure)
      context.log.error('Background token refresh failed', error)
    },
  },
})

// Call client.dispose() during graceful shutdown to clear the timer and eject interceptors
```

### 6. Custom / Non-Standard Auth Providers & Advanced Hooks

When an external provider uses a non-standard token exchange, custom response format, or custom header injection (such as HMAC signing or multi-header auth), use `AuthMethodType.Custom` or override the parser/request hooks:

```typescript
import { AuthMethodType, AuthNamespace } from '@node-in-layers/auth'

const client = context.services[AuthNamespace.HttpClient].createClient({
  baseUrl: 'https://legacy-partner.example.com',
  login: {
    method: {
      type: AuthMethodType.Custom,
      // authHttpClient is a dedicated AxiosInstance with NO auth interceptors (avoids recursion)
      authenticate: async ({ authHttpClient, credentials }) => {
        const { data } = await authHttpClient.post('/custom-handshake', {
          ...credentials,
          client: 'my-app',
        })
        return {
          accessToken: data.sessionJwt,
          refreshToken: data.renewalKey,
          expiresAt: data.validUntilIso, // Date, ISO string, Unix sec/ms, expiresIn, or JWT exp
        }
      },
      refresh: async ({ authHttpClient, state }) => {
        const { data } = await authHttpClient.post('/custom-renew', {
          renewalKey: state.refreshToken,
        })
        return {
          accessToken: data.sessionJwt,
          refreshToken: data.renewalKey,
          expiresIn: data.ttlSeconds,
        }
      },
    },
  },
})
```

You can also customize individual pieces without replacing the entire auth method:

- `login.parseResponse` / `refresh.parseResponse` — map any non-standard JSON response body into `{ accessToken, refreshToken?, tokenType?, expiresAt?, expiresIn?, expiresInMs?, metadata? }`.
- `refresh.buildRequest` — construct a custom `AxiosRequestConfig` for refresh calls.
- `authorization.header` & `authorization.formatHeader` — customize header name and value format (defaults to `Authorization: Bearer <token>`).
- `authorization.applyToRequest` — low-level hook returning a new Axios request config when auth requires multiple headers or custom request signing.
- `http.headers` / `login.headers` / `refresh.headers` — target headers specifically to API calls, initial login, or refresh calls.

### 7. Optional Domain Config: Customizing `sanitizeLogging`

By default, `[AuthNamespace.HttpClient]` needs no root config entry—`createClient` is automatically wrapped with `@node-in-layers/core`'s `sanitizeLogging`, logging only a secret-free summary (`baseUrl`, `login.baseUrl`, `login.path`, `login.method.type`, `refresh.path`, `refresh.strategy`) and omitting the returned client object.

If you want to control exactly what gets logged in cross-layer wrap logs for `createClient` (using any `@node-in-layers/core` `FunctionLoggingOptions` such as `includeArgs`, `omitArgs`, `omitData`, or `ignore`), add an optional `[AuthNamespace.HttpClient]` slice to your system config:

```typescript
import { AuthNamespace } from '@node-in-layers/auth'

const config = {
  // ...
  [AuthNamespace.HttpClient]: {
    logging: {
      createClient: {
        // Choose exactly what to include from the HttpClientConfig argument
        includeArgs: clientConfig => ({
          baseUrl: clientConfig.baseUrl,
          authMethodType: clientConfig.login?.method?.type,
        }),
        // Or omit args completely:
        // omitArgs: true,
        // Or suppress wrap logs for createClient entirely:
        // ignore: true,
      },
    },
  },
}
```

## Client Handle Reference (`AuthenticatedHttpClient`)

Every call to `context.services[AuthNamespace.HttpClient].createClient(config)` returns an `AuthenticatedHttpClient`:

| Member                                | Purpose                                                                                                         |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `client.http`                         | **(99% use case)** Standard `AxiosInstance` with request/response auth interceptors attached.                   |
| `client.authenticate(credentials)`    | Explicitly authenticate. Pass `{}` to use configured credentials, or a credentials object for runtime login.    |
| `client.refresh()`                    | Explicitly trigger a coalesced token refresh. Throws and clears state on failure.                               |
| `client.ensureAuthenticated()`        | Ensure a valid, non-expiring token exists (authenticating or refreshing as needed) and return `AuthTokenState`. |
| `client.getState()`                   | Synchronously read the current in-memory `AuthTokenState` (or `undefined`).                                     |
| `client.setState(tokenState \| null)` | Manually seed/hydrate token state, or pass `null` to clear state.                                               |
| `client.logout()`                     | Clear in-memory token state and stop any background refresh timer.                                              |
| `client.dispose()`                    | Clear state/timers and eject Axios interceptors (call on graceful shutdown or when discarding a client).        |

---

# Unfinished Design Notes

# Authorization Features Implementations

## Policies

A simple structured object that makes it explicit who can and cannot access functionality in the system.

During runtime, the policy engine checks policies against the calling user and determines if they can access it or not.

IMPORTANT SECURITY NOTE:
If a user is an admin of an organization, policies never apply to them, and organization level resources are always "ALLOW".
The same can be said for Admins of the system itself.

### PolicyEngine (Application)

The policies are applied by a policy engine.
When a policy decision is being made, the following logic is used:

1. Is this a system user? If so, immediately ALLOW.
1. Is this a system level resource? If so, use system level policies.
1. Is this an organization level resource? If so, use organization level policies.

#### System Level Resource

1. Are there any explicit DENY policies that match the user and the action requested? If so, DENY.
1. Does the user match any of the ALLOW policies? If so, ALLOW
1. DENY

#### Organization Level Resource

1. Is this an Organization Admin? If so, immediately ALLOW.
1. Are there any explicit DENY policies that match the user and the action requested? If so, DENY.
1. Does the user match any of the ALLOW policies? If so, ALLOW.
1. DENY

### Details

```typescript
export type Policy = Readonly<{
  id: PrimaryKey
  name: string
  description?: string
  organizationId?: PrimaryKey
  action: 'ALLOW' | 'DENY'
  /**
   * Resource policy strings for stating what resources can be accessed.
   */
  resources: readonly string[]
  /**
   * Data attribute level controls. "You must have this key:value attribute in order to access this data"
   * If this is not provided, this policy applies to everyone who is associated with the organization.
   * (This happens by the OrganizationAttribute model with a key "member" and the value being the user's id.)
   */
  attributes?: readonly Record<string, string>[]
}>
```

#### Simple Example:

```
{
  "name": "My Organizations Admins",
  "description": "All admins in my organization can access all features and models.",
  "organizationId": "x-y-z-organization-id",
  "action": "ALLOW",
  "policies": [
    "myDomain:features:*:*",
    "myDomain:models:*:*"
  ],
  "attributes": [{
    "role": "Admin"
  }]
}
```

### Resource Policy Format Strings

The following explains in detail the policy string format.

`{domain}:{resourceType}:{resource}:{resourceAction}`

```typescript
export enum ModelActionsForPolicy {
  Create = 'Create',
  Retrieve = 'Retrieve',
  Update = 'Update',
  Delete = 'Delete',
  Search = 'Search',
}
```

All values can be replaced with a "star" to mean all.

#### Example: "I want anyone to be able to have access to the myFeature inside myDomain"

myDomain:features:myFeature:_:_:\*

#### Example: "I want only admins able to have access to the theFeature inside myDomain"

`myDomain:features:theFeature:*:role:primary-key-of-organization-admin-role`

#### Example: "I want users to be able to access Transcriptions but only read"

`myDomain:models:transcriptions:retrieve:role:primary-key-of-organization-user-role`
`myDomain:models:transcriptions:search:role:primary-key-of-organization-user-role`

`myDomain:models:transcriptions:search:attribute:primary-key-of-organization-user-role`

### System Policies

System policies are policies that can only be managed by superusers of the system. These are primarily used to lock down system resources from use by users.

They are distinguished by having NO organizationId.

### Organization Policies

Organization level policies are policies that are managed by "Admins" of an organization. They can be used to lock down who can access features/model data.

These are distinguished by having an organizationId.

### Key Value Data Attribute Controls

To provide a user access to sensitive data such as an organizations data, then Data Attribute Controls come into play. Properties on a model are tagged with one or more data attribute controls, and the organization that owns the data must have the policies in place

Example:
You want to control access to a certain model "Car" by "organizationId".
The "organizationId"'s property is wrapped with the "AttributeControlProperty".
Then the user has "organizationId:the-organizations-id" in their policies.
The user is able to access only the data where it has that organizationId .

# Domains

TODO

## Core

Contains the core re-usable libraries, models and types. Can be used in any setting whether that is backend or frontend/browser.

## Express

Contains code for express based API servers. This includes MCP servers as well as normal REST servers.

## OAuth2

Contains code for conducting authorization/authentication via OAuth2 and OIDC flows.

# Possible Future Features

## Saml Domain

Adding ability to do authentication via saml.
