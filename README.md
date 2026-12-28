# Node in Layers Auth

![Unit Tests](https://github.com/node-in-layers/auth/actions/workflows/ut.yml/badge.svg?branch=main)
[![Coverage Status](https://coveralls.io/repos/github/Node-In-Layers/auth/badge.svg?branch=main)](https://coveralls.io/repos/github/Node-In-Layers/auth?branch=main)

<img src="./public/nil.png" width="160" height="150" />

Authentication and authorization for Node In Layers systems. Includes backend login/JWT/refresh flows for REST and MCP servers, drop-in authenticated SDK clients, and a standalone HTTP client for calling external APIs.

```bash
npm install @node-in-layers/auth
```

## Which Domain Do I Need?

`@node-in-layers/auth` is split into tree-shakeable domains so browser bundles never pull in Node-only backend code:

| Domain        | Import                                                          | Runtime     | Use When                                                                                                                                                                            |
| ------------- | --------------------------------------------------------------- | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `core`        | `auth` from `@node-in-layers/auth`                              | Universal   | Always needed for NIL auth models (`Users`, `ApiKeys`, `RefreshTokens`, org/policy models) and types.                                                                               |
| `api`         | `* as authApi` from `@node-in-layers/auth/api/index.js`         | Backend     | Running a REST (`@node-in-layers/rest-api`) or MCP (`@node-in-layers/mcp-server`) backend with login, JWT validation, refresh rotation, OAuth pass-through, or token exchange.      |
| `mcp-client`  | `createClient` from `@node-in-layers/auth/mcp-client/index.js`  | Universal   | Building an authenticated SDK client for a NIL MCP backend.                                                                                                                         |
| `rest-client` | `createClient` from `@node-in-layers/auth/rest-client/index.js` | Universal   | Building an authenticated SDK client for a NIL REST backend.                                                                                                                        |
| `client`      | `client` from `@node-in-layers/auth`                            | Universal   | Managing NIL auth lifecycle (`login`, `refresh`, `getAuth`, `getState`, `setState`, `logout`, or `services.createClient`) directly without the `mcp-client`/`rest-client` wrappers. |
| `http-client` | `httpClient` from `@node-in-layers/auth`                        | Universal\* | Calling external or third-party HTTP APIs (OAuth2 client credentials, username/password, mTLS, API keys, or custom flows).                                                          |

\*Node-only mTLS helpers live at `@node-in-layers/auth/http-client/libs/mtls.js`.

---

## Getting Started

### Option 1: Using the [NIL Toolkit](https://github.com/Node-In-Layers/nil-toolkit) (Recommended)

Systems scaffolded with the NIL Toolkit already have authentication wired across the backend, SDK, and frontend—supporting Basic Auth, API Keys, and (locally) Shared Secret auth out of the box:

```bash
npm i -g @node-in-layers/toolkit@latest
nil-toolkit create-system my-system typescript
```

From there, adjust the generated configs as needed:

- **Backend** (`my-system/backend/config.base.mts` & `config.local.mts`): configure `[AuthNamespace.Api].authentication` (login approaches, JWT/refresh settings, secrets via `@node-in-layers/secrets`).
- **SDK** (`my-system/sdk/config.base.mts` & `config.local.mts`): already wired to `@node-in-layers/auth/mcp-client/index.js`; update the URL or `[AuthNamespace.Client].credentials` per environment.
- **Frontend** (`my-system/frontend/config.base.ts`): already points at `http://localhost:3000`; call `client.login({ basicAuth: { identifier, password } })` on the SDK client.

### Option 2: Wiring Auth Manually

#### 1. Backend

Register `auth` (`core`) and `authApi` (`api`) in `[CoreNamespace.root].domains` and configure `[AuthNamespace.Api].authentication`:

```typescript
// backend/config.base.mts
import { CoreNamespace } from '@node-in-layers/core'
import {
  AuthNamespace,
  LoginApproachServiceName,
  auth as authCore,
} from '@node-in-layers/auth'
import * as authApi from '@node-in-layers/auth/api/index.js'

export default () => ({
  environment: 'base',
  systemName: 'my-backend',
  [CoreNamespace.root]: {
    domains: [/* data, mcpServer or restApi, */ authCore, authApi],
    // Use ['services', 'features', ['entries', 'express']] for REST
    layerOrder: ['services', 'features', ['entries', 'mcp']],
    modelFactory: '@node-in-layers/data',
    modelCruds: true,
    modelCrudsFactory: authApi.authModelCrudsOverrides(),
    // ...logging
  },
  [AuthNamespace.Core]: {
    allowPasswordAuthentication: true,
  },
  [AuthNamespace.Api]: {
    authentication: {
      loginApproaches: [
        LoginApproachServiceName.BasicAuthLogin,
        LoginApproachServiceName.ApiKeyAuthLogin,
      ],
      jwtSecret: process.env.AUTH_JWT_SECRET!,
      jwtIssuer: 'my-backend',
      jwtAudience: 'my-backend-clients',
      jwtExpiresInSeconds: 3600,
    },
  },
})
```

#### 2. SDK Client

Use the drop-in entry wrapper for your transport. It registers `@node-in-layers/auth/client`, wires `authAdapter` to `getAuth`, defaults `[AuthNamespace.Client].baseUrl` from the transport URL, and exposes `login`, `refresh`, `getAuth`, `getState`, `setState`, and `logout` on the client:

```typescript
// sdk/src/client/entries.ts
import { createClient as createAuthMcpClient } from '@node-in-layers/auth/mcp-client/index.js'
// Or for REST:
// import { createClient as createAuthRestClient } from '@node-in-layers/auth/rest-client/index.js'
import { System } from '../system/types.js'

export const createClient = createAuthMcpClient<System['features']>
```

#### 3. Consuming the Client (Frontend or Backend)

```typescript
// Interactive login (e.g. from a frontend form):
await client.login({
  basicAuth: { identifier: 'user@example.com', password: 'my-password' },
})

// Subsequent calls attach `Authorization: Bearer <jwt>` and auto-refresh before expiry:
const health = await client.health.getHealth({})

// Persist / restore sessions across page reloads:
const saved = await client.getState()
if (saved) {
  await client.setState(saved)
}

// Sign out:
await client.logout()
```

For the full multi-file Backend + SDK + Frontend setup (including `@node-in-layers/secrets`, `sdk/src/config.ts`, and a cached frontend `sdk` service), see [docs/full-stack-walkthrough.md](./docs/full-stack-walkthrough.md).

---

## Backend Authentication (`@node-in-layers/auth/api`)

### Authentication & Refresh Flow

```mermaid
flowchart LR
  A[Client request] --> B{Valid system JWT?}
  B -- Yes --> C[Protected route / feature]
  B -- No, missing --> D[POST /login]
  B -- No, expired --> E[POST /token/refresh]
  D --> F[Try loginApproaches in order]
  F --> G[Issue JWT + refresh token]
  E --> H[Validate + rotate refresh token]
  H --> G
  G --> A
```

Core backend features exposed on `AuthNamespace.Api`:

- **`login()`** — Validates the request against `DefaultLoginRequestSchema` (or `loginPropsSchema`), tries `loginApproaches` in order, issues a system JWT + opaque refresh token, and records a `LoginAttempts` row (unless `noSaveLoginAttempts: true`). Returns `LOGIN_FAILED` if no approach succeeds.
- **`authenticate()`** — Validates the Bearer token (system JWT by default, or upstream OIDC/opaque token when OAuth pass-through is enabled) and resolves the user. Returns `AUTH_FAILED` on failure.
- **`refresh()`** — Validates `{ refreshToken }`, deletes the old `RefreshTokens` row (one-time-use rotation), and issues a new JWT + refresh token pair. Returns `REFRESH_TOKEN_MISSING` or `REFRESH_FAILED` on failure.
- **`cleanupRefreshTokens()`** — Manual batch cleanup hook for cron/scheduled jobs. Deletes refresh tokens where `expiresAt <= now - ttlDays` bounded by `cleanupBatchSize` and `cleanupMaxQueries`, returning `{ deletedCount }`.

### Built-In Login Approaches

Add any combination of `LoginApproachServiceName` values to `authentication.loginApproaches`:

| Approach      | Enum Value                                       | Login Request Payload                            |
| ------------- | ------------------------------------------------ | ------------------------------------------------ |
| Basic Auth    | `LoginApproachServiceName.BasicAuthLogin`        | `{ basicAuth: { identifier, password } }`        |
| API Key       | `LoginApproachServiceName.ApiKeyAuthLogin`       | `{ apiKeyAuth: { key } }`                        |
| OIDC          | `LoginApproachServiceName.OidcAuthLogin`         | `{ oidcAuth: { token } }`                        |
| Shared Secret | `LoginApproachServiceName.SharedSecretAuthLogin` | `{ sharedSecretAuth: { secret, serviceName? } }` |

#### Server-to-Server Shared Secret Login

Shared secrets are used only for the initial `/login` handshake. The API compares secrets in constant time, resolves or auto-provisions a `User` (username `service:<serviceName>`), and returns the same system JWT + refresh token used by every other login approach.

Configure either a single secret or a multi-service dictionary (mutually exclusive via `XOR`). Each secret may be a string or an array of active strings for zero-downtime rotation:

```typescript
// Single service
sharedSecret: {
  secret: process.env.INTERNAL_API_SECRET!,
  defaultServiceName: 'public-api',
  autoProvision: true,
}

// Or multiple services
sharedSecret: {
  services: {
    publicApi: {
      secret: process.env.PUBLIC_API_SECRET!,
      user: { firstName: 'Public', lastName: 'API' },
    },
    billingWorker: {
      secret: [process.env.BILLING_SECRET_CURRENT!, process.env.BILLING_SECRET_OLD!],
    },
  },
  autoProvision: true,
}
```

On the calling service, configure `[AuthNamespace.Client].credentials.sharedSecretAuth` and the first `getAuth()` call will authenticate automatically:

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

### REST & MCP Route Protection

When `authApi` is registered alongside `@node-in-layers/rest-api` or `@node-in-layers/mcp-server`:

1. Routes are protected by default and require `Authorization: Bearer <token>`.
2. `POST /login` and `POST /token/refresh` are registered as unprotected automatically (omitted when OAuth pass-through is enabled).
3. Both transports expose `addUnprotectedRoute`, `addCustomProtectedRoute`, and `addPreRouteMiddleware`. MCP also exposes `addProtectedFeature` and `addUnprotectedFeature`.

```typescript
// REST: register a public health endpoint (src/yourDomain/express.ts)
import type { ExpressContext } from '@node-in-layers/rest-api'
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

```typescript
// MCP: register a public health endpoint (src/yourDomain/mcp.ts)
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

Normal routes added through `RestApiNamespace.express.addRoute(...)` are already protected by the auth middleware—do not register the same route with both `addRoute` and `addCustomProtectedRoute`.

### OAuth Pass-Through & Token Exchange (On-Behalf-Of)

- **Pass-through (`authentication.oauth.passthrough.enabled`):** Accepts an upstream Bearer token instead of issuing system JWTs. In `jwks` mode, the token is verified via JWKS and resolved to a local user by `iss` + `sub` (with optional `autoProvision`). In `opaque` mode, any non-empty Bearer is accepted without attaching a user. Use `context.services[AuthNamespace.Api].getPassthroughHttpClient(crossLayerProps)` to forward the caller's `Authorization` header to an upstream service.
- **RFC 8693 Token Exchange (`authentication.oauth.tokenExchange.enabled`):** Exchanges the incoming caller's Bearer token (or an explicit `subjectToken`) for a downstream access token. Configure defaults or named targets under `authentication.oauth.tokenExchange.targets`:

```typescript
import { AuthNamespace } from '@node-in-layers/auth'

// Default exchange target:
const http = await context.services[AuthNamespace.Api].getOnBehalfOfHttpClient(
  {},
  crossLayerProps
)
const { data } = await http.get('https://downstream.example/api/v1/resource')

// Or select a named target from authentication.oauth.tokenExchange.targets:
const billingHttp = await context.services[
  AuthNamespace.Api
].getOnBehalfOfHttpClient({ target: 'billingApi' }, crossLayerProps)
```

Use `exchangeAccessToken(props, crossLayerProps)` if you only need the raw token without an Axios instance.

### Custom User Model

To replace the built-in `Users` model with your own domain model, set `[AuthNamespace.Core].userModel` to `'domain.PluralModelName'`. Exported helpers:

- `buildCustomUserModelReference(domain, modelName)`
- `parseCustomUserModelReference(reference)`

---

## Calling External APIs (`@node-in-layers/auth/http-client`)

Use `@node-in-layers/auth/http-client` when your system needs to authenticate against external or third-party HTTP services. It is frontend-safe, supports multiple isolated clients in one app, and handles login, expiry parsing, coalesced refresh, single `401` retry, and secret-safe logging (`sanitizeLogging`).

### The 99% Case

Embed `HttpClientConfig` / `httpClientConfigSchema` in your domain config, register `httpClient` in `domains`, and call `createClient` once in `services.ts`:

```typescript
// config.base.mts
import { CoreNamespace } from '@node-in-layers/core'
import { AuthMethodType, httpClient } from '@node-in-layers/auth'
import * as systemA from './src/systemA/index.js'

export default () => ({
  [CoreNamespace.root]: {
    domains: [httpClient, systemA],
    layerOrder: ['services', 'features'],
  },
  systemA: {
    auth: {
      baseUrl: 'https://api.system-a.example.com',
      login: {
        baseUrl: 'https://auth.system-a.example.com',
        path: '/oauth/token',
        method: {
          type: AuthMethodType.ClientCredentials,
          clientId: process.env.SYSTEM_A_CLIENT_ID!,
          clientSecret: process.env.SYSTEM_A_CLIENT_SECRET!,
          scopes: ['orders:read'],
        },
      },
    },
  },
})
```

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
  const client = context.services[AuthNamespace.HttpClient].createClient(
    context.config.systemA.auth
  )

  const getOrder = async (orderId: string) => {
    // Authenticates on first request, refreshes ahead of expiry, retries once on 401.
    const { data } = await client.http.get(`/orders/${orderId}`)
    return data
  }

  return { getOrder }
}
```

### Supported Auth Methods & Lifecycle

- **Built-in methods (`AuthMethodType`):** `ClientCredentials`, `UsernamePassword`, `ApiKey` (exchanged at `login.path` or static header), `ClientCertificate` (mTLS via `@node-in-layers/auth/http-client/libs/mtls.js`), and `Custom`.
- **Refresh strategies (`RefreshStrategy`):** `OnRequest` (default), `Background` (proactive timer), or `Disabled`.
- **Client handle (`AuthenticatedHttpClient`):** `client.http` (Axios instance), `authenticate(credentials)`, `refresh()`, `ensureAuthenticated()`, `getState()`, `setState(state | null)`, `logout()`, and `dispose()`.

See [docs/http-client.md](./docs/http-client.md) for full recipes (multiple systems, browser interactive login, Node mTLS, background refresh, custom providers, `sanitizeLogging` overrides, and the complete `HttpClientConfig` reference).

---

## Core Models & Configuration

`@node-in-layers/auth` (`core`) provides built-in models for `Users`, `ApiKeys`, `RefreshTokens`, `UserAuthIdentities`, `LoginAttempts`, `Organizations`, `OrganizationAdmins`, `OrganizationAttributes`, and `Policies`.

Configuration slices validated by Zod during `loadSystem`:

- **`[AuthNamespace.Core]`** — `userModel`, `allowPasswordAuthentication`, `userPropertyOverrides`, `systemLevelPolicies`.
- **`[AuthNamespace.Api]`** — `authentication` (login approaches, JWT, refresh tokens, `sharedSecret`, `oauth`) and `authorization`.
- **`[AuthNamespace.Client]`** — `baseUrl`, `headers`, `loginPath`, `refreshPath`, `refreshBufferMs`, `credentials`.
- **`[AuthNamespace.HttpClient]`** — optional `logging.createClient` override for `sanitizeLogging`.

For all config fields, model shapes, and request schemas, see [docs/config-reference.md](./docs/config-reference.md).

---

## Roadmap: Authorization & Policies (In Progress)

Authentication is production-ready today. Fine-grained policy authorization is currently in progress:

- **Available now:** `Policies`, `Organizations`, `OrganizationAdmins`, and `OrganizationAttributes` models, 4-segment resource matching (`domain:resourceType:resource:action`), and the pure `policyEngine` function in `core`.
- **In progress:** Loading persisted/system policies inside `api.features.authorize`, model/row-level CRUD enforcement (`authModelCrudsOverrides`), and external policy delegation (e.g. OPA).

See [docs/authorization-concept.md](./docs/authorization-concept.md) for the authorization design notes.
