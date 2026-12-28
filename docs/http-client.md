# Authenticated HTTP Client (`@node-in-layers/auth/http-client`)

`@node-in-layers/auth/http-client` is a provider-agnostic authenticated HTTP client built on Axios. Use it when your app needs to talk to external or third-party APIs (OAuth2 client credentials, username/password, mTLS client certificates, API keys, or custom token handshakes).

> Talking to another Node In Layers backend running `@node-in-layers/auth`? Use `@node-in-layers/auth/client`, `@node-in-layers/auth/mcp-client/index.js`, or `@node-in-layers/auth/rest-client/index.js` instead—they already wire NIL's login, refresh, and user contracts on top of this domain.

## Design Highlights

- **Frontend-safe (universal):** The main domain has zero Node built-ins and works in browsers, SDKs, and Node backends. Node-only mTLS helpers live under a separate subpath (`@node-in-layers/auth/http-client/libs/mtls.js`).
- **Composable config:** Embed `HttpClientConfig` and `httpClientConfigSchema` inside each domain's own config slice (`systemA.auth`, `systemB.auth`, etc.) and pass it to `services.createClient(config)`.
- **Automatic token lifecycle:** Handles initial login, expiry parsing (`Date`, ISO string, Unix seconds/ms, `expiresIn`, `expiresInMs`, or JWT `exp`), single-flight coalesced refresh, a single `401` retry, secret-safe logging (`sanitizeLogging`), and fail-fast errors if refresh fails.

## Composing Config in a Domain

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

Register `httpClient` in `[CoreNamespace.root].domains`, then call `createClient` once in your domain's `services.ts`:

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
    const { data } = await client.http.get(`/orders/${orderId}`)
    return data
  }

  return { getOrder }
}
```

---

## Recipes

### 1. Multiple External Systems

Because `createClient(config)` accepts config directly, one application can connect to multiple external APIs with completely isolated Axios instances, token caches, and refresh locks:

```typescript
import { CoreNamespace } from '@node-in-layers/core'
import { AuthMethodType, httpClient } from '@node-in-layers/auth'
import * as systemA from './systemA/index.js'
import * as systemB from './systemB/index.js'
import * as systemC from './systemC/index.js'

const config = {
  [CoreNamespace.root]: {
    domains: [httpClient, systemA, systemB, systemC],
    layerOrder: ['services', 'features'],
  },
  systemA: {
    auth: {
      baseUrl: 'https://api.system-a.example.com',
      login: {
        path: '/oauth/token',
        method: {
          type: AuthMethodType.ClientCredentials,
          clientId: process.env.SYSTEM_A_ID!,
          clientSecret: process.env.SYSTEM_A_SECRET!,
          scopes: ['orders:read', 'orders:write'],
        },
      },
    },
  },
  systemB: {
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

### 2. Frontend / Browser Interactive Login & Session Hydration

When credentials are entered at runtime (or restored from browser storage), omit static credentials from `login.method` and use `authenticate`, `setState`, `getState`, and `logout`:

```typescript
import type { ServicesContext } from '@node-in-layers/core'
import {
  AuthMethodType,
  AuthNamespace,
  type HttpClientServicesLayer,
} from '@node-in-layers/auth'
import type { AppConfig } from './types.js'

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

  const login = (username: string, password: string) =>
    client.authenticate({ username, password })

  const restoreSession = (accessToken: string, expiresAt: string) => {
    client.setState({ accessToken, expiresAt })
  }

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

### 3. Node mTLS Client Certificates

For backend services authenticating with TLS client certificates, import the Node-only helper from `@node-in-layers/auth/http-client/libs/mtls.js` (`createMtlsHttpsAgentFromFiles` or `createMtlsHttpsAgent`):

```typescript
import { AuthMethodType, AuthNamespace } from '@node-in-layers/auth'
import { createMtlsHttpsAgentFromFiles } from '@node-in-layers/auth/http-client/libs/mtls.js'

const mtlsAgent = createMtlsHttpsAgentFromFiles({
  certPath: '/path/to/client.crt',
  keyPath: '/path/to/client.key',
  // Set false only for internal/self-signed endpoints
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

### 4. Proactive Background Refresh

By default, tokens refresh on outgoing requests (`RefreshStrategy.OnRequest`). To refresh on a timer ahead of expiry, enable `RefreshStrategy.Background`:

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
    bufferMs: 60_000,
    onError: error => {
      context.log.error('Background token refresh failed', error)
    },
  },
})

// Call client.dispose() during graceful shutdown to clear the timer and eject interceptors.
```

### 5. Custom Auth Providers & Hooks

Use `AuthMethodType.Custom` when an external provider has a non-standard login or renewal flow. The provided `authHttpClient` has no auth interceptors, preventing recursion:

```typescript
import { AuthMethodType, AuthNamespace } from '@node-in-layers/auth'

const client = context.services[AuthNamespace.HttpClient].createClient({
  baseUrl: 'https://legacy-partner.example.com',
  login: {
    method: {
      type: AuthMethodType.Custom,
      authenticate: async ({ authHttpClient, credentials }) => {
        const { data } = await authHttpClient.post('/custom-handshake', {
          ...credentials,
          client: 'my-app',
        })
        return {
          accessToken: data.sessionJwt,
          refreshToken: data.renewalKey,
          expiresAt: data.validUntilIso,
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

You can also override individual hooks without writing a full custom method:

- `login.parseResponse` / `refresh.parseResponse` — map custom JSON payloads to `AuthTokenResponse`.
- `refresh.buildRequest` — build a custom `AxiosRequestConfig` for refresh calls.
- `authorization.header` & `authorization.formatHeader` — customize the auth header name and value (defaults to `Authorization: Bearer <token>`).
- `authorization.applyToRequest` — return a new Axios request config for multi-header auth or request signing.
- `http.headers` / `login.headers` / `refresh.headers` — scope headers to API calls, login calls, or refresh calls.

### 6. Customizing `sanitizeLogging`

`[AuthNamespace.HttpClient]` needs no root config entry by default. `createClient` is wrapped with `@node-in-layers/core`'s `sanitizeLogging`, logging only non-sensitive fields (`baseUrl`, `login.baseUrl`, `login.path`, `login.method.type`, `refresh.path`, `refresh.strategy`) and omitting the returned client.

To override that policy, add an optional `[AuthNamespace.HttpClient]` slice to your system config:

```typescript
import { AuthNamespace } from '@node-in-layers/auth'

const config = {
  [AuthNamespace.HttpClient]: {
    logging: {
      createClient: {
        includeArgs: clientConfig => ({
          baseUrl: clientConfig.baseUrl,
          authMethodType: clientConfig.login?.method?.type,
        }),
        // Or omit args completely: omitArgs: true
        // Or suppress wrap logs: ignore: true
      },
    },
  },
}
```

---

## Reference

### `AuthenticatedHttpClient`

| Member                                | Purpose                                                                                                    |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `client.http`                         | Standard `AxiosInstance` with auth request/response interceptors attached.                                 |
| `client.authenticate(credentials)`    | Authenticate explicitly (`{}` uses configured credentials; non-empty object supplies runtime credentials). |
| `client.refresh()`                    | Trigger a coalesced token refresh. Throws and clears state on failure.                                     |
| `client.ensureAuthenticated()`        | Ensure a valid, non-expiring token exists and return `AuthTokenState`.                                     |
| `client.getState()`                   | Synchronously read the current in-memory `AuthTokenState` (or `undefined`).                                |
| `client.setState(tokenState \| null)` | Seed/hydrate token state, or pass `null` to clear it.                                                      |
| `client.logout()`                     | Clear token state and cancel any background refresh timer.                                                 |
| `client.dispose()`                    | Clear state/timers and eject Axios interceptors. Call on shutdown or disposal.                             |

### `HttpClientConfig`

```typescript
type HttpClientConfig = Readonly<{
  baseUrl?: string
  http?: Readonly<{
    headers?: Readonly<Record<string, string>>
    timeoutMs?: number
    axiosConfig?: Readonly<AxiosRequestConfig>
  }>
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
  authorization?: Readonly<{
    header?: string
    formatHeader?: FormatAuthorizationHeaderFn
    applyToRequest?: ApplyAuthToRequestFn
  }>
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
