import { assert } from 'chai'
import { describe, it } from 'mocha'
import {
  authResultFromState,
  authTokenStateToClientAuthState,
  authTokenStateToClientLoginResult,
  authTokenStateToClientRefreshResult,
  buildAuthStateFromLogin,
  buildAuthStateFromManualState,
  buildAuthStateFromRefresh,
  buildHttpClientConfigForAuthClient,
  buildOAuthFormBody,
  buildUserFromOAuthToken,
  claimString,
  clientAuthStateToAuthTokenState,
  decodeBase64Url,
  extractDirectLoginCredentials,
  hasConfiguredCredentials,
  isEmptyLoginProps,
  isExpiredOrNearExpiry,
  parseJwtPayload,
  resolveClientConfig,
  resolveClientServiceSettings,
  resolveClientServiceSettingsFromConfig,
  resolveLoginPath,
  resolveOAuthClientCredentialsArgs,
  resolveOAuthConfig,
  resolveOAuthFallbackExpiresAtMs,
  resolveRefreshPath,
  resolveRefreshTokenValue,
  resolveTokenExpiryMs,
  resolveTokenRefreshBufferMs,
  resolveUrl,
  shouldRefreshAuthState,
  summarizeAuthClientConfigForLog,
  summarizeClientAuthResultForLog,
  summarizeClientAuthStateForLog,
  summarizeClientLoginResultForLog,
  summarizeClientRefreshResultForLog,
  validateClientCredentialsArgs,
} from '../../../src/client/libs.js'
import { AuthNamespace } from '../../../src/types.js'

const user = {
  id: 'u-1',
  email: 'user@example.com',
  firstName: 'Pat',
  lastName: 'User',
  enabled: true,
}

const makeJwt = (payload: Record<string, unknown>) => {
  const header = Buffer.from(JSON.stringify({ alg: 'none' })).toString(
    'base64url'
  )
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.sig`
}

describe('/src/client/libs.ts', () => {
  describe('#resolveClientConfig()', () => {
    it('should throw when the client slice is missing', () => {
      assert.throws(() => resolveClientConfig({} as any), /Missing required/)
    })

    it('should return the client slice', () => {
      const actual = resolveClientConfig({
        [AuthNamespace.Client]: { baseUrl: 'https://api.example.com' },
      } as any)
      assert.equal(actual.baseUrl, 'https://api.example.com')
    })
  })

  describe('#resolveOAuthConfig()', () => {
    it('should prefer client credentials oauth over api oauth', () => {
      const actual = resolveOAuthConfig(
        {
          baseUrl: 'https://api.example.com',
          credentials: { oauth: { clientId: 'client' } },
        },
        { loginApproaches: [], oauth: { clientId: 'api' } }
      )
      assert.equal(actual?.clientId, 'client')
    })
  })

  describe('#resolveTokenRefreshBufferMs()', () => {
    it('should use the configured buffer or the default', () => {
      assert.equal(
        resolveTokenRefreshBufferMs({
          baseUrl: 'https://api.example.com',
          refreshBufferMs: 10,
        }),
        10
      )
      assert.equal(
        resolveTokenRefreshBufferMs({ baseUrl: 'https://api.example.com' }),
        60_000
      )
    })
  })

  describe('#resolveLoginPath() and #resolveRefreshPath()', () => {
    it('should prefer client paths, then api paths, then defaults', () => {
      assert.equal(
        resolveLoginPath(
          { baseUrl: 'https://api.example.com', loginPath: '/v2/login' },
          { loginApproaches: [], loginPath: '/api/login' }
        ),
        '/v2/login'
      )
      assert.equal(
        resolveRefreshPath(
          { baseUrl: 'https://api.example.com' },
          { loginApproaches: [], refreshPath: '/api/refresh' }
        ),
        '/api/refresh'
      )
    })
  })

  describe('#resolveClientServiceSettings()', () => {
    it('should resolve settings from system config', () => {
      const actual = resolveClientServiceSettings({
        [AuthNamespace.Client]: { baseUrl: 'https://api.example.com' },
      } as any)
      assert.equal(actual.baseUrl, 'https://api.example.com')
      assert.equal(actual.loginPath, '/login')
    })

    it('should resolve settings from an explicit client config', () => {
      const actual = resolveClientServiceSettingsFromConfig({
        baseUrl: 'https://api.example.com',
        headers: { 'x-a': '1' },
      })
      assert.deepEqual(actual.headers, { 'x-a': '1' })
    })
  })

  describe('#resolveRefreshTokenValue()', () => {
    it('should prefer an explicit refresh token', () => {
      assert.equal(
        resolveRefreshTokenValue(
          { refreshToken: 'explicit' },
          {
            refreshToken: 'stored',
          }
        ),
        'explicit'
      )
    })

    it('should throw when no refresh token is available', () => {
      assert.throws(() => resolveRefreshTokenValue(), /No refresh token/)
    })
  })

  describe('#resolveOAuthFallbackExpiresAtMs()', () => {
    it('should use expires_in seconds when provided and default when omitted', () => {
      const now = Date.now()
      const actual = resolveOAuthFallbackExpiresAtMs(10)
      assert.isAtLeast(actual, now + 9_000)
      const defaultActual = resolveOAuthFallbackExpiresAtMs(undefined)
      assert.isAtLeast(defaultActual, now + 3_500_000)
    })
  })

  describe('#resolveUrl()', () => {
    it('should join a base url and path', () => {
      assert.equal(
        resolveUrl('https://api.example.com', '/login', true),
        'https://api.example.com/login'
      )
    })

    it('should return the path when a custom http client is present', () => {
      assert.equal(resolveUrl(undefined, '/login', true), '/login')
    })

    it('should throw when neither baseUrl nor http client is available', () => {
      assert.throws(
        () => resolveUrl(undefined, '/login', false),
        /requires auth client baseUrl/
      )
    })
  })

  describe('#decodeBase64Url() and #parseJwtPayload()', () => {
    it('should decode a jwt payload', () => {
      const token = makeJwt({ sub: 'u-1', exp: 2_000_000_000 })
      const actual = parseJwtPayload(token)
      assert.equal(actual?.sub, 'u-1')
    })

    it('should return undefined for empty or non-jwt tokens', () => {
      assert.isUndefined(parseJwtPayload(''))
      assert.isUndefined(parseJwtPayload('not-a-jwt'))
      assert.isUndefined(parseJwtPayload('aaa.bm90LWpzb24'))
    })

    it('should fall back to Buffer when atob is unavailable and return undefined when neither exists', () => {
      const originalAtob = globalThis.atob
      const originalBuffer = globalThis.Buffer
      try {
        ;(globalThis as any).atob = undefined
        const token = makeJwt({ sub: 'buf-user' })
        assert.equal(parseJwtPayload(token)?.sub, 'buf-user')
        ;(globalThis as any).Buffer = undefined
        assert.isUndefined(parseJwtPayload(token))
      } finally {
        ;(globalThis as any).atob = originalAtob
        ;(globalThis as any).Buffer = originalBuffer
      }
    })
  })

  describe('#resolveTokenExpiryMs()', () => {
    it('should prefer jwt exp over the fallback', () => {
      const token = makeJwt({ exp: 2_000_000_000 })
      assert.equal(resolveTokenExpiryMs(token, 1), 2_000_000_000_000)
    })
  })

  describe('#claimString() and #buildUserFromOAuthToken()', () => {
    it('should build a user from oauth token claims', () => {
      const token = makeJwt({
        sub: 'svc-1',
        email: 'svc@example.com',
        given_name: 'Svc',
        family_name: 'User',
        preferred_username: 'svc',
      })
      const actual = buildUserFromOAuthToken(token, 'client')
      assert.equal(actual.id, 'svc-1')
      assert.equal(actual.username, 'svc')
    })

    it('should fall back when claims are missing', () => {
      assert.equal(claimString(undefined, ['email'], 'fallback'), 'fallback')
      const actual = buildUserFromOAuthToken('opaque', 'client-1')
      assert.equal(actual.id, 'client-1')
    })
  })

  describe('#isExpiredOrNearExpiry() and #shouldRefreshAuthState()', () => {
    it('should refresh when the token is missing or near expiry', () => {
      assert.isFalse(isExpiredOrNearExpiry(undefined, 1000))
      assert.isTrue(isExpiredOrNearExpiry(Date.now() - 1000, 1000))
      assert.isFalse(isExpiredOrNearExpiry(Date.now() + 600_000, 1000))
      assert.isTrue(shouldRefreshAuthState({ token: '' }, 1000))
      assert.isTrue(
        shouldRefreshAuthState(
          { token: 'tok', tokenExpiresAtMs: Date.now() - 1000 },
          1000
        )
      )
      assert.isFalse(
        shouldRefreshAuthState(
          { token: 'tok', tokenExpiresAtMs: Date.now() + 600_000 },
          1000
        )
      )
      assert.isFalse(shouldRefreshAuthState(undefined, 1000))
    })
  })

  describe('#isEmptyLoginProps()', () => {
    it('should treat missing, empty, and undefined-valued props as empty', () => {
      assert.isTrue(isEmptyLoginProps())
      assert.isTrue(isEmptyLoginProps({}))
      assert.isTrue(isEmptyLoginProps({ apiKeyAuth: undefined } as any))
      assert.isFalse(isEmptyLoginProps({ apiKeyAuth: { key: 'k' } }))
    })
  })

  describe('#extractDirectLoginCredentials() and #hasConfiguredCredentials()', () => {
    it('should extract configured login credentials', () => {
      const actual = extractDirectLoginCredentials({
        apiKeyAuth: { key: 'k-1' },
        basicAuth: { identifier: 'u', password: 'p' },
        oidcAuth: { token: 'oidc-1' },
      })
      assert.deepEqual(actual, {
        apiKeyAuth: { key: 'k-1' },
        basicAuth: { identifier: 'u', password: 'p' },
        oidcAuth: { token: 'oidc-1' },
      })
      assert.isTrue(hasConfiguredCredentials({ apiKeyAuth: { key: 'k-1' } }))
      assert.isTrue(
        hasConfiguredCredentials(undefined, { enabled: true } as any)
      )
      assert.isFalse(hasConfiguredCredentials())
    })
  })

  describe('#validateClientCredentialsArgs()', () => {
    it('should throw for each missing required field', () => {
      assert.throws(
        () =>
          validateClientCredentialsArgs({
            clientId: 'c',
            clientSecret: 's',
            scopes: ['a'],
          }),
        /tokenEndpoint/
      )
      assert.throws(
        () =>
          validateClientCredentialsArgs({
            tokenEndpoint: 'https://t',
            clientSecret: 's',
            scopes: ['a'],
          }),
        /clientId/
      )
      assert.throws(
        () =>
          validateClientCredentialsArgs({
            tokenEndpoint: 'https://t',
            clientId: 'c',
            scopes: ['a'],
          }),
        /clientSecret/
      )
      assert.throws(
        () =>
          validateClientCredentialsArgs({
            tokenEndpoint: 'https://t',
            clientId: 'c',
            clientSecret: 's',
            scopes: [],
          }),
        /scopes/
      )
    })
  })

  describe('#resolveOAuthClientCredentialsArgs() and #buildOAuthFormBody()', () => {
    it('should throw when client credentials are disabled', () => {
      assert.throws(() => resolveOAuthClientCredentialsArgs({}), /not enabled/)
    })

    it('should resolve enabled client credentials and build a form body', () => {
      const resolved = resolveOAuthClientCredentialsArgs({
        clientCredentials: {
          enabled: true,
          tokenEndpoint: 'https://t',
          clientId: 'c',
          clientSecret: 's',
          scopes: ['read'],
          extraParams: { audience: 'api' },
        },
      })
      const body = buildOAuthFormBody(resolved)
      assert.equal(body.get('grant_type'), 'client_credentials')
      assert.equal(body.get('audience'), 'api')
    })

    it('should throw when scopes are missing on both clientCredentials and oauthConfig', () => {
      assert.throws(
        () =>
          resolveOAuthClientCredentialsArgs({
            clientCredentials: {
              enabled: true,
              tokenEndpoint: 'https://t',
              clientId: 'c',
              clientSecret: 's',
            },
          }),
        /scopes/
      )
    })
  })

  describe('#buildAuthStateFromLogin()', () => {
    it('should return undefined when the login result has no token', () => {
      assert.isUndefined(
        buildAuthStateFromLogin({
          user,
          token: '',
          loginApproach: 'apiKey',
        })
      )
    })

    it('should preserve previous header overrides', () => {
      const actual = buildAuthStateFromLogin(
        {
          user,
          token: 'jwt',
          refreshToken: 'r',
          loginApproach: 'apiKey',
        },
        { token: 'old', header: 'X-Auth' }
      )
      assert.equal(actual?.header, 'X-Auth')
    })
  })

  describe('#buildAuthStateFromRefresh()', () => {
    it('should return undefined when the refresh result has no token', () => {
      assert.isUndefined(
        buildAuthStateFromRefresh({
          user,
          token: '',
          refreshToken: 'r',
        })
      )
    })

    it('should keep the previous login approach', () => {
      const actual = buildAuthStateFromRefresh(
        { user, token: 'jwt', refreshToken: 'r2' },
        { token: 'old', loginApproach: 'apiKey' }
      )
      assert.equal(actual?.loginApproach, 'apiKey')
    })
  })

  describe('#buildAuthStateFromManualState()', () => {
    it('should return undefined for empty state', () => {
      assert.isUndefined(buildAuthStateFromManualState(null))
    })

    it('should resolve expiry from the token', () => {
      const token = makeJwt({ exp: 2_000_000_000 })
      const actual = buildAuthStateFromManualState({ token })
      assert.equal(actual?.tokenExpiresAtMs, 2_000_000_000_000)
    })
  })

  describe('#authResultFromState()', () => {
    it('should return undefined when state has no token', () => {
      assert.isUndefined(authResultFromState())
    })

    it('should default the authorization header and formatter', () => {
      const actual = authResultFromState({ token: 'jwt' })
      assert.equal(actual?.header, 'Authorization')
      assert.equal(actual?.formatter?.('jwt'), 'Bearer jwt')
    })
  })

  describe('#authTokenStateToClientAuthState()', () => {
    it('should return undefined when token state is missing', () => {
      assert.isUndefined(authTokenStateToClientAuthState(undefined))
    })

    it('should map metadata and header overrides', () => {
      const actual = authTokenStateToClientAuthState(
        {
          accessToken: 'jwt',
          refreshToken: 'r',
          expiresAtMs: 10,
          metadata: { user, loginApproach: 'apiKey' },
        },
        { header: 'X-Auth', formatter: key => key }
      )
      assert.equal(actual?.token, 'jwt')
      assert.equal(actual?.header, 'X-Auth')
    })
  })

  describe('#clientAuthStateToAuthTokenState()', () => {
    it('should map client state into http-client token state', () => {
      const actual = clientAuthStateToAuthTokenState({
        token: 'jwt',
        refreshToken: 'r',
        user,
        loginApproach: 'apiKey',
      })
      assert.equal(actual.accessToken, 'jwt')
      assert.equal((actual.metadata as any).loginApproach, 'apiKey')
    })
  })

  describe('#authTokenStateToClientLoginResult() and #authTokenStateToClientRefreshResult()', () => {
    it('should extract login and refresh results from token state', () => {
      const login = authTokenStateToClientLoginResult({
        accessToken: 'jwt',
        refreshToken: 'r',
        metadata: { user, loginApproach: 'apiKey' },
      })
      const refresh = authTokenStateToClientRefreshResult({
        accessToken: 'jwt',
        metadata: { user },
      })
      assert.equal(login.loginApproach, 'apiKey')
      assert.equal(refresh.refreshToken, '')
    })
  })

  describe('#buildHttpClientConfigForAuthClient()', () => {
    it('should throw when oauth login returns no access_token', async () => {
      const settings = resolveClientServiceSettingsFromConfig({
        baseUrl: 'https://api.example.com',
        credentials: {
          oauth: {
            clientCredentials: {
              enabled: true,
              tokenEndpoint: 'https://t',
              clientId: 'c',
              clientSecret: 's',
              scopes: ['read'],
            },
          },
        },
      })
      const config = buildHttpClientConfigForAuthClient({
        settings,
        consumePendingRefreshToken: () => undefined,
      })
      const authenticate = (config.login?.method as any).authenticate
      let thrown: unknown
      try {
        await authenticate({
          authHttpClient: {
            post: async () => ({ data: {} }),
          },
          credentials: {},
        })
      } catch (error) {
        thrown = error
      }
      assert.match((thrown as Error).message, /no access_token/)
    })

    it('should throw for an invalid login request shape', async () => {
      const settings = resolveClientServiceSettingsFromConfig({
        baseUrl: 'https://api.example.com',
        headers: { 'x-client': 'test' },
      })
      const config = buildHttpClientConfigForAuthClient({
        settings,
        consumePendingRefreshToken: () => undefined,
      })
      assert.deepEqual(config.http?.headers, { 'x-client': 'test' })
      const authenticate = (config.login?.method as any).authenticate
      let thrown: unknown
      try {
        await authenticate({
          authHttpClient: { post: async () => ({ data: {} }) },
          credentials: { unknown: true },
        })
      } catch (error) {
        thrown = error
      }
      assert.match((thrown as Error).message, /Invalid login request shape/)

      let emptyThrown: unknown
      try {
        await authenticate({
          authHttpClient: { post: async () => ({ data: {} }) },
          credentials: {},
        })
      } catch (error) {
        emptyThrown = error
      }
      assert.match(
        (emptyThrown as Error).message,
        /Invalid login request shape/
      )
    })

    it('should convert client auth states with optional refreshToken, tokenExpiresAtMs, and loginApproach', () => {
      const tokenState = clientAuthStateToAuthTokenState({
        token: 'jwt',
        tokenExpiresAtMs: 123_456,
      })
      assert.equal(tokenState.expiresAtMs, 123_456)
      assert.isUndefined(tokenState.refreshToken)

      const loginResult = authTokenStateToClientLoginResult({
        accessToken: 'jwt',
      })
      assert.equal(loginResult.loginApproach, '')
    })
  })

  describe('#summarize helpers', () => {
    it('should summarize login, refresh, auth, and config values', () => {
      assert.deepEqual(
        summarizeClientLoginResultForLog({
          user,
          token: 'jwt',
          refreshToken: 'r',
          loginApproach: 'apiKey',
        }),
        { userId: 'u-1', loginApproach: 'apiKey', hasRefreshToken: true }
      )
      assert.deepEqual(
        summarizeClientRefreshResultForLog({
          user,
          token: 'jwt',
          refreshToken: 'r',
        }),
        { userId: 'u-1', hasRefreshToken: true }
      )
      assert.deepEqual(
        summarizeClientAuthResultForLog({
          key: 'jwt',
          header: 'Authorization',
        }),
        { header: 'Authorization', hasKey: true }
      )
      assert.isUndefined(summarizeClientAuthResultForLog(undefined))
      assert.deepEqual(
        summarizeClientAuthStateForLog({
          token: 'jwt',
          user,
          loginApproach: 'apiKey',
          tokenExpiresAtMs: 1,
          refreshToken: 'r',
        }),
        {
          userId: 'u-1',
          loginApproach: 'apiKey',
          tokenExpiresAtMs: 1,
          hasRefreshToken: true,
        }
      )
      assert.isUndefined(summarizeClientAuthStateForLog(null))
      assert.deepEqual(
        summarizeAuthClientConfigForLog({
          baseUrl: 'https://api.example.com',
          loginPath: '/login',
          refreshPath: '/refresh',
        }),
        {
          baseUrl: 'https://api.example.com',
          loginPath: '/login',
          refreshPath: '/refresh',
        }
      )
    })
  })
})
