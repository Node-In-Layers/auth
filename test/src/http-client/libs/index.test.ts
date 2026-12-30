import { assert } from 'chai'
import { describe, it } from 'mocha'
import { AxiosHeaders, type InternalAxiosRequestConfig } from 'axios'
import {
  attachAuthToRequestConfig,
  calculateBackgroundRefreshDelayMs,
  defaultFormatAuthorizationHeader,
  defaultParseAuthResponse,
  getJwtExpiryMs,
  isTokenExpiringOrExpired,
  mergeHttpClientConfig,
  normalizeExpiresAtMs,
  normalizeTokenStateInput,
  resolveEndpointUrl,
  sanitizeUrlForLogging,
  toAuthTokenState,
} from '../../../../src/http-client/libs/index.js'

const buildFakeJwt = (payload: Record<string, unknown>): string => {
  const header = Buffer.from(JSON.stringify({ alg: 'none' })).toString(
    'base64url'
  )
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.sig`
}

describe('/src/http-client/libs/index.ts', () => {
  describe('#normalizeExpiresAtMs()', () => {
    it('should normalize Date expiresAt', () => {
      const target = new Date('2026-12-23T12:00:00.000Z')
      const actual = normalizeExpiresAtMs({
        response: { accessToken: 'tok', expiresAt: target },
        nowMs: 1_700_000_000_000,
      })
      const expected = target.getTime()
      assert.equal(actual, expected)
    })

    it('should normalize ISO datetime string expiresAt', () => {
      const iso = '2026-12-23T15:30:00.000Z'
      const actual = normalizeExpiresAtMs({
        response: { accessToken: 'tok', expiresAt: iso },
      })
      const expected = Date.parse(iso)
      assert.equal(actual, expected)
    })

    it('should normalize Unix epoch seconds expiresAt', () => {
      const epochSec = 1_800_000_000
      const actual = normalizeExpiresAtMs({
        response: { accessToken: 'tok', expiresAt: epochSec },
      })
      const expected = epochSec * 1_000
      assert.equal(actual, expected)
    })

    it('should normalize Unix epoch milliseconds expiresAt', () => {
      const epochMs = 1_800_000_000_123
      const actual = normalizeExpiresAtMs({
        response: { accessToken: 'tok', expiresAt: epochMs },
      })
      const expected = epochMs
      assert.equal(actual, expected)
    })

    it('should normalize relative seconds numeric expiresAt', () => {
      const nowMs = 1_700_000_000_000
      const actual = normalizeExpiresAtMs({
        response: { accessToken: 'tok', expiresAt: 3600 },
        nowMs,
      })
      const expected = nowMs + 3_600_000
      assert.equal(actual, expected)
    })

    it('should normalize numeric string expiresAt', () => {
      const epochSec = 1_800_000_500
      const actual = normalizeExpiresAtMs({
        response: { accessToken: 'tok', expiresAt: String(epochSec) },
      })
      const expected = epochSec * 1_000
      assert.equal(actual, expected)
    })

    it('should normalize expiresIn (seconds) and expiresInMs', () => {
      const nowMs = 1_700_000_000_000
      const fromSeconds = normalizeExpiresAtMs({
        response: { accessToken: 'tok', expiresIn: 120 },
        nowMs,
      })
      const fromMs = normalizeExpiresAtMs({
        response: { accessToken: 'tok', expiresInMs: 45_000 },
        nowMs,
      })
      assert.equal(fromSeconds, nowMs + 120_000)
      assert.equal(fromMs, nowMs + 45_000)
    })

    it('should fall back to JWT exp claim when no explicit expiry is given', () => {
      const expSec = 1_900_000_000
      const jwt = buildFakeJwt({ sub: 'user-1', exp: expSec })
      const actual = normalizeExpiresAtMs({
        response: { accessToken: jwt },
      })
      const expected = expSec * 1_000
      assert.equal(actual, expected)
    })

    it('should return undefined when opaque token has no expiry metadata', () => {
      const actual = normalizeExpiresAtMs({
        response: { accessToken: 'opaque-token' },
      })
      assert.isUndefined(actual)
    })
  })

  describe('#getJwtExpiryMs()', () => {
    it('should return undefined for non-JWT strings', () => {
      const actual = getJwtExpiryMs('not-a-jwt')
      assert.isUndefined(actual)
    })
  })

  describe('#defaultParseAuthResponse()', () => {
    it('should parse OAuth2 snake_case token payload and preserve metadata', () => {
      const input = {
        access_token: 'acc-1',
        refresh_token: 'ref-1',
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'orders:read',
      }
      const actual = defaultParseAuthResponse(input)
      const expected = {
        accessToken: 'acc-1',
        refreshToken: 'ref-1',
        tokenType: 'Bearer',
        expiresIn: 3600,
        metadata: { scope: 'orders:read' },
      }
      assert.deepEqual(actual, expected)
    })

    it('should parse camelCase custom auth payload with token and expiresAt', () => {
      const input = {
        token: 'jwt-1',
        refreshToken: 'ref-2',
        expiresAt: '2027-01-01T00:00:00.000Z',
        user: { id: 'u-1' },
      }
      const actual = defaultParseAuthResponse(input)
      const expected = {
        accessToken: 'jwt-1',
        refreshToken: 'ref-2',
        expiresAt: '2027-01-01T00:00:00.000Z',
        metadata: { user: { id: 'u-1' } },
      }
      assert.deepEqual(actual, expected)
    })

    it('should throw when payload is missing an access token', () => {
      assert.throws(
        () => defaultParseAuthResponse({ ok: true }),
        'did not include an access token'
      )
    })
  })

  describe('#toAuthTokenState() and #normalizeTokenStateInput()', () => {
    it('should preserve previous refreshToken when refresh response omits it', () => {
      const actual = toAuthTokenState({
        response: { accessToken: 'new-token', expiresIn: 60 },
        previousState: {
          accessToken: 'old-token',
          refreshToken: 'keep-me',
          tokenType: 'DPoP',
        },
        nowMs: 1_000_000,
      })
      const expected = {
        accessToken: 'new-token',
        refreshToken: 'keep-me',
        tokenType: 'DPoP',
        expiresAtMs: 1_060_000,
      }
      assert.deepEqual(actual, expected)
    })

    it('should accept pre-normalized AuthTokenState with expiresAtMs', () => {
      const input = {
        accessToken: 'tok-1',
        expiresAtMs: 2_000_000,
      }
      const actual = normalizeTokenStateInput({ input })
      assert.deepEqual(actual, input)
    })
  })

  describe('#isTokenExpiringOrExpired()', () => {
    it('should return true when within refresh buffer window', () => {
      const actual = isTokenExpiringOrExpired({
        state: { accessToken: 'tok', expiresAtMs: 100_000 },
        refreshBufferMs: 10_000,
        nowMs: 91_000,
      })
      assert.isTrue(actual)
    })

    it('should return false when well before expiry', () => {
      const actual = isTokenExpiringOrExpired({
        state: { accessToken: 'tok', expiresAtMs: 100_000 },
        refreshBufferMs: 10_000,
        nowMs: 50_000,
      })
      assert.isFalse(actual)
    })

    it('should return false when token has no expiresAtMs', () => {
      const actual = isTokenExpiringOrExpired({
        state: { accessToken: 'tok' },
        nowMs: 50_000,
      })
      assert.isFalse(actual)
    })
  })

  describe('#calculateBackgroundRefreshDelayMs()', () => {
    it('should clamp delay to minDelayMs when expiry is already inside buffer', () => {
      const actual = calculateBackgroundRefreshDelayMs({
        expiresAtMs: 105_000,
        refreshBufferMs: 10_000,
        minDelayMs: 5_000,
        nowMs: 100_000,
      })
      const expected = 5_000
      assert.equal(actual, expected)
    })

    it('should compute exact delay when expiry is well in the future', () => {
      const actual = calculateBackgroundRefreshDelayMs({
        expiresAtMs: 200_000,
        refreshBufferMs: 30_000,
        minDelayMs: 5_000,
        nowMs: 100_000,
      })
      const expected = 70_000
      assert.equal(actual, expected)
    })
  })

  describe('#resolveEndpointUrl()', () => {
    it('should join baseUrl and relative path cleanly', () => {
      const actual = resolveEndpointUrl({
        baseUrl: 'https://auth.example.com/',
        pathOrUrl: '/oauth/token',
      })
      const expected = 'https://auth.example.com/oauth/token'
      assert.equal(actual, expected)
    })

    it('should keep absolute URLs intact regardless of baseUrl', () => {
      const actual = resolveEndpointUrl({
        baseUrl: 'https://api.example.com',
        pathOrUrl: 'https://idp.other.com/token',
      })
      const expected = 'https://idp.other.com/token'
      assert.equal(actual, expected)
    })
  })

  describe('#attachAuthToRequestConfig()', () => {
    it('should attach formatted header without mutating the original requestConfig', () => {
      const originalHeaders = AxiosHeaders.from({ 'x-trace-id': 'abc' })
      const input = {
        url: '/items',
        headers: originalHeaders,
      } as InternalAxiosRequestConfig

      const actual = attachAuthToRequestConfig({
        requestConfig: input,
        tokenState: { accessToken: 'secret-tok', tokenType: 'Bearer' },
      })

      assert.equal(actual.headers.get('Authorization'), 'Bearer secret-tok')
      assert.equal(actual.headers.get('x-trace-id'), 'abc')
      assert.isUndefined(input.headers.get('Authorization'))
    })

    it('should support custom header name and custom formatter', () => {
      const input = {
        url: '/items',
        headers: AxiosHeaders.from({}),
      } as InternalAxiosRequestConfig

      const actual = attachAuthToRequestConfig({
        requestConfig: input,
        tokenState: { accessToken: 'raw-key' },
        authorizationHeader: 'X-Session-Token',
        formatAuthorizationHeader: token => `Token=${token}`,
      })

      assert.equal(actual.headers.get('X-Session-Token'), 'Token=raw-key')
    })

    it('should format default Authorization header with tokenType fallback', () => {
      const actual = defaultFormatAuthorizationHeader('abc', {
        accessToken: 'abc',
      })
      const expected = 'Bearer abc'
      assert.equal(actual, expected)
    })
  })

  describe('#sanitizeUrlForLogging()', () => {
    it('should strip query parameters from URLs', () => {
      const actual = sanitizeUrlForLogging(
        'https://auth.example.com/login?api_key=secret'
      )
      const expected = 'https://auth.example.com/login'
      assert.equal(actual, expected)
    })
  })

  describe('#mergeHttpClientConfig()', () => {
    it('should merge nested http, login, and refresh headers without mutating base or override configs', () => {
      const baseConfig = {
        baseUrl: 'https://api.example.com',
        http: {
          headers: { 'x-app': 'base', 'x-shared': 'from-base' },
        },
        login: {
          path: '/login',
          headers: { 'x-login': '1' },
        },
      }
      const overrides = {
        baseUrl: 'https://other.example.com',
        http: {
          headers: { 'x-shared': 'from-override', 'x-extra': 'yes' },
        },
        login: {
          headers: { 'x-login-extra': '2' },
        },
      }
      const actual = mergeHttpClientConfig({ baseConfig, overrides })
      assert.equal(actual.baseUrl, 'https://other.example.com')
      assert.deepEqual(actual.http?.headers, {
        'x-app': 'base',
        'x-shared': 'from-override',
        'x-extra': 'yes',
      })
      assert.deepEqual(actual.login?.headers, {
        'x-login': '1',
        'x-login-extra': '2',
      })
      assert.equal(actual.login?.path, '/login')
      assert.equal(baseConfig.http.headers['x-shared'], 'from-base')
    })

    it('should handle empty configs and merge axiosConfig, authorization, and refresh options', () => {
      const emptyActual = mergeHttpClientConfig({})
      assert.deepEqual(emptyActual, {})

      const fullActual = mergeHttpClientConfig({
        baseConfig: {
          http: { timeoutMs: 1000, axiosConfig: { timeout: 1000 } },
          login: { path: '/login', axiosConfig: { timeout: 2000 } },
          authorization: { header: 'X-Auth' },
          refresh: { path: '/refresh', headers: { 'x-r': '1' } },
        },
        overrides: {
          http: { axiosConfig: { maxRedirects: 2 } },
          login: { axiosConfig: { maxRedirects: 1 } },
          refresh: { path: '/refresh-v2' },
        },
      })
      assert.equal(fullActual.http?.timeoutMs, 1000)
      assert.equal(fullActual.http?.axiosConfig?.maxRedirects, 2)
      assert.equal(fullActual.login?.axiosConfig?.maxRedirects, 1)
      assert.equal(fullActual.authorization?.header, 'X-Auth')
      assert.equal(fullActual.refresh?.path, '/refresh-v2')
      assert.deepEqual(fullActual.refresh?.headers, { 'x-r': '1' })

      const noHeadersRefresh = mergeHttpClientConfig({
        baseConfig: {
          http: { timeoutMs: 500 },
          login: { path: '/l' },
          refresh: { path: '/r' },
        },
      })
      assert.isUndefined(noHeadersRefresh.http?.headers)
      assert.isUndefined(noHeadersRefresh.login?.headers)
      assert.isUndefined(noHeadersRefresh.refresh?.headers)
    })
  })

  describe('#edge cases for expiry, jwt, parsing, url, and auth attachment', () => {
    it('should handle invalid, empty, non-positive, and numeric-string expiry inputs', () => {
      assert.isUndefined(
        normalizeExpiresAtMs({
          response: { accessToken: 't', expiresAt: new Date('invalid') },
        })
      )
      assert.isUndefined(
        normalizeExpiresAtMs({
          response: { accessToken: 't', expiresAt: '   ' },
        })
      )
      assert.isUndefined(
        normalizeExpiresAtMs({
          response: { accessToken: 't', expiresAt: 'not-a-date' },
        })
      )
      assert.isUndefined(
        normalizeExpiresAtMs({
          response: { accessToken: 't', expiresAt: 0 },
        })
      )
      assert.isUndefined(
        normalizeExpiresAtMs({
          response: { accessToken: 't', expiresAt: -10 },
        })
      )
      assert.isUndefined(
        normalizeExpiresAtMs({
          response: { accessToken: 't', expiresAt: Number.NaN },
        })
      )

      const parsed = defaultParseAuthResponse({
        access_token: 'tok',
        expires_in: '120',
        expires_in_ms: 5000,
        expires_at: 1_700_000_000,
      })
      assert.equal(parsed.expiresIn, 120)
      assert.equal(parsed.expiresInMs, 5000)
      assert.equal(parsed.expiresAt, 1_700_000_000)
    })

    it('should throw when auth response payload is not a plain object or accessToken is missing', () => {
      assert.throws(
        () => defaultParseAuthResponse(null as any),
        /must be a JSON object/
      )
      assert.throws(
        () => toAuthTokenState({ response: { accessToken: '   ' } }),
        /missing accessToken/
      )
    })

    it('should preserve optional refreshToken, tokenType, and metadata in normalizeTokenStateInput', () => {
      const full = normalizeTokenStateInput({
        input: {
          accessToken: 'a',
          refreshToken: 'r',
          tokenType: 'Custom',
          expiresAtMs: 1_800_000_000_000,
          metadata: { role: 'admin' },
        },
      })
      assert.equal(full?.refreshToken, 'r')
      assert.equal(full?.tokenType, 'Custom')
      assert.deepEqual(full?.metadata, { role: 'admin' })

      const minimal = normalizeTokenStateInput({
        input: {
          accessToken: 'a',
          expiresAtMs: 1_800_000_000_000,
        },
      })
      assert.isUndefined(minimal?.refreshToken)
      assert.isUndefined(minimal?.tokenType)
      assert.isUndefined(minimal?.metadata)

      const overrideOnly = mergeHttpClientConfig({
        overrides: {
          http: { headers: { 'x-only': '1' } },
        },
      })
      assert.deepEqual(overrideOnly.http?.headers, { 'x-only': '1' })
    })

    it('should handle empty, malformed, and Buffer-fallback JWT decoding in getJwtExpiryMs', () => {
      assert.isUndefined(getJwtExpiryMs(''))
      assert.isUndefined(getJwtExpiryMs('aaa.%%%'))
      assert.isUndefined(getJwtExpiryMs('aaa.bm90LWpzb24'))
      assert.isUndefined(getJwtExpiryMs(buildFakeJwt({ sub: 'no-exp' })))

      const originalAtob = globalThis.atob
      const originalBuffer = globalThis.Buffer
      try {
        ;(globalThis as any).atob = undefined
        const jwt = buildFakeJwt({ exp: 2_000_000_000 })
        assert.equal(getJwtExpiryMs(jwt), 2_000_000_000_000)
        ;(globalThis as any).Buffer = undefined
        assert.isUndefined(getJwtExpiryMs(jwt))
      } finally {
        ;(globalThis as any).atob = originalAtob
        ;(globalThis as any).Buffer = originalBuffer
      }
    })

    it('should cover defaults and missing inputs for expiry check, background delay, endpoint URL, auth attachment, and log sanitization', () => {
      assert.isTrue(isTokenExpiringOrExpired({ state: undefined }))
      assert.isTrue(isTokenExpiringOrExpired({ state: { accessToken: '' } }))
      assert.isFalse(
        isTokenExpiringOrExpired({
          state: { accessToken: 'tok', expiresAtMs: Date.now() + 600_000 },
        })
      )

      assert.isUndefined(calculateBackgroundRefreshDelayMs({}))
      assert.isNumber(
        calculateBackgroundRefreshDelayMs({
          expiresAtMs: Date.now() + 300_000,
        })
      )

      assert.equal(resolveEndpointUrl({ pathOrUrl: '/login' }), '/login')
      assert.equal(
        resolveEndpointUrl({
          baseUrl: 'https://api.example.com',
          pathOrUrl: 'oauth/token',
        }),
        'https://api.example.com/oauth/token'
      )

      const customResult = {
        url: '/custom',
        headers: AxiosHeaders.from({}),
      } as any
      const attached = attachAuthToRequestConfig({
        requestConfig: { url: '/orig', headers: AxiosHeaders.from({}) } as any,
        tokenState: { accessToken: 'tok' },
        applyAuthToRequest: () => customResult,
      })
      assert.strictEqual(attached, customResult)

      assert.isUndefined(sanitizeUrlForLogging(undefined))
      assert.equal(
        sanitizeUrlForLogging('https://api.example.com/login'),
        'https://api.example.com/login'
      )
    })
  })
})
