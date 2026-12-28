import { AxiosHeaders, type InternalAxiosRequestConfig } from 'axios'
import type { JsonObj } from 'functional-models'
import attempt from 'lodash/attempt.js'
import isError from 'lodash/isError.js'
import {
  HttpMethod,
  RefreshStrategy,
  type ApplyAuthToRequestFn,
  type AuthTokenResponse,
  type AuthTokenState,
  type FormatAuthorizationHeaderFn,
  type HttpClientConfig,
} from '../types.js'

export const defaultLoginPath = '/login'
export const defaultRefreshPath = '/token/refresh'
export const defaultAuthorizationHeader = 'Authorization'
export const defaultTokenType = 'Bearer'
export const defaultRefreshTokenField = 'refreshToken'
export const defaultRefreshBufferMs = 60_000
export const defaultTimeoutMs = 30_000
export const defaultMinBackgroundRefreshDelayMs = 5_000
export const defaultLoginMethod = HttpMethod.Post
export const defaultRefreshMethod = HttpMethod.Post
export const defaultRefreshStrategy = RefreshStrategy.OnRequest
export const httpStatusUnauthorized = 401
export const millisecondsPerSecond = 1_000
export const base64BlockSize = 4
export const unixTimestampSecThreshold = 1_000_000_000
export const unixTimestampMsThreshold = 1_000_000_000_000

const accessTokenKeys = [
  'accessToken',
  'access_token',
  'token',
  'idToken',
  'id_token',
  'jwt',
] as const

const refreshTokenKeys = ['refreshToken', 'refresh_token'] as const
const tokenTypeKeys = ['tokenType', 'token_type'] as const
const expiresAtKeys = ['expiresAt', 'expires_at', 'exp'] as const
const expiresInKeys = ['expiresIn', 'expires_in'] as const
const expiresInMsKeys = ['expiresInMs', 'expires_in_ms'] as const

const reservedTokenKeys: ReadonlySet<string> = new Set([
  ...accessTokenKeys,
  ...refreshTokenKeys,
  ...tokenTypeKeys,
  ...expiresAtKeys,
  ...expiresInKeys,
  ...expiresInMsKeys,
])

const numericStringRegex = /^\d+(?:\.\d+)?$/u
const absoluteUrlRegex = /^https?:\/\//iu

const _isPlainRecord = (value: any): value is JsonObj =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value)

const _firstNonEmptyString = (
  record: Readonly<JsonObj>,
  keys: readonly string[]
): string | undefined => {
  const matchedKey = keys.find(key => {
    const val = record[key]
    return typeof val === 'string' && val.trim().length > 0
  })
  return matchedKey ? (record[matchedKey] as string).trim() : undefined
}

const _firstFiniteNumber = (
  record: Readonly<JsonObj>,
  keys: readonly string[]
): number | undefined => {
  const matchedKey = keys.find(key => {
    const val = record[key]
    if (typeof val === 'number' && Number.isFinite(val)) {
      return true
    }
    return typeof val === 'string' && numericStringRegex.test(val.trim())
  })
  if (!matchedKey) {
    return undefined
  }
  const raw = record[matchedKey]
  return typeof raw === 'number' ? raw : Number((raw as string).trim())
}

const _firstExpiryValue = (
  record: Readonly<JsonObj>,
  keys: readonly string[]
): Date | string | number | undefined => {
  const matchedKey = keys.find(key => {
    const val = record[key]
    return (
      val instanceof Date ||
      (typeof val === 'number' && Number.isFinite(val)) ||
      (typeof val === 'string' && val.trim().length > 0)
    )
  })
  return matchedKey ? (record[matchedKey] as Date | string | number) : undefined
}

const _decodeBase64Url = (value: string): string | undefined => {
  const normalized = value.replace(/-/gu, '+').replace(/_/gu, '/')
  const padded =
    normalized +
    '='.repeat(
      (base64BlockSize -
        (normalized.length % base64BlockSize || base64BlockSize)) %
        base64BlockSize
    )
  if (typeof globalThis.atob === 'function') {
    const decoded = attempt(() => globalThis.atob(padded))
    return isError(decoded) ? undefined : decoded
  }
  const runtimeBuffer = (
    globalThis as {
      Buffer?: {
        from: (
          input: string,
          encoding: string
        ) => { toString: (encoding: string) => string }
      }
    }
  ).Buffer
  return runtimeBuffer
    ? runtimeBuffer.from(padded, 'base64').toString('utf8')
    : undefined
}

/**
 * Extracts the `exp` claim (in milliseconds since epoch) from a JWT access token without verifying its signature.
 */
export const getJwtExpiryMs = (token: string): number | undefined => {
  if (!token) {
    return undefined
  }
  const payloadSegment = token.split('.')[1]
  if (!payloadSegment) {
    return undefined
  }
  const decodedPayload = _decodeBase64Url(payloadSegment)
  if (!decodedPayload) {
    return undefined
  }
  const parsed = attempt(() => JSON.parse(decodedPayload) as JsonObj)
  if (isError(parsed) || !_isPlainRecord(parsed)) {
    return undefined
  }
  const exp = parsed.exp
  return typeof exp === 'number' && Number.isFinite(exp)
    ? exp * millisecondsPerSecond
    : undefined
}

const _normalizeNumericExpiry = (
  value: number,
  nowMs: number
): number | undefined => {
  if (!Number.isFinite(value) || value <= 0) {
    return undefined
  }
  if (value >= unixTimestampMsThreshold) {
    return Math.floor(value)
  }
  if (value >= unixTimestampSecThreshold) {
    return Math.floor(value * millisecondsPerSecond)
  }
  return Math.floor(nowMs + value * millisecondsPerSecond)
}

const _normalizeExpiresAtValue = (
  value: Date | string | number,
  nowMs: number
): number | undefined => {
  if (value instanceof Date) {
    const ms = value.getTime()
    return Number.isFinite(ms) ? ms : undefined
  }
  if (typeof value === 'number') {
    return _normalizeNumericExpiry(value, nowMs)
  }
  const trimmed = value.trim()
  if (!trimmed) {
    return undefined
  }
  if (numericStringRegex.test(trimmed)) {
    return _normalizeNumericExpiry(Number(trimmed), nowMs)
  }
  const parsedMs = Date.parse(trimmed)
  return Number.isFinite(parsedMs) ? parsedMs : undefined
}

/**
 * Normalizes token expiry from `expiresAt` (Date, ISO string, Unix seconds/ms, or relative seconds),
 * `expiresInMs`, `expiresIn` (seconds), or a JWT `exp` claim into epoch milliseconds.
 */
export const normalizeExpiresAtMs = (
  args: Readonly<{
    response: AuthTokenResponse
    nowMs?: number
  }>
): number | undefined => {
  const nowMs = args.nowMs ?? Date.now()
  const { response } = args

  if (response.expiresAt !== undefined) {
    const normalized = _normalizeExpiresAtValue(response.expiresAt, nowMs)
    if (normalized !== undefined) {
      return normalized
    }
  }

  if (
    typeof response.expiresInMs === 'number' &&
    Number.isFinite(response.expiresInMs) &&
    response.expiresInMs > 0
  ) {
    return Math.floor(nowMs + response.expiresInMs)
  }

  if (
    typeof response.expiresIn === 'number' &&
    Number.isFinite(response.expiresIn) &&
    response.expiresIn > 0
  ) {
    return Math.floor(nowMs + response.expiresIn * millisecondsPerSecond)
  }

  return getJwtExpiryMs(response.accessToken)
}

/**
 * Converts an {@link AuthTokenResponse} into a normalized {@link AuthTokenState}.
 */
export const toAuthTokenState = (
  args: Readonly<{
    response: AuthTokenResponse
    previousState?: AuthTokenState
    nowMs?: number
  }>
): AuthTokenState => {
  const { response, previousState, nowMs } = args
  if (!response.accessToken || response.accessToken.trim().length === 0) {
    throw new Error('Authentication token response is missing accessToken')
  }
  const expiresAtMs = normalizeExpiresAtMs({ response, nowMs })
  const refreshToken = response.refreshToken ?? previousState?.refreshToken
  const tokenType = response.tokenType ?? previousState?.tokenType
  const metadata = response.metadata ?? previousState?.metadata
  return {
    accessToken: response.accessToken,
    ...(refreshToken !== undefined ? { refreshToken } : {}),
    ...(tokenType !== undefined ? { tokenType } : {}),
    ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
    ...(metadata !== undefined ? { metadata } : {}),
  }
}

/**
 * Normalizes either a pre-built {@link AuthTokenState} or an {@link AuthTokenResponse} into {@link AuthTokenState}.
 */
export const normalizeTokenStateInput = (
  args: Readonly<{
    input?: AuthTokenState | AuthTokenResponse | null
    nowMs?: number
  }>
): AuthTokenState | undefined => {
  const { input, nowMs } = args
  if (!input) {
    return undefined
  }
  if ('expiresAtMs' in input && input.expiresAtMs !== undefined) {
    return {
      accessToken: input.accessToken,
      ...(input.refreshToken !== undefined
        ? { refreshToken: input.refreshToken }
        : {}),
      ...(input.tokenType !== undefined ? { tokenType: input.tokenType } : {}),
      expiresAtMs: input.expiresAtMs,
      ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
    }
  }
  return toAuthTokenState({
    response: input as AuthTokenResponse,
    nowMs,
  })
}

/**
 * Default parser for auth and refresh HTTP response payloads.
 * Supports common OAuth2 and custom JSON key conventions.
 */
export const defaultParseAuthResponse = (data: JsonObj): AuthTokenResponse => {
  if (!_isPlainRecord(data)) {
    throw new Error(
      'Authentication response payload must be a JSON object containing a token'
    )
  }
  const accessToken = _firstNonEmptyString(data, accessTokenKeys)
  if (!accessToken) {
    throw new Error('Authentication response did not include an access token')
  }
  const refreshToken = _firstNonEmptyString(data, refreshTokenKeys)
  const tokenType = _firstNonEmptyString(data, tokenTypeKeys)
  const expiresAt = _firstExpiryValue(data, expiresAtKeys)
  const expiresIn = _firstFiniteNumber(data, expiresInKeys)
  const expiresInMs = _firstFiniteNumber(data, expiresInMsKeys)

  const metadataEntries = Object.entries(data).filter(
    ([key]) => !reservedTokenKeys.has(key)
  )
  const metadata =
    metadataEntries.length > 0 ? Object.fromEntries(metadataEntries) : undefined

  return {
    accessToken,
    ...(refreshToken !== undefined ? { refreshToken } : {}),
    ...(tokenType !== undefined ? { tokenType } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(expiresIn !== undefined ? { expiresIn } : {}),
    ...(expiresInMs !== undefined ? { expiresInMs } : {}),
    ...(metadata !== undefined ? { metadata } : {}),
  }
}

export const defaultParseRefreshResponse = defaultParseAuthResponse

/**
 * Default Authorization header value formatter (`Bearer <token>` or `<tokenType> <token>`).
 */
export const defaultFormatAuthorizationHeader: FormatAuthorizationHeaderFn = (
  token,
  state
) => {
  const prefix = state.tokenType?.trim() || defaultTokenType
  return `${prefix} ${token}`
}

/**
 * Returns true if the token is missing or within `refreshBufferMs` of expiry.
 */
export const isTokenExpiringOrExpired = (
  args: Readonly<{
    state?: AuthTokenState
    refreshBufferMs?: number
    nowMs?: number
  }>
): boolean => {
  const { state } = args
  if (!state || !state.accessToken) {
    return true
  }
  if (state.expiresAtMs === undefined) {
    return false
  }
  const nowMs = args.nowMs ?? Date.now()
  const bufferMs = args.refreshBufferMs ?? defaultRefreshBufferMs
  return nowMs >= state.expiresAtMs - bufferMs
}

/**
 * Computes the delay in milliseconds until a background refresh timer should fire,
 * or `undefined` when the token has no known expiry.
 */
export const calculateBackgroundRefreshDelayMs = (
  args: Readonly<{
    expiresAtMs?: number
    refreshBufferMs?: number
    minDelayMs?: number
    nowMs?: number
  }>
): number | undefined => {
  if (args.expiresAtMs === undefined) {
    return undefined
  }
  const nowMs = args.nowMs ?? Date.now()
  const bufferMs = args.refreshBufferMs ?? defaultRefreshBufferMs
  const minDelayMs = args.minDelayMs ?? defaultMinBackgroundRefreshDelayMs
  const rawDelay = args.expiresAtMs - bufferMs - nowMs
  return Math.max(minDelayMs, rawDelay)
}

/**
 * Resolves a relative endpoint path against an optional base URL, or returns an absolute URL untouched.
 */
export const resolveEndpointUrl = (
  args: Readonly<{
    baseUrl?: string
    pathOrUrl: string
  }>
): string => {
  const trimmedPath = args.pathOrUrl.trim()
  if (absoluteUrlRegex.test(trimmedPath)) {
    return trimmedPath
  }
  if (!args.baseUrl) {
    return trimmedPath
  }
  const normalizedBase = args.baseUrl.endsWith('/')
    ? args.baseUrl.slice(0, -1)
    : args.baseUrl
  const normalizedPath = trimmedPath.startsWith('/')
    ? trimmedPath
    : `/${trimmedPath}`
  return `${normalizedBase}${normalizedPath}`
}

/**
 * Returns a new Axios request config with the formatted auth header attached without mutating the input config.
 */
export const attachAuthToRequestConfig = (
  args: Readonly<{
    requestConfig: InternalAxiosRequestConfig
    tokenState: AuthTokenState
    authorizationHeader?: string
    formatAuthorizationHeader?: FormatAuthorizationHeaderFn
    applyAuthToRequest?: ApplyAuthToRequestFn
  }>
): InternalAxiosRequestConfig => {
  const { requestConfig, tokenState, applyAuthToRequest } = args
  if (applyAuthToRequest) {
    return applyAuthToRequest(requestConfig, tokenState)
  }
  const headerName = args.authorizationHeader ?? defaultAuthorizationHeader
  const formatter =
    args.formatAuthorizationHeader ?? defaultFormatAuthorizationHeader
  const headerValue = formatter(tokenState.accessToken, tokenState)
  const existingHeaders = AxiosHeaders.from(requestConfig.headers).toJSON()
  const nextHeaders = AxiosHeaders.from({
    ...existingHeaders,
    [headerName]: headerValue,
  })
  return {
    ...requestConfig,
    headers: nextHeaders,
  }
}

/**
 * Strips query strings from URLs before logging so secrets never leak into logs.
 */
export const sanitizeUrlForLogging = (url?: string): string | undefined => {
  if (!url) {
    return undefined
  }
  const queryIndex = url.indexOf('?')
  return queryIndex >= 0 ? url.slice(0, queryIndex) : url
}

const _mergeOptionalObject = <T extends object>(
  base?: Readonly<T>,
  override?: Readonly<T>
): Readonly<T> | undefined => {
  if (!base && !override) {
    return undefined
  }
  return {
    ...(base ?? {}),
    ...(override ?? {}),
  } as Readonly<T>
}

const _mergeHttpOptions = (
  base?: HttpClientConfig['http'],
  override?: HttpClientConfig['http']
): HttpClientConfig['http'] => {
  const merged = _mergeOptionalObject(base, override)
  if (!merged) {
    return undefined
  }
  const headers = _mergeOptionalObject(base?.headers, override?.headers)
  const axiosConfig = _mergeOptionalObject(
    base?.axiosConfig,
    override?.axiosConfig
  )
  return {
    ...merged,
    ...(headers ? { headers } : {}),
    ...(axiosConfig ? { axiosConfig } : {}),
  }
}

const _mergeLoginConfig = (
  base?: HttpClientConfig['login'],
  override?: HttpClientConfig['login']
): HttpClientConfig['login'] => {
  const merged = _mergeOptionalObject(base, override)
  if (!merged) {
    return undefined
  }
  const headers = _mergeOptionalObject(base?.headers, override?.headers)
  const axiosConfig = _mergeOptionalObject(
    base?.axiosConfig,
    override?.axiosConfig
  )
  return {
    ...merged,
    ...(headers ? { headers } : {}),
    ...(axiosConfig ? { axiosConfig } : {}),
  }
}

const _mergeRefreshConfig = (
  base?: HttpClientConfig['refresh'],
  override?: HttpClientConfig['refresh']
): HttpClientConfig['refresh'] => {
  const merged = _mergeOptionalObject(base, override)
  if (!merged) {
    return undefined
  }
  const headers = _mergeOptionalObject(base?.headers, override?.headers)
  return {
    ...merged,
    ...(headers ? { headers } : {}),
  }
}

/**
 * Merges base client config with override options across all nested concerns without mutating either object.
 */
export const mergeHttpClientConfig = (
  args: Readonly<{
    baseConfig?: HttpClientConfig
    overrides?: Partial<HttpClientConfig>
  }>
): HttpClientConfig => {
  const base = args.baseConfig ?? {}
  const overrides = args.overrides ?? {}
  const http = _mergeHttpOptions(base.http, overrides.http)
  const login = _mergeLoginConfig(base.login, overrides.login)
  const authorization = _mergeOptionalObject(
    base.authorization,
    overrides.authorization
  )
  const refresh = _mergeRefreshConfig(base.refresh, overrides.refresh)

  return {
    ...base,
    ...overrides,
    ...(http ? { http } : {}),
    ...(login ? { login } : {}),
    ...(authorization ? { authorization } : {}),
    ...(refresh ? { refresh } : {}),
  }
}
