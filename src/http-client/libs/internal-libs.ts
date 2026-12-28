import type { AxiosRequestConfig } from 'axios'
import type { JsonObj } from 'functional-models'
import {
  ApiKeyPlacement,
  AuthMethodType,
  ClientCredentialsAuthMode,
  type ApiKeyAuthMethod,
  type AuthTokenState,
  type ClientCertificateAuthMethod,
  type ClientCredentialsAuthMethod,
  type HttpClientAuthCredentials,
  type HttpClientAuthMethod,
  type HttpClientConfig,
  type HttpClientHttpsAgent,
  type HttpMethod,
  type RefreshStrategy,
  type UsernamePasswordAuthMethod,
} from '../types.js'

const defaultUsernameField = 'username'
const defaultPasswordField = 'password'
const defaultApiKeyHeaderName = 'x-api-key'
const defaultApiKeyBodyField = 'apiKey'
const defaultClientCertIdField = 'client_id'
const formUrlEncodedContentType = 'application/x-www-form-urlencoded'

export type ConfigOverridesLogSummary = Readonly<{
  baseUrl?: string
  authBaseUrl?: string
  loginPath?: string
  refreshPath?: string
  refreshStrategy?: RefreshStrategy
  authMethodType?: AuthMethodType
}>

/**
 * Returns true when a credentials object has no runtime keys supplied (i.e. `{}`).
 */
export const isEmptyCredentials = (
  credentials: HttpClientAuthCredentials
): boolean => Object.keys(credentials).length === 0

/**
 * Encodes a UTF-8 string into Base64 in both browser and Node environments without static Node imports.
 */
export const encodeBase64 = (value: string): string => {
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
  if (runtimeBuffer) {
    return runtimeBuffer.from(value, 'utf8').toString('base64')
  }
  if (typeof globalThis.btoa === 'function') {
    return globalThis.btoa(value)
  }
  throw new Error('Base64 encoding is not available in this runtime')
}

const _buildBasicAuthHeaderValue = (id: string, secret: string): string =>
  `Basic ${encodeBase64(`${id}:${secret}`)}`

const _resolveUsernameAndPassword = (
  authMethod: UsernamePasswordAuthMethod,
  runtimeCredentials: HttpClientAuthCredentials
): Readonly<{
  username: string
  password: string
  extraRuntimeFields: Readonly<JsonObj>
}> => {
  const runtimeRecord = runtimeCredentials
  const usernameField = authMethod.usernameField ?? defaultUsernameField
  const passwordField = authMethod.passwordField ?? defaultPasswordField

  const runtimeUsername =
    typeof runtimeRecord[usernameField] === 'string'
      ? (runtimeRecord[usernameField] as string)
      : typeof runtimeRecord.username === 'string'
        ? runtimeRecord.username
        : typeof runtimeRecord.identifier === 'string'
          ? runtimeRecord.identifier
          : undefined

  const runtimePassword =
    typeof runtimeRecord[passwordField] === 'string'
      ? (runtimeRecord[passwordField] as string)
      : typeof runtimeRecord.password === 'string'
        ? runtimeRecord.password
        : undefined

  const username = runtimeUsername ?? authMethod.username
  const password = runtimePassword ?? authMethod.password

  if (!username || !password) {
    throw new Error(
      'Username and password are required for username_password authentication'
    )
  }

  const excludedKeys = new Set([
    usernameField,
    passwordField,
    'username',
    'identifier',
    'password',
  ])
  const extraRuntimeFields = Object.fromEntries(
    Object.entries(runtimeRecord).filter(([key]) => !excludedKeys.has(key))
  ) as JsonObj

  return {
    username,
    password,
    extraRuntimeFields,
  }
}

/**
 * Pure request builder for {@link AuthMethodType.UsernamePassword}.
 */
export const buildUsernamePasswordRequestConfig = (
  args: Readonly<{
    authMethod: UsernamePasswordAuthMethod
    loginUrl: string
    loginMethod: HttpMethod
    runtimeCredentials?: HttpClientAuthCredentials
  }>
): AxiosRequestConfig => {
  const { authMethod, loginUrl, loginMethod, runtimeCredentials = {} } = args
  const { username, password, extraRuntimeFields } =
    _resolveUsernameAndPassword(authMethod, runtimeCredentials)
  const usernameField = authMethod.usernameField ?? defaultUsernameField
  const passwordField = authMethod.passwordField ?? defaultPasswordField

  if (authMethod.sendAsBasicAuthHeader) {
    const mergedBody = {
      ...(authMethod.extraBody ?? {}),
      ...extraRuntimeFields,
    }
    return {
      method: loginMethod,
      url: loginUrl,
      headers: {
        ...(authMethod.headers ?? {}),
        Authorization: _buildBasicAuthHeaderValue(username, password),
      },
      ...(Object.keys(mergedBody).length > 0 ? { data: mergedBody } : {}),
    }
  }

  return {
    method: loginMethod,
    url: loginUrl,
    ...(authMethod.headers ? { headers: { ...authMethod.headers } } : {}),
    data: {
      ...(authMethod.extraBody ?? {}),
      ...extraRuntimeFields,
      [usernameField]: username,
      [passwordField]: password,
    },
  }
}

/**
 * Pure request builder for {@link AuthMethodType.ClientCredentials}.
 */
export const buildClientCredentialsRequestConfig = (
  args: Readonly<{
    authMethod: ClientCredentialsAuthMethod
    loginUrl: string
    loginMethod: HttpMethod
  }>
): AxiosRequestConfig => {
  const { authMethod, loginUrl, loginMethod } = args
  const mode = authMethod.clientAuth ?? ClientCredentialsAuthMode.Basic
  const scopeValue =
    authMethod.scopes && authMethod.scopes.length > 0
      ? authMethod.scopes.join(' ')
      : undefined

  const formEntries: Readonly<Record<string, string>> = {
    grant_type: 'client_credentials',
    ...(scopeValue ? { scope: scopeValue } : {}),
    ...(mode === ClientCredentialsAuthMode.Post
      ? {
          client_id: authMethod.clientId,
          client_secret: authMethod.clientSecret,
        }
      : {}),
    ...(authMethod.extraParams ?? {}),
  }

  const headers: Readonly<Record<string, string>> = {
    'Content-Type': formUrlEncodedContentType,
    ...(authMethod.headers ?? {}),
    ...(mode === ClientCredentialsAuthMode.Basic
      ? {
          Authorization: _buildBasicAuthHeaderValue(
            authMethod.clientId,
            authMethod.clientSecret
          ),
        }
      : {}),
  }

  return {
    method: loginMethod,
    url: loginUrl,
    headers,
    data: new URLSearchParams(formEntries),
  }
}

/**
 * Pure request builder for {@link AuthMethodType.ClientCertificate}.
 */
export const buildClientCertificateRequestConfig = (
  args: Readonly<{
    authMethod: ClientCertificateAuthMethod
    loginUrl: string
    loginMethod: HttpMethod
    runtimeCredentials?: HttpClientAuthCredentials
  }>
): AxiosRequestConfig => {
  const { authMethod, loginUrl, loginMethod, runtimeCredentials = {} } = args
  const clientIdField = authMethod.clientIdField ?? defaultClientCertIdField
  const bodyObj: JsonObj = {
    ...(authMethod.clientId ? { [clientIdField]: authMethod.clientId } : {}),
    ...(authMethod.body ?? {}),
    ...runtimeCredentials,
  }
  const hasBody = Object.keys(bodyObj).length > 0

  const data =
    hasBody && authMethod.sendAsFormUrlEncoded
      ? new URLSearchParams(
          Object.entries(bodyObj).map(([k, v]) => [k, String(v)])
        )
      : hasBody
        ? bodyObj
        : undefined

  const headers: Readonly<Record<string, string>> = {
    ...(hasBody && authMethod.sendAsFormUrlEncoded
      ? { 'Content-Type': formUrlEncodedContentType }
      : {}),
    ...(authMethod.headers ?? {}),
  }

  return {
    method: loginMethod,
    url: loginUrl,
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(data !== undefined ? { data } : {}),
    ...(authMethod.httpsAgent !== undefined
      ? { httpsAgent: authMethod.httpsAgent }
      : {}),
  }
}

/**
 * Pure request builder for {@link AuthMethodType.ApiKey} (when exchanging an API key for a token).
 */
export const buildApiKeyRequestConfig = (
  args: Readonly<{
    authMethod: ApiKeyAuthMethod
    loginUrl: string
    loginMethod: HttpMethod
  }>
): AxiosRequestConfig => {
  const { authMethod, loginUrl, loginMethod } = args
  const placement = authMethod.placement ?? ApiKeyPlacement.Header

  if (placement === ApiKeyPlacement.Body) {
    const bodyField = authMethod.bodyField ?? defaultApiKeyBodyField
    return {
      method: loginMethod,
      url: loginUrl,
      ...(authMethod.headers ? { headers: { ...authMethod.headers } } : {}),
      data: {
        ...(authMethod.extraBody ?? {}),
        [bodyField]: authMethod.apiKey,
      },
    }
  }

  const headerName = authMethod.headerName ?? defaultApiKeyHeaderName
  const headerValue = authMethod.headerFormatter
    ? authMethod.headerFormatter(authMethod.apiKey)
    : authMethod.apiKey

  return {
    method: loginMethod,
    url: loginUrl,
    headers: {
      ...(authMethod.headers ?? {}),
      [headerName]: headerValue,
    },
    ...(authMethod.extraBody ? { data: { ...authMethod.extraBody } } : {}),
  }
}

const _applyExtraHeaders = (
  requestConfig: AxiosRequestConfig,
  extraHeaders?: Readonly<Record<string, string>>
): AxiosRequestConfig => {
  if (!extraHeaders || Object.keys(extraHeaders).length === 0) {
    return requestConfig
  }
  return {
    ...requestConfig,
    headers: {
      ...(requestConfig.headers ?? {}),
      ...extraHeaders,
    },
  }
}

/**
 * Dispatches to the appropriate pure Axios request builder for built-in {@link AuthMethodType}s.
 * When `authMethod` is omitted, sends `runtimeCredentials` as the request body to `loginUrl`.
 */
export const buildAuthRequestConfig = (
  args: Readonly<{
    authMethod?: HttpClientAuthMethod
    loginUrl: string
    loginMethod: HttpMethod
    loginHeaders?: Readonly<Record<string, string>>
    runtimeCredentials?: HttpClientAuthCredentials
  }>
): AxiosRequestConfig => {
  const {
    authMethod,
    loginUrl,
    loginMethod,
    loginHeaders,
    runtimeCredentials = {},
  } = args

  if (!authMethod) {
    if (isEmptyCredentials(runtimeCredentials)) {
      throw new Error(
        'Cannot authenticate without a configured authMethod or runtime credentials'
      )
    }
    return _applyExtraHeaders(
      {
        method: loginMethod,
        url: loginUrl,
        data: runtimeCredentials,
      },
      loginHeaders
    )
  }

  const built = _buildAuthRequestByMethod({
    authMethod,
    loginUrl,
    loginMethod,
    runtimeCredentials,
  })
  return _applyExtraHeaders(built, loginHeaders)
}

const _buildAuthRequestByMethod = (
  args: Readonly<{
    authMethod: HttpClientAuthMethod
    loginUrl: string
    loginMethod: HttpMethod
    runtimeCredentials?: HttpClientAuthCredentials
  }>
): AxiosRequestConfig => {
  const { authMethod, loginUrl, loginMethod, runtimeCredentials } = args
  switch (authMethod.type) {
    case AuthMethodType.UsernamePassword:
      return buildUsernamePasswordRequestConfig({
        authMethod,
        loginUrl,
        loginMethod,
        runtimeCredentials,
      })
    case AuthMethodType.ClientCredentials:
      return buildClientCredentialsRequestConfig({
        authMethod,
        loginUrl,
        loginMethod,
      })
    case AuthMethodType.ClientCertificate:
      return buildClientCertificateRequestConfig({
        authMethod,
        loginUrl,
        loginMethod,
        runtimeCredentials,
      })
    case AuthMethodType.ApiKey:
      return buildApiKeyRequestConfig({
        authMethod,
        loginUrl,
        loginMethod,
      })
    case AuthMethodType.Custom:
      throw new Error(
        'Custom authMethod must be executed via its authenticate callback'
      )
    default:
      throw new Error('Unsupported authentication method')
  }
}

/**
 * Pure request builder for token refresh requests.
 */
export const buildRefreshRequestConfig = (
  args: Readonly<{
    config: HttpClientConfig
    state: AuthTokenState
    refreshUrl: string
    refreshMethod: HttpMethod
    refreshTokenField: string
  }>
): AxiosRequestConfig => {
  const { config, state, refreshUrl, refreshMethod, refreshTokenField } = args
  if (config.refresh?.buildRequest) {
    return _applyExtraHeaders(
      config.refresh.buildRequest({
        state,
        refreshUrl,
        refreshMethod,
        refreshTokenField,
      }),
      config.refresh.headers
    )
  }
  if (!state.refreshToken) {
    throw new Error('No refresh token available to perform token refresh')
  }
  return _applyExtraHeaders(
    {
      method: refreshMethod,
      url: refreshUrl,
      data: {
        [refreshTokenField]: state.refreshToken,
      },
    },
    config.refresh?.headers
  )
}

/**
 * Determines whether the client configuration has enough information to authenticate automatically without runtime credentials.
 */
export const canAutoAuthenticate = (config: HttpClientConfig): boolean => {
  const authMethod = config.login?.method
  if (!authMethod) {
    return false
  }
  switch (authMethod.type) {
    case AuthMethodType.UsernamePassword:
      return Boolean(authMethod.username && authMethod.password)
    case AuthMethodType.ClientCredentials:
      return Boolean(authMethod.clientId && authMethod.clientSecret)
    case AuthMethodType.ClientCertificate:
    case AuthMethodType.ApiKey:
    case AuthMethodType.Custom:
      return true
    default:
      return false
  }
}

/**
 * Determines whether the client can perform a token refresh for the given state.
 */
export const canRefreshTokenState = (
  args: Readonly<{
    config: HttpClientConfig
    state?: AuthTokenState
  }>
): boolean => {
  const { config, state } = args
  if (!state) {
    return false
  }
  if (
    config.login?.method?.type === AuthMethodType.Custom &&
    Boolean(config.login.method.refresh)
  ) {
    return true
  }
  if (config.refresh?.buildRequest) {
    return true
  }
  const hasRefreshEndpoint =
    config.refresh?.path === undefined || config.refresh.path.trim().length > 0
  return Boolean(state.refreshToken) && hasRefreshEndpoint
}

/**
 * Extracts the mTLS `httpsAgent` to share with the main API client when `ClientCertificate` is configured.
 */
export const resolveSharedHttpsAgent = (
  config: HttpClientConfig
): HttpClientHttpsAgent | undefined => {
  const authMethod = config.login?.method
  if (authMethod?.type !== AuthMethodType.ClientCertificate) {
    return undefined
  }
  const useForApi = authMethod.useCertForApiRequests ?? true
  return useForApi ? authMethod.httpsAgent : undefined
}

/**
 * Produces a secret-free summary of `createClient` config safe for cross-layer wrap logs.
 */
export const summarizeConfigForLog = (
  clientConfig?: HttpClientConfig
): ConfigOverridesLogSummary | undefined => {
  if (!clientConfig) {
    return undefined
  }
  return {
    baseUrl: clientConfig.baseUrl,
    authBaseUrl: clientConfig.login?.baseUrl,
    loginPath: clientConfig.login?.path,
    refreshPath: clientConfig.refresh?.path,
    refreshStrategy: clientConfig.refresh?.strategy,
    authMethodType: clientConfig.login?.method?.type,
  }
}
