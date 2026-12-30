import attempt from 'lodash/attempt.js'
import isError from 'lodash/isError.js'
import { JsonAble, JsonObj } from 'functional-models'
import { z } from 'zod'
import {
  ApiAuthenticationConfig,
  ApiAuthenticationOAuthConfig,
  AuthClientConfig,
  AuthClientCredentials,
  AuthConfig,
  AuthNamespace,
  OAuthClientCredentialsConfig,
} from '../types.js'
import { DefaultLoginRequestSchema, User } from '../core/types.js'
import {
  getJwtExpiryMs,
  resolveEndpointUrl,
} from '../http-client/libs/index.js'
import {
  AuthMethodType,
  RefreshStrategy,
  type AuthTokenResponse,
  type AuthTokenState,
  type HttpClientConfig,
} from '../http-client/types.js'
import {
  ClientAuthResult,
  ClientAuthState,
  ClientLoginProps,
  ClientLoginResult,
  ClientRefreshResult,
} from './types.js'

export const defaultLoginPath = '/login'
export const defaultRefreshPath = '/token/refresh'
export const defaultAuthHeader = 'Authorization'
export const defaultAuthFormatter = (key: string) => `Bearer ${key}`
export const defaultTokenRefreshBufferMs = 60_000
export const base64BlockSize = 4
export const jwtSecondsToMilliseconds = 1000
export const oauth2DefaultExpirySeconds = 3600
export const oauth2LoginApproach = 'oauth2'
export const defaultOAuthUserFirstName = 'OAuth'
export const defaultOAuthUserLastName = 'Client'

export type BuildUrlProps = Readonly<{
  baseUrl: string
  path: string
}>

export type ClientCredentialsArgs = Readonly<{
  tokenEndpoint?: string
  clientId?: string
  clientSecret?: string
  scopes: readonly string[]
}>

export type ResolvedClientCredentialsArgs = Readonly<{
  tokenEndpoint: string
  clientId: string
  clientSecret: string
  scopes: readonly string[]
}>

export type ResolvedClientServiceSettings = Readonly<{
  clientConfig: AuthClientConfig
  authConfig?: ApiAuthenticationConfig
  oauthConfig?: ApiAuthenticationOAuthConfig
  oauthClientCredentials?: OAuthClientCredentialsConfig
  baseUrl: string
  headers?: Readonly<Record<string, string>>
  tokenRefreshBufferMs: number
  loginRequestSchema: z.ZodType<JsonObj>
  loginPath: string
  refreshPath: string
}>

export type ClientAuthHeaderOverrides = Readonly<{
  header?: string
  formatter?: (key: string) => string
}>

const _firstDefined = <T>(values: readonly (T | undefined)[]): T | undefined =>
  values.find((value): value is T => value !== undefined && value !== '')

export const resolveClientConfig = (config?: AuthConfig): AuthClientConfig => {
  const clientConfig = config?.[AuthNamespace.Client]
  if (!clientConfig) {
    throw new Error(
      `Missing required ${AuthNamespace.Client} configuration for auth/client`
    )
  }
  return clientConfig
}

export const resolveOAuthConfig = (
  clientConfig: AuthClientConfig,
  authConfig?: ApiAuthenticationConfig
): ApiAuthenticationOAuthConfig | undefined =>
  _firstDefined([clientConfig.credentials?.oauth, authConfig?.oauth])

export const resolveTokenRefreshBufferMs = (
  clientConfig: AuthClientConfig
): number =>
  _firstDefined([
    clientConfig.refreshBufferMs,
    defaultTokenRefreshBufferMs,
  ]) as number

export const resolveLoginRequestSchema = (
  authConfig?: ApiAuthenticationConfig
): z.ZodType<JsonObj> =>
  _firstDefined([
    authConfig?.loginPropsSchema,
    DefaultLoginRequestSchema,
  ]) as z.ZodType<JsonObj>

export const resolveLoginPath = (
  clientConfig: AuthClientConfig,
  authConfig?: ApiAuthenticationConfig
): string =>
  _firstDefined([
    clientConfig.loginPath,
    authConfig?.loginPath,
    defaultLoginPath,
  ]) as string

export const resolveRefreshPath = (
  clientConfig: AuthClientConfig,
  authConfig?: ApiAuthenticationConfig
): string =>
  _firstDefined([
    clientConfig.refreshPath,
    authConfig?.refreshPath,
    defaultRefreshPath,
  ]) as string

export const resolveClientServiceSettingsFromConfig = (
  clientConfig: AuthClientConfig,
  authConfig?: ApiAuthenticationConfig
): ResolvedClientServiceSettings => {
  const oauthConfig = resolveOAuthConfig(clientConfig, authConfig)
  return {
    clientConfig,
    authConfig,
    oauthConfig,
    oauthClientCredentials: oauthConfig?.clientCredentials,
    baseUrl: clientConfig.baseUrl,
    headers: clientConfig.headers,
    tokenRefreshBufferMs: resolveTokenRefreshBufferMs(clientConfig),
    loginRequestSchema: resolveLoginRequestSchema(authConfig),
    loginPath: resolveLoginPath(clientConfig, authConfig),
    refreshPath: resolveRefreshPath(clientConfig, authConfig),
  }
}

export const resolveClientServiceSettings = (
  config?: AuthConfig
): ResolvedClientServiceSettings => {
  const clientConfig = resolveClientConfig(config)
  const authConfig = config?.[AuthNamespace.Api]?.authentication
  return resolveClientServiceSettingsFromConfig(clientConfig, authConfig)
}

export const resolveRefreshTokenValue = (
  props?: { refreshToken?: string },
  state?: Readonly<{ refreshToken?: string }>
): string => {
  const refreshToken = _firstDefined([props?.refreshToken, state?.refreshToken])
  if (!refreshToken) {
    throw new Error(
      'No refresh token available. Call login first or pass refreshToken.'
    )
  }
  return refreshToken
}

export const resolveOAuthFallbackExpiresAtMs = (
  expiresIn?: number | string
): number => {
  const expiresInSeconds =
    typeof expiresIn === 'number' ? expiresIn : oauth2DefaultExpirySeconds
  return Date.now() + expiresInSeconds * jwtSecondsToMilliseconds
}

export const buildUrl = (props: BuildUrlProps) =>
  resolveEndpointUrl({
    baseUrl: props.baseUrl,
    pathOrUrl: props.path,
  })

export const resolveUrl = (
  baseUrl: string | undefined,
  path: string,
  hasHttpClient: boolean
) => {
  if (baseUrl) {
    return buildUrl({
      baseUrl,
      path,
    })
  }
  if (!hasHttpClient) {
    throw new Error(
      'Auth client requires auth client baseUrl config (or a custom httpClient).'
    )
  }
  return path
}

export const decodeBase64Url = (value: string): string | undefined => {
  const normalized = value.replace(/-/gu, '+').replace(/_/gu, '/')
  const padded =
    normalized +
    '='.repeat(
      (base64BlockSize -
        (normalized.length % base64BlockSize || base64BlockSize)) %
        base64BlockSize
    )
  if (typeof globalThis.atob === 'function') {
    return globalThis.atob(padded)
  }
  const runtimeBuffer = (
    globalThis as {
      Buffer?: {
        from: (
          input: string,
          encoding: string
        ) => {
          toString: (encoding: string) => string
        }
      }
    }
  ).Buffer
  return runtimeBuffer
    ? runtimeBuffer.from(padded, 'base64').toString('utf8')
    : undefined
}

export const parseJwtPayload = (token: string): JsonObj | undefined => {
  if (!token) {
    return undefined
  }
  const payloadSegment = token.split('.')[1]
  if (!payloadSegment) {
    return undefined
  }
  const decodedPayload = decodeBase64Url(payloadSegment)
  if (!decodedPayload) {
    return undefined
  }
  const parsedPayload = attempt(
    () => JSON.parse(decodedPayload) as Record<string, JsonAble>
  )
  if (
    isError(parsedPayload) ||
    !parsedPayload ||
    typeof parsedPayload !== 'object'
  ) {
    return undefined
  }
  return parsedPayload
}

export const getTokenExpiryMs = getJwtExpiryMs

export const resolveTokenExpiryMs = (
  token: string,
  fallbackExpiresAtMs?: number
): number | undefined =>
  _firstDefined([getTokenExpiryMs(token), fallbackExpiresAtMs])

export const claimString = (
  payload: JsonObj | undefined,
  keys: readonly string[],
  fallback: string
): string => {
  const foundKey = keys.find(key => {
    const val = payload?.[key]
    return typeof val === 'string' && val.trim().length > 0
  })
  return foundKey ? (payload?.[foundKey] as string).trim() : fallback
}

export const buildUserFromOAuthToken = (
  token: string,
  clientId: string
): User => {
  const payload = parseJwtPayload(token)
  const subject = claimString(payload, ['sub', 'client_id'], clientId)
  const email = claimString(
    payload,
    ['email'],
    `${subject}@oauth-passthrough.local`
  )
  const firstName = claimString(
    payload,
    ['given_name', 'firstName'],
    defaultOAuthUserFirstName
  )
  const lastName = claimString(
    payload,
    ['family_name', 'lastName'],
    defaultOAuthUserLastName
  )
  const username = claimString(payload, ['preferred_username', 'username'], '')
  return {
    id: subject,
    email,
    ...(username ? { username } : {}),
    firstName,
    lastName,
    enabled: true,
    npeOrganization: true,
  }
}

export const isExpiredOrNearExpiry = (
  expiresAtMs: number | undefined,
  refreshBufferMs: number
): boolean => {
  if (!expiresAtMs) {
    return false
  }
  return Date.now() >= expiresAtMs - refreshBufferMs
}

export const shouldRefreshAuthState = (
  state: ClientAuthState | undefined,
  refreshBufferMs: number
): boolean => {
  if (!state) {
    return false
  }
  return (
    !state.token ||
    isExpiredOrNearExpiry(state.tokenExpiresAtMs, refreshBufferMs)
  )
}

export const isEmptyLoginProps = (
  props?: ClientLoginProps | JsonObj
): boolean => {
  if (!props) {
    return true
  }
  const record = props as Record<string, JsonAble | undefined>
  return Object.keys(record).filter(k => record[k] !== undefined).length === 0
}

export const extractDirectLoginCredentials = (
  credentials?: AuthClientCredentials
): JsonObj => {
  if (!credentials) {
    return {}
  }
  return {
    ...(credentials.basicAuth ? { basicAuth: credentials.basicAuth } : {}),
    ...(credentials.apiKeyAuth ? { apiKeyAuth: credentials.apiKeyAuth } : {}),
    ...(credentials.oidcAuth ? { oidcAuth: credentials.oidcAuth } : {}),
    ...(credentials.sharedSecretAuth
      ? { sharedSecretAuth: credentials.sharedSecretAuth }
      : {}),
  }
}

export const hasConfiguredCredentials = (
  credentials?: AuthClientCredentials,
  oauthClientCredentials?: OAuthClientCredentialsConfig
): boolean => {
  const directCreds = extractDirectLoginCredentials(credentials)
  if (Object.keys(directCreds).length > 0) {
    return true
  }
  return Boolean(oauthClientCredentials?.enabled)
}

export const validateClientCredentialsArgs = (
  args: ClientCredentialsArgs
): ResolvedClientCredentialsArgs => {
  if (!args.tokenEndpoint) {
    throw new Error(
      'oauth.clientCredentials.tokenEndpoint is required (or oauth.tokenEndpoint)'
    )
  }
  if (!args.clientId) {
    throw new Error(
      'oauth.clientCredentials.clientId is required (or oauth.clientId)'
    )
  }
  if (!args.clientSecret) {
    throw new Error(
      'oauth.clientCredentials.clientSecret is required (or oauth.clientSecret)'
    )
  }
  if (!args.scopes.length) {
    throw new Error(
      'oauth.clientCredentials.scopes is required (or oauth.scopes)'
    )
  }
  return {
    tokenEndpoint: args.tokenEndpoint,
    clientId: args.clientId,
    clientSecret: args.clientSecret,
    scopes: args.scopes,
  }
}

export const resolveOAuthClientCredentialsArgs = (
  oauthConfig?: ApiAuthenticationOAuthConfig
): ResolvedClientCredentialsArgs &
  Readonly<{ extraParams?: Readonly<Record<string, string>> }> => {
  const oauthClientCredentials = oauthConfig?.clientCredentials
  if (!oauthClientCredentials || !oauthClientCredentials.enabled) {
    throw new Error('OAuth2 client credentials are not enabled')
  }
  const tokenEndpoint = _firstDefined([
    oauthClientCredentials.tokenEndpoint,
    oauthConfig?.tokenEndpoint,
  ])
  const clientId = _firstDefined([
    oauthClientCredentials.clientId,
    oauthConfig?.clientId,
  ])
  const clientSecret = _firstDefined([
    oauthClientCredentials.clientSecret,
    oauthConfig?.clientSecret,
  ])
  const scopes =
    _firstDefined([oauthClientCredentials.scopes, oauthConfig?.scopes]) ??
    ([] as const)
  const resolved = validateClientCredentialsArgs({
    tokenEndpoint,
    clientId,
    clientSecret,
    scopes,
  })
  return {
    ...resolved,
    extraParams: oauthClientCredentials.extraParams,
  }
}

export const buildOAuthFormBody = (
  resolved: ResolvedClientCredentialsArgs &
    Readonly<{ extraParams?: Readonly<Record<string, string>> }>
): URLSearchParams =>
  new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: resolved.clientId,
    client_secret: resolved.clientSecret,
    scope: resolved.scopes.join(' '),
    ...(resolved.extraParams ?? {}),
  })

export const buildAuthStateFromLogin = (
  result: ClientLoginResult,
  previousState?: ClientAuthState,
  fallbackExpiresAtMs?: number
): ClientAuthState | undefined => {
  if (!result.token) {
    return undefined
  }
  return {
    token: result.token,
    refreshToken: result.refreshToken,
    user: result.user,
    loginApproach: result.loginApproach,
    tokenExpiresAtMs: resolveTokenExpiryMs(result.token, fallbackExpiresAtMs),
    header: previousState?.header,
    formatter: previousState?.formatter,
  }
}

export const buildAuthStateFromRefresh = (
  result: ClientRefreshResult,
  previousState?: ClientAuthState
): ClientAuthState | undefined => {
  if (!result.token) {
    return undefined
  }
  return {
    token: result.token,
    refreshToken: result.refreshToken,
    user: result.user,
    loginApproach: previousState?.loginApproach,
    tokenExpiresAtMs: getTokenExpiryMs(result.token),
    header: previousState?.header,
    formatter: previousState?.formatter,
  }
}

export const buildAuthStateFromManualState = (
  state?: ClientAuthState | null
): ClientAuthState | undefined => {
  if (!state) {
    return undefined
  }
  return {
    ...state,
    tokenExpiresAtMs: resolveTokenExpiryMs(state.token, state.tokenExpiresAtMs),
  }
}

export const authResultFromState = (
  state?: ClientAuthState
): ClientAuthResult | undefined => {
  const stateToken = state?.token
  if (!stateToken) {
    return undefined
  }
  return {
    key: stateToken,
    header: _firstDefined([state?.header, defaultAuthHeader]) as string,
    formatter: _firstDefined([state?.formatter, defaultAuthFormatter]) as (
      key: string
    ) => string,
  }
}

/**
 * Converts an `http-client` {@link AuthTokenState} (plus optional header/formatter overrides)
 * into a NIL {@link ClientAuthState}.
 */
export const authTokenStateToClientAuthState = (
  tokenState: AuthTokenState | undefined,
  headerOverrides?: ClientAuthHeaderOverrides
): ClientAuthState | undefined => {
  if (!tokenState || !tokenState.accessToken) {
    return undefined
  }
  const metadata = tokenState.metadata
  const user = metadata?.user as User | undefined
  const loginApproach =
    typeof metadata?.loginApproach === 'string'
      ? metadata.loginApproach
      : undefined
  return {
    token: tokenState.accessToken,
    ...(tokenState.refreshToken !== undefined
      ? { refreshToken: tokenState.refreshToken }
      : {}),
    ...(user !== undefined ? { user } : {}),
    ...(loginApproach !== undefined ? { loginApproach } : {}),
    ...(tokenState.expiresAtMs !== undefined
      ? { tokenExpiresAtMs: tokenState.expiresAtMs }
      : {}),
    ...(headerOverrides?.header !== undefined
      ? { header: headerOverrides.header }
      : {}),
    ...(headerOverrides?.formatter !== undefined
      ? { formatter: headerOverrides.formatter }
      : {}),
  }
}

/**
 * Converts a manual {@link ClientAuthState} into an {@link AuthTokenState} for `http-client`.
 */
export const clientAuthStateToAuthTokenState = (
  clientState: ClientAuthState
): AuthTokenState => {
  const normalized = buildAuthStateFromManualState(clientState) as
    | ClientAuthState
    | undefined
  const metadata: JsonObj = {
    ...(clientState.user
      ? { user: clientState.user as unknown as JsonObj }
      : {}),
    ...(clientState.loginApproach
      ? { loginApproach: clientState.loginApproach }
      : {}),
  }
  return {
    accessToken: clientState.token,
    ...(clientState.refreshToken !== undefined
      ? { refreshToken: clientState.refreshToken }
      : {}),
    ...(normalized?.tokenExpiresAtMs !== undefined
      ? { expiresAtMs: normalized.tokenExpiresAtMs }
      : {}),
    ...(Object.keys(metadata).length > 0 ? { metadata } : {}),
  }
}

/**
 * Extracts a NIL {@link ClientLoginResult} from an `http-client` {@link AuthTokenState}.
 */
export const authTokenStateToClientLoginResult = (
  tokenState: AuthTokenState
): ClientLoginResult => {
  const metadata = tokenState.metadata
  return {
    user: metadata?.user as User,
    token: tokenState.accessToken,
    ...(tokenState.refreshToken !== undefined
      ? { refreshToken: tokenState.refreshToken }
      : {}),
    loginApproach: String(metadata?.loginApproach ?? ''),
  }
}

/**
 * Extracts a NIL {@link ClientRefreshResult} from an `http-client` {@link AuthTokenState}.
 */
export const authTokenStateToClientRefreshResult = (
  tokenState: AuthTokenState
): ClientRefreshResult => ({
  user: tokenState.metadata?.user as User,
  token: tokenState.accessToken,
  refreshToken: tokenState.refreshToken ?? '',
})

/**
 * Builds the underlying `@node-in-layers/auth/http-client` {@link HttpClientConfig}
 * powering a NIL `@node-in-layers/auth/client` instance.
 */
export const buildHttpClientConfigForAuthClient = (
  args: Readonly<{
    settings: ResolvedClientServiceSettings
    consumePendingRefreshToken: () => string | undefined
  }>
): HttpClientConfig => {
  const { settings, consumePendingRefreshToken } = args
  const {
    clientConfig,
    oauthConfig,
    oauthClientCredentials,
    baseUrl,
    headers,
    tokenRefreshBufferMs,
    loginRequestSchema,
    loginPath,
    refreshPath,
  } = settings

  return {
    baseUrl,
    ...(headers ? { http: { headers } } : {}),
    login: {
      ...(headers ? { axiosConfig: { headers } } : {}),
      path: loginPath,
      autoAuthenticateOnRequest: hasConfiguredCredentials(
        clientConfig.credentials,
        oauthClientCredentials
      ),
      method: {
        type: AuthMethodType.Custom,
        authenticate: async ({
          authHttpClient,
          credentials,
        }): Promise<AuthTokenResponse> => {
          const effectiveProps = isEmptyLoginProps(credentials)
            ? extractDirectLoginCredentials(clientConfig.credentials)
            : credentials

          if (isEmptyLoginProps(effectiveProps)) {
            if (oauthClientCredentials?.enabled) {
              const resolved = resolveOAuthClientCredentialsArgs(oauthConfig)
              const response = await authHttpClient.post<{
                access_token?: string
                expires_in?: number
              }>(resolved.tokenEndpoint, buildOAuthFormBody(resolved), {
                headers: {
                  'Content-Type': 'application/x-www-form-urlencoded',
                },
              })
              const token = response.data?.access_token
              if (!token) {
                throw new Error(
                  'OAuth2 client credentials returned no access_token'
                )
              }
              const fallbackExpiresAtMs = resolveOAuthFallbackExpiresAtMs(
                response.data?.expires_in
              )
              const expiresAtMs = resolveTokenExpiryMs(
                token,
                fallbackExpiresAtMs
              )
              const user = buildUserFromOAuthToken(token, resolved.clientId)
              return {
                accessToken: token,
                /* c8 ignore next 3 -- defensive guard: resolveOAuthFallbackExpiresAtMs always returns a number */
                ...(expiresAtMs !== undefined
                  ? { expiresAt: expiresAtMs }
                  : {}),
                metadata: {
                  user: user as unknown as JsonObj,
                  loginApproach: oauth2LoginApproach,
                },
              }
            }
            throw new Error('Invalid login request shape for auth client login')
          }

          const parsed = loginRequestSchema.safeParse(effectiveProps)
          if (!parsed.success) {
            throw new Error('Invalid login request shape for auth client login')
          }

          const loginUrl = resolveUrl(baseUrl, loginPath, true)
          const response = await authHttpClient.post<ClientLoginResult>(
            loginUrl,
            effectiveProps
          )
          const result = response.data
          return {
            accessToken: result.token,
            ...(result.refreshToken !== undefined
              ? { refreshToken: result.refreshToken }
              : {}),
            metadata: {
              user: result.user as unknown as JsonObj,
              loginApproach: result.loginApproach,
            },
          }
        },
        refresh: async ({
          authHttpClient,
          state,
        }): Promise<AuthTokenResponse> => {
          const explicitRefreshToken = consumePendingRefreshToken()
          const refreshToken = resolveRefreshTokenValue(
            explicitRefreshToken ? { refreshToken: explicitRefreshToken } : {},
            state
          )
          const refreshUrl = resolveUrl(baseUrl, refreshPath, true)
          const response = await authHttpClient.post<ClientRefreshResult>(
            refreshUrl,
            { refreshToken }
          )
          const result = response.data
          return {
            accessToken: result.token,
            refreshToken: result.refreshToken,
            metadata: {
              ...(state.metadata ?? {}),
              user: result.user as unknown as JsonObj,
            },
          }
        },
      },
    },
    refresh: {
      path: refreshPath,
      strategy: RefreshStrategy.OnRequest,
      bufferMs: tokenRefreshBufferMs,
      reauthenticateWhenNoRefreshToken: hasConfiguredCredentials(
        clientConfig.credentials,
        oauthClientCredentials
      ),
    },
  }
}

export const summarizeClientLoginResultForLog = (
  result: ClientLoginResult
) => ({
  userId: result.user?.id,
  loginApproach: result.loginApproach,
  hasRefreshToken: Boolean(result.refreshToken),
})

export const summarizeClientRefreshResultForLog = (
  result: ClientRefreshResult
) => ({
  userId: result.user?.id,
  hasRefreshToken: Boolean(result.refreshToken),
})

export const summarizeClientAuthResultForLog = (
  result: ClientAuthResult | undefined
) =>
  result
    ? {
        header: result.header,
        hasKey: Boolean(result.key),
      }
    : undefined

export const summarizeClientAuthStateForLog = (
  authState: ClientAuthState | null | undefined
) =>
  authState
    ? {
        userId: authState.user?.id,
        loginApproach: authState.loginApproach,
        tokenExpiresAtMs: authState.tokenExpiresAtMs,
        hasRefreshToken: Boolean(authState.refreshToken),
      }
    : undefined

export const summarizeAuthClientConfigForLog = (
  clientConfig: AuthClientConfig
) => ({
  baseUrl: clientConfig.baseUrl,
  loginPath: clientConfig.loginPath,
  refreshPath: clientConfig.refreshPath,
})
