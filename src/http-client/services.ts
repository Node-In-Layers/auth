import axios, {
  type AxiosError,
  type AxiosInstance,
  type AxiosRequestConfig,
} from 'axios'
import type { JsonObj } from 'functional-models'
import {
  type ConfigWith,
  type CrossLayerProps,
  type Logger,
  type ServicesContext,
  createErrorObject,
  sanitizeLogging,
  state,
} from '@node-in-layers/core'
import { AuthNamespace } from '../types.js'
import {
  attachAuthToRequestConfig,
  calculateBackgroundRefreshDelayMs,
  defaultLoginMethod,
  defaultLoginPath,
  defaultMinBackgroundRefreshDelayMs,
  defaultParseAuthResponse,
  defaultParseRefreshResponse,
  defaultRefreshBufferMs,
  defaultRefreshMethod,
  defaultRefreshPath,
  defaultRefreshStrategy,
  defaultRefreshTokenField,
  defaultTimeoutMs,
  httpStatusUnauthorized,
  isTokenExpiringOrExpired,
  normalizeTokenStateInput,
  resolveEndpointUrl,
  sanitizeUrlForLogging,
  toAuthTokenState,
} from './libs/index.js'
import {
  buildAuthRequestConfig,
  buildRefreshRequestConfig,
  canAutoAuthenticate,
  canRefreshTokenState,
  isEmptyCredentials,
  resolveSharedHttpsAgent,
  summarizeConfigForLog,
} from './libs/internal-libs.js'
import {
  AuthMethodType,
  RefreshStrategy,
  type AuthTokenResponse,
  type AuthTokenState,
  type AuthenticatedHttpClient,
  type HttpClientAuthCredentials,
  type HttpClientConfig,
  type HttpClientDomainConfig,
  type HttpClientServices,
} from './types.js'

const retryMarkerSymbol = Symbol('httpClientAuthRetried')

type _RetryableRequestConfig = AxiosRequestConfig &
  Readonly<{
    [retryMarkerSymbol]?: boolean
  }>

const _createHttpInstances = (
  clientConfig: HttpClientConfig
): Readonly<{
  http: AxiosInstance
  authHttpClient: AxiosInstance
}> => {
  const timeout = clientConfig.http?.timeoutMs ?? defaultTimeoutMs
  const authBaseUrl = clientConfig.login?.baseUrl ?? clientConfig.baseUrl
  const sharedHttpsAgent = resolveSharedHttpsAgent(clientConfig)
  const certAuthAgent =
    clientConfig.login?.method?.type === AuthMethodType.ClientCertificate
      ? clientConfig.login.method.httpsAgent
      : undefined

  const authHttpClient = axios.create({
    timeout,
    ...(clientConfig.login?.axiosConfig ?? {}),
    ...(authBaseUrl ? { baseURL: authBaseUrl } : {}),
    ...(certAuthAgent !== undefined ? { httpsAgent: certAuthAgent } : {}),
  })

  const http = axios.create({
    timeout,
    ...(clientConfig.http?.axiosConfig ?? {}),
    ...(clientConfig.baseUrl ? { baseURL: clientConfig.baseUrl } : {}),
    ...(clientConfig.http?.headers
      ? { headers: clientConfig.http.headers }
      : {}),
    ...(sharedHttpsAgent !== undefined ? { httpsAgent: sharedHttpsAgent } : {}),
  })

  return {
    http,
    authHttpClient,
  }
}

const _resolveLoginOptions = (clientConfig: HttpClientConfig) => {
  const loginConfig = clientConfig.login ?? {}
  return {
    authMethod: loginConfig.method,
    authBaseUrl: loginConfig.baseUrl ?? clientConfig.baseUrl,
    loginPath: loginConfig.path ?? defaultLoginPath,
    loginMethod: loginConfig.httpMethod ?? defaultLoginMethod,
    loginHeaders: loginConfig.headers,
    autoAuthenticateOnRequest: loginConfig.autoAuthenticateOnRequest ?? true,
    parseAuthResponse: loginConfig.parseResponse ?? defaultParseAuthResponse,
  }
}

const _resolveRefreshOptions = (clientConfig: HttpClientConfig) => {
  const refreshConfig = clientConfig.refresh ?? {}
  return {
    refreshPath: refreshConfig.path ?? defaultRefreshPath,
    refreshMethod: refreshConfig.httpMethod ?? defaultRefreshMethod,
    refreshTokenField: refreshConfig.tokenField ?? defaultRefreshTokenField,
    refreshStrategy: refreshConfig.strategy ?? defaultRefreshStrategy,
    refreshBufferMs: refreshConfig.bufferMs ?? defaultRefreshBufferMs,
    minBackgroundRefreshDelayMs:
      refreshConfig.minBackgroundDelayMs ?? defaultMinBackgroundRefreshDelayMs,
    retryOn401: refreshConfig.retryOn401 ?? true,
    reauthenticateWhenNoRefreshToken:
      refreshConfig.reauthenticateWhenNoRefreshToken ?? true,
    fallbackToAuthenticateOnRefreshFailure:
      refreshConfig.fallbackToAuthenticateOnFailure ?? false,
    parseRefreshResponse:
      refreshConfig.parseResponse ?? defaultParseRefreshResponse,
    onRefreshError: refreshConfig.onError,
  }
}

const _buildAuthenticatedHttpClient = (
  clientConfig: HttpClientConfig,
  logger: Logger
): AuthenticatedHttpClient => {
  const { http, authHttpClient } = _createHttpInstances(clientConfig)
  const authorizationConfig = clientConfig.authorization
  const {
    authMethod,
    authBaseUrl,
    loginPath,
    loginMethod,
    loginHeaders,
    autoAuthenticateOnRequest,
    parseAuthResponse,
  } = _resolveLoginOptions(clientConfig)
  const {
    refreshPath,
    refreshMethod,
    refreshTokenField,
    refreshStrategy,
    refreshBufferMs,
    minBackgroundRefreshDelayMs,
    retryOn401,
    reauthenticateWhenNoRefreshToken,
    fallbackToAuthenticateOnRefreshFailure,
    parseRefreshResponse,
    onRefreshError,
  } = _resolveRefreshOptions(clientConfig)

  const tokenState = state<AuthTokenState | undefined>(undefined)
  const authInFlight = state<Promise<AuthTokenState> | undefined>(undefined)
  const refreshInFlight = state<Promise<AuthTokenState> | undefined>(undefined)
  const refreshTimer = state<ReturnType<typeof setTimeout> | undefined>(
    undefined
  )
  const disposedState = state<boolean>(false)

  const _clearRefreshTimer = () => {
    const existingTimer = refreshTimer.get().instance()
    if (existingTimer !== undefined) {
      clearTimeout(existingTimer)
      refreshTimer.set(undefined)
    }
  }

  const _clearAuthState = () => {
    _clearRefreshTimer()
    tokenState.set(undefined)
  }

  const _applyNewTokenState = (nextState: AuthTokenState): AuthTokenState => {
    tokenState.set(nextState)
    _scheduleBackgroundRefresh(nextState)
    return nextState
  }

  const _executeAuthenticate = (
    credentials: HttpClientAuthCredentials
  ): Promise<AuthTokenState> => {
    return Promise.resolve()
      .then(async () => {
        if (
          authMethod?.type === AuthMethodType.ApiKey &&
          authMethod.exchangeForToken === false
        ) {
          logger.trace('Applying static API key authentication')
          const staticState = toAuthTokenState({
            response: {
              accessToken: authMethod.apiKey,
            },
          })
          return _applyNewTokenState(staticState)
        }

        if (authMethod?.type === AuthMethodType.Custom) {
          logger.trace('Executing custom authentication callback')
          const customResponse = await authMethod.authenticate({
            authHttpClient,
            credentials,
            state: tokenState.get().instance(),
          })
          const nextState = toAuthTokenState({ response: customResponse })
          return _applyNewTokenState(nextState)
        }

        const loginUrl = resolveEndpointUrl({
          baseUrl: authBaseUrl,
          pathOrUrl: loginPath,
        })
        const requestConfig = buildAuthRequestConfig({
          authMethod,
          loginUrl,
          loginMethod,
          loginHeaders,
          runtimeCredentials: credentials,
        })
        logger.trace('Executing authentication request', {
          url: sanitizeUrlForLogging(loginUrl),
          method: loginMethod,
          authMethodType: authMethod?.type ?? 'runtime',
        })
        const response = await authHttpClient.request<JsonObj>(requestConfig)
        const parsed = parseAuthResponse(response.data)
        const nextState = toAuthTokenState({ response: parsed })
        return _applyNewTokenState(nextState)
      })
      .catch(error => {
        _clearAuthState()
        const errorObject = createErrorObject(
          'HTTP_CLIENT_AUTHENTICATE_FAILED',
          'Failed to authenticate HTTP client',
          error
        )
        logger.error('HTTP client authentication failed', errorObject)
        throw error instanceof Error
          ? error
          : new Error(errorObject.error.message)
      })
  }

  const authenticate = (
    credentials: HttpClientAuthCredentials
  ): Promise<AuthTokenState> => {
    if (!isEmptyCredentials(credentials)) {
      return _executeAuthenticate(credentials)
    }
    const existing = authInFlight.get().instance()
    if (existing) {
      return existing
    }
    const pending = _executeAuthenticate({}).finally(() => {
      authInFlight.set(undefined)
    })
    authInFlight.set(pending)
    return pending
  }

  const _executeRefresh = (): Promise<AuthTokenState> => {
    return Promise.resolve()
      .then(async () => {
        const currentState = tokenState.get().instance()
        if (!currentState) {
          throw new Error(
            'Cannot refresh token: HTTP client is not authenticated'
          )
        }

        if (authMethod?.type === AuthMethodType.Custom && authMethod.refresh) {
          logger.trace('Executing custom refresh callback')
          const customResponse = await authMethod.refresh({
            authHttpClient,
            state: currentState,
          })
          const nextState = toAuthTokenState({
            response: customResponse,
            previousState: currentState,
          })
          return _applyNewTokenState(nextState)
        }

        const refreshUrl = resolveEndpointUrl({
          baseUrl: authBaseUrl,
          pathOrUrl: refreshPath,
        })
        const requestConfig = buildRefreshRequestConfig({
          config: clientConfig,
          state: currentState,
          refreshUrl,
          refreshMethod,
          refreshTokenField,
        })
        logger.trace('Executing token refresh request', {
          url: sanitizeUrlForLogging(refreshUrl),
          method: refreshMethod,
        })
        const response = await authHttpClient.request<JsonObj>(requestConfig)
        const parsed = parseRefreshResponse(response.data)
        const nextState = toAuthTokenState({
          response: parsed,
          previousState: currentState,
        })
        return _applyNewTokenState(nextState)
      })
      .catch(error => {
        if (
          fallbackToAuthenticateOnRefreshFailure &&
          canAutoAuthenticate(clientConfig)
        ) {
          logger.warn(
            'Token refresh failed; falling back to re-authentication',
            {
              /* c8 ignore next -- defensive guard: canAutoAuthenticate already requires authMethod */
              authMethodType: authMethod?.type ?? 'runtime',
            }
          )
          _clearAuthState()
          return authenticate({})
        }
        _clearAuthState()
        const errorObject = createErrorObject(
          'HTTP_CLIENT_REFRESH_FAILED',
          'Failed to refresh HTTP client token',
          error
        )
        logger.error('HTTP client token refresh failed', errorObject)
        throw error instanceof Error
          ? error
          : new Error(errorObject.error.message)
      })
  }

  const refresh = (): Promise<AuthTokenState> => {
    const existing = refreshInFlight.get().instance()
    if (existing) {
      return existing
    }
    const pending = _executeRefresh().finally(() => {
      refreshInFlight.set(undefined)
    })
    refreshInFlight.set(pending)
    return pending
  }

  const _refreshOrReauthenticate = (): Promise<AuthTokenState> => {
    const currentState = tokenState.get().instance()
    if (canRefreshTokenState({ config: clientConfig, state: currentState })) {
      return refresh()
    }
    if (reauthenticateWhenNoRefreshToken && canAutoAuthenticate(clientConfig)) {
      return authenticate({})
    }
    _clearAuthState()
    const errorObject = createErrorObject(
      'HTTP_CLIENT_TOKEN_EXPIRED',
      'Authentication token is expired and cannot be refreshed'
    )
    logger.error(
      'Authentication token is expired and cannot be refreshed',
      errorObject
    )
    return Promise.reject(new Error(errorObject.error.message))
  }

  const _scheduleBackgroundRefresh = (nextState: AuthTokenState) => {
    _clearRefreshTimer()
    if (
      disposedState.get().instance() ||
      refreshStrategy !== RefreshStrategy.Background
    ) {
      return
    }
    const delayMs = calculateBackgroundRefreshDelayMs({
      expiresAtMs: nextState.expiresAtMs,
      refreshBufferMs,
      minDelayMs: minBackgroundRefreshDelayMs,
    })
    if (delayMs === undefined) {
      return
    }
    const timer = setTimeout(() => {
      refreshTimer.set(undefined)
      /* c8 ignore next 3 -- defensive race guard: dispose() clears refreshTimer via clearTimeout */
      if (disposedState.get().instance()) {
        return
      }
      _refreshOrReauthenticate().catch(error => {
        const errorObject = createErrorObject(
          'HTTP_CLIENT_BACKGROUND_REFRESH_FAILED',
          'Background token refresh failed',
          error
        )
        logger.error('Background token refresh failed', errorObject)
        onRefreshError?.(errorObject)
      })
    }, delayMs)
    if (
      typeof timer === 'object' &&
      timer !== null &&
      'unref' in timer &&
      typeof timer.unref === 'function'
    ) {
      timer.unref()
    }
    refreshTimer.set(timer)
  }

  const ensureAuthenticated = (): Promise<AuthTokenState> => {
    const currentState = tokenState.get().instance()
    if (!currentState || !currentState.accessToken) {
      if (autoAuthenticateOnRequest && canAutoAuthenticate(clientConfig)) {
        return authenticate({})
      }
      const errorObject = createErrorObject(
        'HTTP_CLIENT_NOT_AUTHENTICATED',
        'HTTP client is not authenticated'
      )
      logger.error('HTTP client is not authenticated', errorObject)
      return Promise.reject(new Error(errorObject.error.message))
    }

    if (
      refreshStrategy !== RefreshStrategy.Disabled &&
      isTokenExpiringOrExpired({
        state: currentState,
        refreshBufferMs,
      })
    ) {
      return _refreshOrReauthenticate()
    }

    return Promise.resolve(currentState)
  }

  const requestInterceptorId = http.interceptors.request.use(
    async requestConfig => {
      const activeState = await ensureAuthenticated()
      return attachAuthToRequestConfig({
        requestConfig,
        tokenState: activeState,
        authorizationHeader: authorizationConfig?.header,
        formatAuthorizationHeader: authorizationConfig?.formatHeader,
        applyAuthToRequest: authorizationConfig?.applyToRequest,
      })
    }
  )

  const responseInterceptorId = http.interceptors.response.use(
    response => response,
    async (error: AxiosError) => {
      const status = error?.response?.status
      const originalConfig = error?.config as
        | _RetryableRequestConfig
        | undefined
      const canRetry =
        retryOn401 &&
        refreshStrategy !== RefreshStrategy.Disabled &&
        status === httpStatusUnauthorized &&
        Boolean(originalConfig) &&
        !originalConfig?.[retryMarkerSymbol]

      if (!canRetry || !originalConfig) {
        return Promise.reject(error)
      }

      await _refreshOrReauthenticate()
      const retryConfig: _RetryableRequestConfig = {
        ...originalConfig,
        [retryMarkerSymbol]: true,
      }
      return http.request(retryConfig)
    }
  )

  const getState = () => tokenState.get().instance()

  const setState = (input: AuthTokenState | AuthTokenResponse | null) => {
    _clearRefreshTimer()
    const normalized = normalizeTokenStateInput({ input })
    if (!normalized) {
      tokenState.set(undefined)
      return
    }
    _applyNewTokenState(normalized)
  }

  const logout = () => {
    _clearAuthState()
    authInFlight.set(undefined)
    refreshInFlight.set(undefined)
  }

  const dispose = () => {
    if (disposedState.get().instance()) {
      return
    }
    disposedState.set(true)
    logout()
    http.interceptors.request.eject(requestInterceptorId)
    http.interceptors.response.eject(responseInterceptorId)
  }

  return {
    http,
    authenticate,
    refresh,
    ensureAuthenticated,
    getState,
    setState,
    logout,
    dispose,
  }
}

export const create = (
  context: ServicesContext<ConfigWith<[HttpClientDomainConfig]>>
): HttpClientServices & Readonly<{ dispose: () => void }> => {
  const loggingOverride =
    context.config[AuthNamespace.HttpClient]?.logging?.createClient
  const activeClientsState = state<readonly AuthenticatedHttpClient[]>([])

  const _removeClient = (target: AuthenticatedHttpClient) => {
    /* c8 ignore next -- defensive guard: activeClientsState is always initialized to [] */
    const current = activeClientsState.get().instance() ?? []
    activeClientsState.set(current.filter(item => item !== target))
  }

  const createClient = sanitizeLogging(
    (
      clientConfig: HttpClientConfig,
      crossLayerProps?: CrossLayerProps
    ): AuthenticatedHttpClient => {
      const log = context.log.getInnerLogger('createClient', crossLayerProps)
      const client = _buildAuthenticatedHttpClient(clientConfig, log)
      const trackedClient: AuthenticatedHttpClient = {
        ...client,
        dispose: () => {
          _removeClient(trackedClient)
          client.dispose()
        },
      }
      /* c8 ignore next -- defensive guard: activeClientsState is always initialized to [] */
      const current = activeClientsState.get().instance() ?? []
      activeClientsState.set([...current, trackedClient])
      return trackedClient
    },
    loggingOverride ?? {
      includeArgs: summarizeConfigForLog,
    }
  )

  const dispose = () => {
    /* c8 ignore next -- defensive guard: activeClientsState is always initialized to [] */
    const clients = activeClientsState.get().instance() ?? []
    activeClientsState.set([])
    clients.forEach(client => {
      client.dispose()
    })
  }

  return {
    createClient,
    dispose,
  }
}
