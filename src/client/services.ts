import {
  type CrossLayerProps,
  type LayerLogger,
  type ServicesContext,
  sanitizeLogging,
  state,
} from '@node-in-layers/core'
import { create as createHttpClientServices } from '../http-client/services.js'
import type {
  HttpClientServices,
  HttpClientServicesLayer,
} from '../http-client/types.js'
import {
  type AuthClientConfig,
  type AuthConfig,
  AuthNamespace,
} from '../types.js'
import {
  authResultFromState,
  authTokenStateToClientAuthState,
  authTokenStateToClientLoginResult,
  authTokenStateToClientRefreshResult,
  buildHttpClientConfigForAuthClient,
  clientAuthStateToAuthTokenState,
  hasConfiguredCredentials,
  resolveClientServiceSettings,
  resolveClientServiceSettingsFromConfig,
  resolveRefreshTokenValue,
  summarizeAuthClientConfigForLog,
  summarizeClientAuthResultForLog,
  summarizeClientAuthStateForLog,
  summarizeClientLoginResultForLog,
  summarizeClientRefreshResultForLog,
  type ClientAuthHeaderOverrides,
  type ResolvedClientServiceSettings,
} from './libs.js'
import type {
  AuthClientHandle,
  ClientAuthResult,
  ClientAuthState,
  ClientLoginProps,
  ClientLoginResult,
  ClientRefreshProps,
  ClientRefreshResult,
  ClientServices,
} from './types.js'

const _noopInnerLogger = {
  trace: () => undefined,
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

const _noopLayerLogger = {
  ..._noopInnerLogger,
  getInnerLogger: () => _noopInnerLogger,
} as unknown as LayerLogger

type _ResolvedHttpClientServices = Readonly<{
  services: HttpClientServices
  disposeOwned?: () => void
}>

const _resolveHttpClientServices = (
  context: ServicesContext<AuthConfig, Partial<HttpClientServicesLayer>>
): _ResolvedHttpClientServices => {
  const existing = context.services?.[AuthNamespace.HttpClient]
  if (existing) {
    return { services: existing }
  }
  const safeContext = context.log
    ? context
    : {
        ...context,
        log: _noopLayerLogger,
      }
  const owned = createHttpClientServices(safeContext as ServicesContext<any>)
  return {
    services: owned,
    disposeOwned: owned.dispose,
  }
}

const _buildAuthClientHandle = (
  settings: ResolvedClientServiceSettings,
  httpClientServices: HttpClientServices,
  crossLayerProps?: CrossLayerProps
): AuthClientHandle => {
  const headerOverridesState = state<ClientAuthHeaderOverrides | undefined>(
    undefined
  )
  const pendingRefreshTokenState = state<string | undefined>(undefined)

  const consumePendingRefreshToken = () => {
    const token = pendingRefreshTokenState.get().instance()
    pendingRefreshTokenState.set(undefined)
    return token
  }

  const httpClientConfig = buildHttpClientConfigForAuthClient({
    settings,
    consumePendingRefreshToken,
  })
  const underlying = httpClientServices.createClient(
    httpClientConfig,
    crossLayerProps
  )
  const canAutoLogin = hasConfiguredCredentials(
    settings.clientConfig.credentials,
    settings.oauthClientCredentials
  )

  const login = async (props: ClientLoginProps): Promise<ClientLoginResult> => {
    const nextTokenState = await underlying.authenticate(props ?? {})
    return authTokenStateToClientLoginResult(nextTokenState)
  }

  const refresh = async (
    props: ClientRefreshProps
  ): Promise<ClientRefreshResult> => {
    const currentState = underlying.getState()
    const resolvedRefreshToken = resolveRefreshTokenValue(props, currentState)
    if (props?.refreshToken) {
      pendingRefreshTokenState.set(resolvedRefreshToken)
      if (!currentState) {
        underlying.setState({
          accessToken: 'refresh-pending',
          refreshToken: resolvedRefreshToken,
        })
      }
    }
    const nextTokenState = await underlying.refresh().finally(() => {
      pendingRefreshTokenState.set(undefined)
    })
    return authTokenStateToClientRefreshResult(nextTokenState)
  }

  const getState = async (): Promise<ClientAuthState | undefined> =>
    authTokenStateToClientAuthState(
      underlying.getState(),
      headerOverridesState.get().instance()
    )

  const getAuth = async (): Promise<ClientAuthResult | undefined> => {
    const currentState = underlying.getState()
    if (!currentState?.accessToken && !canAutoLogin) {
      return undefined
    }
    const activeTokenState = await underlying.ensureAuthenticated()
    const clientState = authTokenStateToClientAuthState(
      activeTokenState,
      headerOverridesState.get().instance()
    )
    return authResultFromState(clientState)
  }

  const setState = async (
    manualState: ClientAuthState | null
  ): Promise<void> => {
    if (!manualState) {
      headerOverridesState.set(undefined)
      underlying.setState(null)
      return
    }
    headerOverridesState.set(
      manualState.header !== undefined || manualState.formatter !== undefined
        ? {
            header: manualState.header,
            formatter: manualState.formatter,
          }
        : undefined
    )
    underlying.setState(clientAuthStateToAuthTokenState(manualState))
  }

  const logout = async () => {
    headerOverridesState.set(undefined)
    pendingRefreshTokenState.set(undefined)
    underlying.logout()
    return {
      loggedOut: true as const,
    }
  }

  const dispose = () => {
    headerOverridesState.set(undefined)
    pendingRefreshTokenState.set(undefined)
    underlying.dispose()
  }

  return {
    http: underlying.http,
    login,
    refresh,
    getAuth,
    getState,
    setState,
    logout,
    dispose,
  }
}

export const create = (
  context: ServicesContext<AuthConfig, Partial<HttpClientServicesLayer>>
): ClientServices & Readonly<{ dispose: () => void }> => {
  const { services: httpClientServices, disposeOwned: disposeOwnedHttpClient } =
    _resolveHttpClientServices(context)
  const defaultHandleState = state<AuthClientHandle | undefined>(undefined)
  const activeHandlesState = state<readonly AuthClientHandle[]>([])

  const _removeHandle = (target: AuthClientHandle) => {
    /* c8 ignore next -- defensive guard: activeHandlesState is always initialized to [] */
    const current = activeHandlesState.get().instance() ?? []
    activeHandlesState.set(current.filter(item => item !== target))
    /* c8 ignore next 3 -- defensive guard: defaultHandle is private and cleared before dispose() */
    if (defaultHandleState.get().instance() === target) {
      defaultHandleState.set(undefined)
    }
  }

  const _trackHandle = (handle: AuthClientHandle): AuthClientHandle => {
    const trackedHandle: AuthClientHandle = {
      ...handle,
      dispose: () => {
        _removeHandle(trackedHandle)
        handle.dispose()
      },
    }
    /* c8 ignore next -- defensive guard: activeHandlesState is always initialized to [] */
    const current = activeHandlesState.get().instance() ?? []
    activeHandlesState.set([...current, trackedHandle])
    return trackedHandle
  }

  const _getDefaultHandle = (
    crossLayerProps?: CrossLayerProps
  ): AuthClientHandle => {
    const existing = defaultHandleState.get().instance()
    if (existing) {
      return existing
    }
    const settings = resolveClientServiceSettings(context.config)
    const created = _trackHandle(
      _buildAuthClientHandle(settings, httpClientServices, crossLayerProps)
    )
    defaultHandleState.set(created)
    return created
  }

  const createClient = sanitizeLogging(
    (
      clientConfig: AuthClientConfig,
      crossLayerProps?: CrossLayerProps
    ): AuthClientHandle => {
      const settings = resolveClientServiceSettingsFromConfig(
        clientConfig,
        context.config?.[AuthNamespace.Api]?.authentication
      )
      return _trackHandle(
        _buildAuthClientHandle(settings, httpClientServices, crossLayerProps)
      )
    },
    {
      includeArgs: summarizeAuthClientConfigForLog,
    }
  )

  const login = sanitizeLogging(
    (props: ClientLoginProps, crossLayerProps?: CrossLayerProps) =>
      _getDefaultHandle(crossLayerProps).login(props),
    {
      includeResponse: summarizeClientLoginResultForLog,
    }
  )

  const refresh = sanitizeLogging(
    (props: ClientRefreshProps, crossLayerProps?: CrossLayerProps) =>
      _getDefaultHandle(crossLayerProps).refresh(props),
    {
      includeResponse: summarizeClientRefreshResultForLog,
    }
  )

  const getAuth = sanitizeLogging(
    (crossLayerProps?: CrossLayerProps) =>
      _getDefaultHandle(crossLayerProps).getAuth(),
    {
      includeResponse: summarizeClientAuthResultForLog,
    }
  )

  const getState = sanitizeLogging(
    (crossLayerProps?: CrossLayerProps) =>
      _getDefaultHandle(crossLayerProps).getState(),
    {
      includeResponse: summarizeClientAuthStateForLog,
    }
  )

  const setState = sanitizeLogging(
    (authState: ClientAuthState | null, crossLayerProps?: CrossLayerProps) =>
      _getDefaultHandle(crossLayerProps).setState(authState),
    {
      includeArgs: summarizeClientAuthStateForLog,
    }
  )

  const logout = (crossLayerProps?: CrossLayerProps) =>
    _getDefaultHandle(crossLayerProps).logout()

  const dispose = () => {
    /* c8 ignore next -- defensive guard: activeHandlesState is always initialized to [] */
    const handles = activeHandlesState.get().instance() ?? []
    activeHandlesState.set([])
    defaultHandleState.set(undefined)
    handles.forEach(handle => {
      handle.dispose()
    })
    disposeOwnedHttpClient?.()
  }

  return {
    createClient,
    login,
    refresh,
    getAuth,
    getState,
    setState,
    logout,
    dispose,
  }
}
