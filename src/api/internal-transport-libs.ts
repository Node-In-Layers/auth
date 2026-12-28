import flow from 'lodash/flow.js'
import {
  Config,
  createErrorObject,
  CrossLayerProps,
  isErrorObject,
  NilAnnotatedFunction,
  type Response,
  FeaturesContext,
} from '@node-in-layers/core'
import {
  isExecuteFeatureData,
  isExecuteFunctionData,
  isExecuteModelData,
  isExecuteModelBulkDelete,
  isExecuteModelBulkInsert,
  isExecuteModelDelete,
  isExecuteModelRetrieve,
  isExecuteModelSave,
  isExecuteModelSearch,
} from '@node-in-layers/mcp'
import type { JsonObj, PrimaryKeyType } from 'functional-models'
import {
  ActionForPolicy,
  LoginFeatureProps,
  LoginResult,
  ResourceTypeForPolicy,
  RefreshFeatureProps,
  RefreshResult,
  type PolicyContext,
  type User,
} from '../core/types.js'
import { AuthNamespace, PolicyAction } from '../types.js'
import type {
  ApiMiddleware,
  ApiProtectedRouteRegistration,
  ApiRouteHandler,
  ApiServicesLayer,
} from './types.js'

export const NOT_AUTHORIZED = 401
export const DEFAULT_LOGIN_PATH = '/login'
export const DEFAULT_LOGIN_METHOD = 'POST'
export const DEFAULT_REFRESH_PATH = '/token/refresh'
export const DEFAULT_REFRESH_METHOD = 'POST'

export const normalizeMethod = (method: string): string =>
  method.trim().toUpperCase()

export const getAuthorizationHeader = (
  value: string | readonly string[] | undefined
): string | undefined => (typeof value === 'string' ? value : value?.[0])

export const getBearerToken = (
  authorizationHeader: string | undefined
): string | undefined => {
  if (!authorizationHeader) {
    return undefined
  }
  const [scheme, token] = authorizationHeader.trim().split(/\s+/u, 2)
  if (!scheme || !token || scheme.toLowerCase() !== 'bearer') {
    return undefined
  }
  return token
}

export const matchesRoute = (
  reqPath: string,
  reqMethod: string,
  route: Readonly<{ path: string; method: string }>
): boolean =>
  route.path === reqPath && normalizeMethod(route.method) === reqMethod

export const toUnauthorized = (details?: unknown) =>
  createErrorObject(
    'NOT_AUTHORIZED',
    'Unauthorized',
    details ?? 'The request was not authorized.'
  )

export const createProtectedMiddleware =
  (
    unprotectedRoutes: ReadonlyArray<{ path: string; method: string }>,
    authenticate: (token: string) => Promise<Response<User | void>>
  ): ApiMiddleware =>
  async (req, res, next) => {
    const reqPath = req.path
    const reqMethod = normalizeMethod(req.method)
    const unprotectedRoute = unprotectedRoutes.find(route =>
      matchesRoute(reqPath, reqMethod, route)
    )
    if (unprotectedRoute) {
      next()
      return
    }

    const token = getBearerToken(
      getAuthorizationHeader(req.headers.authorization)
    )
    if (!token) {
      res
        .status(NOT_AUTHORIZED)
        .json(toUnauthorized('Missing or invalid bearer token.'))
      return
    }

    await Promise.resolve(authenticate(token))
      .then(authResult => {
        if (isErrorObject(authResult)) {
          res.status(NOT_AUTHORIZED).json(authResult)
          return
        }

        // eslint-disable-next-line require-atomic-updates, functional/immutable-data
        req.user = authResult
        next()
      })
      .catch(error => {
        res.status(NOT_AUTHORIZED).json(toUnauthorized(error))
      })
  }

const _isRecord = (value: unknown): value is Record<string, unknown> =>
  Boolean(value) && typeof value === 'object'

const _isCrossLayerProps = (value: unknown): value is CrossLayerProps => {
  if (!_isRecord(value)) {
    return false
  }
  const logging = value.logging
  if (!_isRecord(logging)) {
    return false
  }
  return Boolean(logging.ids || logging.overrides || logging.otel)
}

const _getMcpRpcMethodFromBody = (body: unknown): string | undefined => {
  if (!_isRecord(body) || typeof body.method !== 'string') {
    return undefined
  }
  return body.method
}

const _getMcpToolNameFromBody = (body: unknown): string | undefined => {
  if (!_isRecord(body)) {
    return undefined
  }
  // Some adapters pass callTool payload directly ({ name, arguments }),
  // while JSON-RPC transport uses:
  // - { method: "tools/call", params: { name, arguments } }
  // - { method: "tools/execute", params: { toolName, arguments } }
  if (typeof body.toolName === 'string') {
    return body.toolName
  }
  if (typeof body.name === 'string') {
    return body.name
  }
  const params = body.params
  if (_isRecord(params)) {
    if (typeof params.toolName === 'string') {
      return params.toolName
    }
    if (typeof params.name === 'string') {
      return params.name
    }
  }
  return undefined
}

const _getMcpFeatureNameFromBody = (body: unknown): string | undefined => {
  if (!_isRecord(body)) {
    return undefined
  }
  const args = _isRecord(body.arguments) ? body.arguments : undefined
  if (typeof args?.featureName === 'string') {
    return args.featureName
  }
  const params = body.params
  if (_isRecord(params)) {
    const paramArgs = _isRecord(params.arguments) ? params.arguments : undefined
    if (typeof paramArgs?.featureName === 'string') {
      return paramArgs.featureName
    }
  }
  return undefined
}

const _ensureAuthorizedRequest = async (
  req: Parameters<ApiMiddleware>[0],
  res: Parameters<ApiMiddleware>[1],
  next: Parameters<ApiMiddleware>[2],
  authenticate: (token: string) => Promise<Response<User | void>>
): Promise<void> => {
  const token = getBearerToken(
    getAuthorizationHeader(req.headers.authorization)
  )
  if (!token) {
    res
      .status(NOT_AUTHORIZED)
      .json(toUnauthorized('Missing or invalid bearer token.'))
    return
  }

  await Promise.resolve(authenticate(token))
    .then(authResult => {
      if (isErrorObject(authResult)) {
        res.status(NOT_AUTHORIZED).json(authResult)
        return
      }

      // eslint-disable-next-line require-atomic-updates, functional/immutable-data
      req.user = authResult
      next()
    })
    .catch(error => {
      res.status(NOT_AUTHORIZED).json(toUnauthorized(error))
    })
}

export const createMcpProtectedMiddleware =
  (
    unprotectedRoutes: ReadonlyArray<{ path: string; method: string }>,
    unprotectedFeatureNames: ReadonlySet<string>,
    authenticate: (token: string) => Promise<Response<User | void>>
  ): ApiMiddleware =>
  async (req, res, next) => {
    const reqPath = req.path
    const reqMethod = normalizeMethod(req.method)
    const unprotectedRoute = unprotectedRoutes.find(route =>
      matchesRoute(reqPath, reqMethod, route)
    )
    if (unprotectedRoute) {
      next()
      return
    }

    const rpcMethod = _getMcpRpcMethodFromBody(req.body)
    const isToolExecuteMethod =
      rpcMethod === 'tools/execute' || rpcMethod === 'tools/call'

    // For MCP protocol messages that are not tool execution (e.g. resources/read),
    // skip auth and let the MCP server handle them.
    if (rpcMethod && !isToolExecuteMethod) {
      next()
      return
    }

    // Streamable HTTP transports can send setup/session POSTs to the MCP root
    // before a tool call body is available to route-specific auth checks.
    if (!rpcMethod && reqPath === '/' && reqMethod === 'POST') {
      next()
      return
    }

    const toolName = _getMcpToolNameFromBody(req.body)
    const featureName = _getMcpFeatureNameFromBody(req.body)
    if (
      (toolName && unprotectedFeatureNames.has(toolName)) ||
      (featureName && unprotectedFeatureNames.has(featureName))
    ) {
      next()
      return
    }

    await _ensureAuthorizedRequest(req, res, next, authenticate)
  }

export const createLoginHandler =
  (
    login: NilAnnotatedFunction<LoginFeatureProps, LoginResult>
  ): ApiRouteHandler =>
  async (req, res, maybeCrossLayerProps) => {
    const request =
      req.body && typeof req.body === 'object' ? (req.body as JsonObj) : {}
    const userAgentRaw = req.headers['user-agent']
    const userAgent =
      typeof userAgentRaw === 'string' ? userAgentRaw : userAgentRaw?.[0]
    const loginProps = {
      request,
      ip: req.ip,
      userAgent,
    }
    const result = _isCrossLayerProps(maybeCrossLayerProps)
      ? await login(loginProps, maybeCrossLayerProps)
      : await login(loginProps)
    if (isErrorObject(result)) {
      res.status(NOT_AUTHORIZED).json(result)
      return
    }
    res.json(result)
  }

export const createRefreshHandler =
  (
    refresh: NilAnnotatedFunction<RefreshFeatureProps, RefreshResult>
  ): ApiRouteHandler =>
  async (req, res, maybeCrossLayerProps) => {
    const request =
      req.body && typeof req.body === 'object' ? (req.body as JsonObj) : {}
    const userAgentRaw = req.headers['user-agent']
    const userAgent =
      typeof userAgentRaw === 'string' ? userAgentRaw : userAgentRaw?.[0]
    const refreshProps = {
      request,
      ip: req.ip,
      userAgent,
    }
    const result = _isCrossLayerProps(maybeCrossLayerProps)
      ? await refresh(refreshProps, maybeCrossLayerProps)
      : await refresh(refreshProps)
    if (isErrorObject(result)) {
      res.status(NOT_AUTHORIZED).json(result)
      return
    }
    res.json(result)
  }

export const addProtectedRouteRegistration = (
  protectedRoutes: ApiProtectedRouteRegistration[],
  path: string,
  method: string,
  handler?: ApiRouteHandler
): void => {
  // eslint-disable-next-line functional/immutable-data
  protectedRoutes.push({
    path,
    method: normalizeMethod(method),
    handler,
  })
}

export const addUnprotectedRouteRegistration = (
  unprotectedRoutes: { path: string; method: string }[],
  path: string,
  method: string
): void => {
  // eslint-disable-next-line functional/immutable-data
  unprotectedRoutes.push({
    path,
    method: normalizeMethod(method),
  })
}

const _flow = [
  isExecuteFunctionData,
  isExecuteFeatureData,
  isExecuteModelData,
  isExecuteModelSave,
  isExecuteModelDelete,
  isExecuteModelSearch,
  isExecuteModelBulkInsert,
  isExecuteModelBulkDelete,
  isExecuteModelRetrieve,
].map(func => (data, previousResult = undefined) => {
  if (previousResult) {
    return previousResult
  }
  return func(data)
})

const _isAuthorizationHandled = req => {
  return flow(_flow)(req)
}

export const authorizationMiddleware =
  (context: FeaturesContext<Config, ApiServicesLayer>) =>
  async (req, res, next) => {
    const data = req.body
    // Only MCP/transport "execute" payloads go through policy. Everything else
    // (e.g. GET /health, POST /login, JSON-RPC) is already gated by auth middleware
    // or is intentionally unauthenticated — do not require req.user here.
    if (!_isAuthorizationHandled(req)) {
      next()
      return
    }

    const user = req.user
    if (!user) {
      res.status(NOT_AUTHORIZED).json(toUnauthorized('No user provided.'))
      return
    }

    if (isExecuteFunctionData(data)) {
      const policyContext: PolicyContext = {
        domain: '',
        resourceType: ResourceTypeForPolicy.Functions,
        resource: data.functionName,
        action: ActionForPolicy.Execute,
        userId: user.id,
        organizationId: data?.args.organizationId as PrimaryKeyType | undefined,
        //rowData: data.rowData,
        ip: req.ip,
        requestId: req.id,
      }
      const result =
        await context.features[AuthNamespace.Api].authorize(policyContext)
      if (isErrorObject(result)) {
        const log = context.log.getInnerLogger('authorizationMiddleware')
        log.warn('Error authorizing function', result)
        res.status(NOT_AUTHORIZED).json(result)
        return
      }
      if (result?.action !== PolicyAction.Allow) {
        res.status(NOT_AUTHORIZED).json(toUnauthorized('Not authorized.'))
        return
      }
      next()
      return
    }
    if (isExecuteFeatureData(data)) {
      const policyContext: PolicyContext = {
        domain: data.domain,
        resourceType: ResourceTypeForPolicy.Features,
        resource: data.featureName,
        action: ActionForPolicy.Execute,
        userId: user.id,
      }
      const result =
        await context.features[AuthNamespace.Api].authorize(policyContext)
      if (isErrorObject(result)) {
        const log = context.log.getInnerLogger('authorizationMiddleware')
        log.warn('Error authorizing feature', result)
        res.status(NOT_AUTHORIZED).json(result)
        return
      }
      next()
      return
    }

    next()
  }
