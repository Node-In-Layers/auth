import { assert } from 'chai'
import * as sinon from 'sinon'
import { createErrorObject, isErrorObject } from '@node-in-layers/core'
import { AuthNamespace, PolicyAction } from '../../../src/types.js'
import {
  NOT_AUTHORIZED,
  normalizeMethod,
  getAuthorizationHeader,
  getBearerToken,
  matchesRoute,
  toUnauthorized,
  createProtectedMiddleware,
  createMcpProtectedMiddleware,
  createLoginHandler,
  createRefreshHandler,
  addProtectedRouteRegistration,
  addUnprotectedRouteRegistration,
  authorizationMiddleware,
} from '../../../src/api/internal-transport-libs.js'
import type { ApiProtectedRouteRegistration } from '../../../src/api/types.js'
import type { User } from '../../../src/core/types.js'

const createMockRes = () => {
  const res: any = {
    status: sinon.stub(),
    json: sinon.stub(),
  }
  res.status.callsFake((_code: number) => res)
  return res
}

describe('/src/api/internal-transport-libs.ts', () => {
  describe('#normalizeMethod()', () => {
    it('should trim and uppercase http methods', () => {
      const actual = normalizeMethod('  get ')
      const expected = 'GET'
      assert.equal(actual, expected)
    })
  })

  describe('#getAuthorizationHeader()', () => {
    it('should return string value as-is', () => {
      const actual = getAuthorizationHeader('Bearer token')
      const expected = 'Bearer token'
      assert.equal(actual, expected)
    })

    it('should return first value from array', () => {
      const actual = getAuthorizationHeader(['first', 'second'])
      const expected = 'first'
      assert.equal(actual, expected)
    })

    it('should return undefined when header is missing', () => {
      const actual = getAuthorizationHeader(undefined)
      assert.isUndefined(actual)
    })
  })

  describe('#getBearerToken()', () => {
    it('should return undefined when header is missing', () => {
      const actual = getBearerToken(undefined)
      assert.isUndefined(actual)
    })

    it('should return undefined when header is not bearer', () => {
      const actual = getBearerToken('Basic abc123')
      assert.isUndefined(actual)
    })

    it('should return token when header is bearer', () => {
      const actual = getBearerToken('Bearer abc123')
      const expected = 'abc123'
      assert.equal(actual, expected)
    })

    it('should be case-insensitive for bearer scheme', () => {
      const actual = getBearerToken('bearer token123')
      const expected = 'token123'
      assert.equal(actual, expected)
    })
  })

  describe('#matchesRoute()', () => {
    it('should return true when path and method match', () => {
      const actual = matchesRoute('/login', 'POST', {
        path: '/login',
        method: 'post',
      })
      assert.isTrue(actual)
    })

    it('should return false when path differs', () => {
      const actual = matchesRoute('/other', 'POST', {
        path: '/login',
        method: 'post',
      })
      assert.isFalse(actual)
    })

    it('should return false when method differs', () => {
      const actual = matchesRoute('/login', 'GET', {
        path: '/login',
        method: 'post',
      })
      assert.isFalse(actual)
    })
  })

  describe('#toUnauthorized()', () => {
    it('should build an ErrorObject with NOT_AUTHORIZED code', () => {
      const error = toUnauthorized()
      assert.isTrue(isErrorObject(error))
      assert.equal(error.error.code, 'NOT_AUTHORIZED')
      assert.equal(error.error.message, 'Unauthorized')
    })
  })

  describe('#createProtectedMiddleware()', () => {
    it('should call next for unprotected routes', async () => {
      const authenticate = sinon.stub()
      const middleware = createProtectedMiddleware(
        [{ path: '/login', method: 'POST' }],
        authenticate
      )

      const req: any = {
        path: '/login',
        method: 'POST',
        headers: { authorization: 'Bearer token' },
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.isTrue(next.calledOnce)
      assert.isTrue(authenticate.notCalled)
      assert.isTrue(res.status.notCalled)
    })

    it('should respond with 401 when bearer token is missing', async () => {
      const authenticate = sinon.stub()
      const middleware = createProtectedMiddleware([], authenticate)

      const req: any = {
        path: '/protected',
        method: 'GET',
        headers: {},
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.isTrue(res.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(res.json.calledOnce)
      assert.isTrue(next.notCalled)
    })

    it('should respond with 401 when authenticate returns an ErrorObject', async () => {
      const error = createErrorObject('CODE', 'msg')
      const authenticate = sinon.stub().resolves(error)
      const middleware = createProtectedMiddleware([], authenticate)

      const req: any = {
        path: '/protected',
        method: 'GET',
        headers: { authorization: 'Bearer token' },
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.isTrue(res.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(res.json.calledOnceWith(error))
      assert.isTrue(next.notCalled)
    })

    it('should return an ErrorObject when authentication rejects', async () => {
      const authenticate = sinon
        .stub()
        .rejects(new Error('token service failed'))
      const middleware = createProtectedMiddleware([], authenticate)

      const req: any = {
        path: '/protected',
        method: 'GET',
        headers: { authorization: 'Bearer token' },
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.isTrue(res.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(isErrorObject(res.json.firstCall.args[0]))
      assert.isTrue(next.notCalled)
    })

    it('should attach user and call next when authentication succeeds', async () => {
      const user = { id: 'user-1' } as unknown as User
      const authenticate = sinon.stub().resolves(user)
      const middleware = createProtectedMiddleware([], authenticate)

      const req: any = {
        path: '/protected',
        method: 'GET',
        headers: { authorization: 'Bearer token' },
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.strictEqual(req.user, user)
      assert.isTrue(next.calledOnce)
    })
  })

  describe('#createMcpProtectedMiddleware()', () => {
    it('should call next for unprotected routes', async () => {
      const authenticate = sinon.stub()
      const middleware = createMcpProtectedMiddleware(
        [{ path: '/status', method: 'GET' }],
        new Set<string>(),
        authenticate
      )

      const req: any = {
        path: '/status',
        method: 'GET',
        headers: {},
        body: {},
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.isTrue(next.calledOnce)
      assert.isTrue(authenticate.notCalled)
    })

    it('should skip auth for non-tool MCP RPC methods', async () => {
      const authenticate = sinon.stub()
      const middleware = createMcpProtectedMiddleware(
        [],
        new Set<string>(),
        authenticate
      )

      const req: any = {
        path: '/mcp',
        method: 'POST',
        headers: {},
        body: { method: 'resources/read' },
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.isTrue(next.calledOnce)
      assert.isTrue(authenticate.notCalled)
    })

    it('should skip auth for unprotected feature tool names', async () => {
      const authenticate = sinon.stub()
      const middleware = createMcpProtectedMiddleware(
        [],
        new Set<string>(['feature-login']),
        authenticate
      )

      const req: any = {
        path: '/mcp',
        method: 'POST',
        headers: {},
        body: {
          method: 'tools/execute',
          params: { toolName: 'feature-login', arguments: {} },
        },
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.isTrue(next.calledOnce)
      assert.isTrue(authenticate.notCalled)
    })

    it('should enforce auth for protected MCP tool calls', async () => {
      const user = { id: 'user-1' } as unknown as User
      const authenticate = sinon.stub().resolves(user)
      const middleware = createMcpProtectedMiddleware(
        [],
        new Set<string>(),
        authenticate
      )

      const req: any = {
        path: '/mcp',
        method: 'POST',
        headers: { authorization: 'Bearer token' },
        body: {
          method: 'tools/call',
          params: { name: 'protected-tool', arguments: {} },
        },
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.strictEqual(req.user, user)
      assert.isTrue(next.calledOnce)
    })

    it('should respond with 401 when MCP tool call is protected and token missing', async () => {
      const authenticate = sinon.stub()
      const middleware = createMcpProtectedMiddleware(
        [],
        new Set<string>(),
        authenticate
      )

      const req: any = {
        path: '/mcp',
        method: 'POST',
        headers: {},
        body: {
          method: 'tools/execute',
          params: { toolName: 'protected-tool', arguments: {} },
        },
      }
      const res = createMockRes()
      const next = sinon.stub()

      await middleware(req, res, next)

      assert.isTrue(res.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(res.json.calledOnce)
      assert.isTrue(next.notCalled)
    })
  })

  describe('#createLoginHandler()', () => {
    it('should call login feature and respond with result', async () => {
      const result = { ok: true } as any
      const login = sinon.stub().resolves(result)
      const handler = createLoginHandler(login)
      const crossLayerProps = {
        logging: {
          ids: [{ requestId: 'req-1' }],
        },
      }

      const req: any = {
        body: { field: 'value' },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'agent' },
      }
      const res = createMockRes()

      await handler(req, res, crossLayerProps as any)

      assert.isTrue(
        login.calledOnceWith(
          {
            request: { field: 'value' },
            ip: '127.0.0.1',
            userAgent: 'agent',
          },
          crossLayerProps
        )
      )
      assert.isTrue(res.status.notCalled)
      assert.isTrue(res.json.calledOnceWith(result))
    })

    it('should not forward Express next function as crossLayerProps', async () => {
      const result = { ok: true } as any
      const login = sinon.stub().resolves(result)
      const handler = createLoginHandler(login)
      const expressNext = sinon.stub()

      const req: any = {
        body: { sharedSecretAuth: { secret: 's3cr3t' } },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'agent' },
      }
      const res = createMockRes()

      await handler(req, res, expressNext as any)

      assert.equal(login.callCount, 1)
      assert.equal(login.firstCall.args.length, 1)
      assert.deepEqual(login.firstCall.args[0], {
        request: { sharedSecretAuth: { secret: 's3cr3t' } },
        ip: '127.0.0.1',
        userAgent: 'agent',
      })
      assert.isTrue(res.json.calledOnceWith(result))
    })

    it('should respond with 401 when login feature returns error object', async () => {
      const error = createErrorObject('CODE', 'msg')
      const login = sinon.stub().resolves(error)
      const handler = createLoginHandler(login)

      const req: any = {
        body: {},
        ip: '127.0.0.1',
        headers: {},
      }
      const res = createMockRes()

      await handler(req, res)

      assert.isTrue(res.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(res.json.calledOnceWith(error))
    })
  })

  describe('#createRefreshHandler()', () => {
    it('should call refresh feature and respond with result', async () => {
      const result = { refreshed: true } as any
      const refresh = sinon.stub().resolves(result)
      const handler = createRefreshHandler(refresh)
      const crossLayerProps = {
        logging: {
          ids: [{ requestId: 'req-1' }],
        },
      }

      const req: any = {
        body: { field: 'value' },
        ip: '127.0.0.1',
        headers: { 'user-agent': ['agent'] },
      }
      const res = createMockRes()

      await handler(req, res, crossLayerProps as any)

      assert.isTrue(
        refresh.calledOnceWith(
          {
            request: { field: 'value' },
            ip: '127.0.0.1',
            userAgent: 'agent',
          },
          crossLayerProps
        )
      )
      assert.isTrue(res.status.notCalled)
      assert.isTrue(res.json.calledOnceWith(result))
    })

    it('should not forward Express next function as crossLayerProps', async () => {
      const result = { refreshed: true } as any
      const refresh = sinon.stub().resolves(result)
      const handler = createRefreshHandler(refresh)
      const expressNext = sinon.stub()

      const req: any = {
        body: { refreshToken: 'ref-1' },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'agent' },
      }
      const res = createMockRes()

      await handler(req, res, expressNext as any)

      assert.equal(refresh.callCount, 1)
      assert.equal(refresh.firstCall.args.length, 1)
      assert.deepEqual(refresh.firstCall.args[0], {
        request: { refreshToken: 'ref-1' },
        ip: '127.0.0.1',
        userAgent: 'agent',
      })
      assert.isTrue(res.json.calledOnceWith(result))
    })

    it('should respond with 401 when refresh feature returns error object', async () => {
      const error = createErrorObject('CODE', 'msg')
      const refresh = sinon.stub().resolves(error)
      const handler = createRefreshHandler(refresh)

      const req: any = {
        body: {},
        ip: '127.0.0.1',
        headers: {},
      }
      const res = createMockRes()

      await handler(req, res)

      assert.isTrue(res.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(res.json.calledOnceWith(error))
    })
  })

  describe('#addProtectedRouteRegistration()', () => {
    it('should add normalized protected route registration', () => {
      const routes: ApiProtectedRouteRegistration[] = []

      addProtectedRouteRegistration(routes, '/path', 'post')

      assert.lengthOf(routes, 1)
      assert.deepEqual(routes[0], {
        path: '/path',
        method: 'POST',
        handler: undefined,
      })
    })
  })

  describe('#addUnprotectedRouteRegistration()', () => {
    it('should add normalized unprotected route registration', () => {
      const routes: Array<{ path: string; method: string }> = []

      addUnprotectedRouteRegistration(routes, '/path', 'get')

      assert.lengthOf(routes, 1)
      assert.deepEqual(routes[0], {
        path: '/path',
        method: 'GET',
      })
    })
  })

  describe('#additional transport edge cases and #authorizationMiddleware()', () => {
    it('should handle MCP non-RPC POST /, top-level toolName/name, arguments.featureName, auth error objects, and auth rejections', async () => {
      const errObj = createErrorObject('AUTH_FAILED', 'bad')
      const authenticate = sinon.stub()
      const middleware = createMcpProtectedMiddleware(
        [],
        new Set<string>(['open-tool', 'open-feat']),
        authenticate
      )

      // Non-RPC POST / with non-record body
      const next1 = sinon.stub()
      await middleware(
        { path: '/', method: 'POST', headers: {}, body: null } as any,
        createMockRes(),
        next1
      )
      assert.isTrue(next1.calledOnce)

      // Top-level body.toolName matching unprotected
      const next2 = sinon.stub()
      await middleware(
        {
          path: '/mcp',
          method: 'POST',
          headers: {},
          body: { method: 'tools/call', toolName: 'open-tool' },
        } as any,
        createMockRes(),
        next2
      )
      assert.isTrue(next2.calledOnce)

      // Top-level body.name matching unprotected
      const next3 = sinon.stub()
      await middleware(
        {
          path: '/mcp',
          method: 'POST',
          headers: {},
          body: { method: 'tools/call', name: 'open-tool' },
        } as any,
        createMockRes(),
        next3
      )
      assert.isTrue(next3.calledOnce)

      // Top-level body.arguments.featureName matching unprotected
      const next4 = sinon.stub()
      await middleware(
        {
          path: '/mcp',
          method: 'POST',
          headers: {},
          body: {
            method: 'tools/call',
            arguments: { featureName: 'open-feat' },
          },
        } as any,
        createMockRes(),
        next4
      )
      assert.isTrue(next4.calledOnce)

      // params.arguments.featureName matching unprotected
      const next5 = sinon.stub()
      await middleware(
        {
          path: '/mcp',
          method: 'POST',
          headers: {},
          body: {
            method: 'tools/call',
            params: { arguments: { featureName: 'open-feat' } },
          },
        } as any,
        createMockRes(),
        next5
      )
      assert.isTrue(next5.calledOnce)

      // Non-record body on protected route -> missing token / auth error object / auth throw
      authenticate.onCall(0).resolves(errObj)
      const resErr = createMockRes()
      await middleware(
        {
          path: '/mcp',
          method: 'POST',
          headers: { authorization: 'Bearer bad' },
          body: null,
        } as any,
        resErr,
        sinon.stub()
      )
      assert.isTrue(resErr.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(resErr.json.calledOnceWith(errObj))

      authenticate.onCall(1).rejects(new Error('auth exploded'))
      const resReject = createMockRes()
      await middleware(
        {
          path: '/mcp',
          method: 'POST',
          headers: { authorization: 'Bearer boom' },
          body: { method: 'tools/call', params: { other: 1 } },
        } as any,
        resReject,
        sinon.stub()
      )
      assert.isTrue(resReject.status.calledOnceWith(NOT_AUTHORIZED))
    })

    it('should handle non-object bodies, array user-agent headers, and crossLayerProps checks in login/refresh handlers', async () => {
      const login = sinon.stub().resolves({ token: 't' })
      const loginHandler = createLoginHandler(login)
      await loginHandler(
        {
          body: null,
          ip: '127.0.0.1',
          headers: { 'user-agent': ['ua-1', 'ua-2'] },
        } as any,
        createMockRes(),
        { logging: 'not-an-object' } as any
      )
      assert.equal(login.firstCall.args.length, 1)
      assert.equal(login.firstCall.args[0].userAgent, 'ua-1')

      await loginHandler(
        {
          body: {},
          ip: '127.0.0.1',
          headers: {},
        } as any,
        createMockRes(),
        { logging: { overrides: {} } } as any
      )
      assert.equal(login.secondCall.args.length, 2)

      await loginHandler(
        {
          body: {},
          ip: '127.0.0.1',
          headers: {},
        } as any,
        createMockRes(),
        { logging: { otel: {} } } as any
      )
      assert.equal(login.thirdCall.args.length, 2)

      const refresh = sinon.stub().resolves({ token: 't2' })
      const refreshHandler = createRefreshHandler(refresh)
      await refreshHandler(
        { body: null, ip: '127.0.0.1', headers: {} } as any,
        createMockRes()
      )
      assert.deepEqual(refresh.firstCall.args[0].request, {})
    })

    it('should pass through non-handled requests and enforce policy for function, feature, and model execute payloads in authorizationMiddleware', async () => {
      const warn = sinon.stub()
      const authorize = sinon.stub()
      const context = {
        features: {
          [AuthNamespace.Api]: {
            authorize,
          },
        },
        log: {
          getInnerLogger: () => ({ warn }),
        },
      } as any
      const mw = authorizationMiddleware(context)

      // 1. Non-handled request passes through without requiring req.user
      const nextPass = sinon.stub()
      await mw({ body: {} } as any, createMockRes(), nextPass)
      assert.isTrue(nextPass.calledOnce)

      // 2. Handled request without req.user returns 401
      const resNoUser = createMockRes()
      const nextNoUser = sinon.stub()
      await mw(
        { body: { functionName: 'myFn', args: {} } } as any,
        resNoUser,
        nextNoUser
      )
      assert.isTrue(resNoUser.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(nextNoUser.notCalled)

      // 3. Execute function: authorize returns error object -> 401 + warn
      const fnErr = createErrorObject('AUTHZ_ERR', 'boom')
      authorize.onCall(0).resolves(fnErr)
      const resFnErr = createMockRes()
      await mw(
        {
          user: { id: 'u-1' },
          ip: '127.0.0.1',
          id: 'req-1',
          body: { functionName: 'myFn', args: { organizationId: 'org-1' } },
        } as any,
        resFnErr,
        sinon.stub()
      )
      assert.isTrue(resFnErr.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(resFnErr.json.calledOnceWith(fnErr))
      assert.equal(warn.callCount, 1)

      // 4. Execute function: authorize returns Deny -> 401 Not authorized
      authorize.onCall(1).resolves({ action: PolicyAction.Deny })
      const resFnDeny = createMockRes()
      await mw(
        {
          user: { id: 'u-1' },
          body: { functionName: 'myFn', args: {} },
        } as any,
        resFnDeny,
        sinon.stub()
      )
      assert.isTrue(resFnDeny.status.calledOnceWith(NOT_AUTHORIZED))

      // 5. Execute function: authorize returns Allow -> next()
      authorize.onCall(2).resolves({ action: PolicyAction.Allow })
      const nextFnAllow = sinon.stub()
      await mw(
        {
          user: { id: 'u-1' },
          body: { functionName: 'myFn', args: {} },
        } as any,
        createMockRes(),
        nextFnAllow
      )
      assert.isTrue(nextFnAllow.calledOnce)

      // 6. Execute feature: authorize returns error object -> 401 + warn
      const featErr = createErrorObject('AUTHZ_FEAT_ERR', 'bad')
      authorize.onCall(3).resolves(featErr)
      const resFeatErr = createMockRes()
      await mw(
        {
          user: { id: 'u-1' },
          body: {
            toolName: 'execute_feature',
            domain: 'billing',
            featureName: 'getInvoice',
          },
        } as any,
        resFeatErr,
        sinon.stub()
      )
      assert.isTrue(resFeatErr.status.calledOnceWith(NOT_AUTHORIZED))
      assert.isTrue(resFeatErr.json.calledOnceWith(featErr))
      assert.equal(warn.callCount, 2)

      // 7. Execute feature: authorize returns Allow -> next()
      authorize.onCall(4).resolves({ action: PolicyAction.Allow })
      const nextFeatAllow = sinon.stub()
      await mw(
        {
          user: { id: 'u-1' },
          body: {
            toolName: 'execute_feature',
            domain: 'billing',
            featureName: 'getInvoice',
          },
        } as any,
        createMockRes(),
        nextFeatAllow
      )
      assert.isTrue(nextFeatAllow.calledOnce)

      // 8. Execute model payload -> falls through to next()
      const nextModel = sinon.stub()
      await mw(
        {
          user: { id: 'u-1' },
          body: { toolName: 'model_save', action: 'save' },
        } as any,
        createMockRes(),
        nextModel
      )
      assert.isTrue(nextModel.calledOnce)
    })
  })
})
