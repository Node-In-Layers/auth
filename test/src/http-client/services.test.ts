import { assert } from 'chai'
import { describe, it } from 'mocha'
import sinon from 'sinon'
import {
  AxiosError,
  type AxiosAdapter,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from 'axios'
import {
  getFunctionLoggingOptions,
  type ServicesContext,
} from '@node-in-layers/core'
import { createMtlsHttpsAgent } from '../../../src/http-client/libs/mtls.js'
import { create } from '../../../src/http-client/services.js'
import {
  AuthMethodType,
  RefreshStrategy,
  type HttpClientDomainConfigValue,
} from '../../../src/http-client/types.js'
import { AuthNamespace } from '../../../src/types.js'

const createStubLogger = () => {
  const inner = {
    trace: sinon.stub(),
    debug: sinon.stub(),
    info: sinon.stub(),
    warn: sinon.stub(),
    error: sinon.stub(),
  }
  return {
    inner,
    layerLogger: {
      ...inner,
      getInnerLogger: sinon.stub().returns(inner),
    },
  }
}

const makeAxiosResponse = <T>(
  config: InternalAxiosRequestConfig,
  data: T,
  status = 200
): AxiosResponse<T> => ({
  data,
  status,
  statusText: status === 200 ? 'OK' : 'Error',
  headers: {},
  config,
})

const make401Error = (config: InternalAxiosRequestConfig): AxiosError =>
  new AxiosError(
    'Unauthorized',
    'ERR_BAD_REQUEST',
    config,
    undefined,
    makeAxiosResponse(config, { message: 'Unauthorized' }, 401)
  )

const createServicesContext = (domainConfig?: HttpClientDomainConfigValue) => {
  const loggerBundle = createStubLogger()
  const context = {
    config: {
      systemName: 'test-system',
      environment: 'test',
      ...(domainConfig ? { [AuthNamespace.HttpClient]: domainConfig } : {}),
    },
    log: loggerBundle.layerLogger,
  } as unknown as ServicesContext<any>
  return {
    context,
    logger: loggerBundle.inner,
  }
}

describe('/src/http-client/services.ts', () => {
  describe('#create()', () => {
    it('should auto-authenticate on first request and attach formatted Authorization header', async () => {
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          access_token: 'tok-initial',
          refresh_token: 'ref-1',
          expires_in: 3600,
        })
      )
      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          authHeader: config.headers.get('Authorization'),
        })
      )

      const { context } = createServicesContext()
      const services = create(context)
      const client = services.createClient({
        baseUrl: 'https://api.example.com',
        http: {
          axiosConfig: { adapter: apiAdapter },
        },
        login: {
          baseUrl: 'https://auth.example.com',
          path: '/oauth/token',
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.UsernamePassword,
            username: 'svc',
            password: 'pw',
          },
        },
      })

      const first = await client.http.get('/orders')
      const second = await client.http.get('/orders/2')

      assert.equal(first.data.authHeader, 'Bearer tok-initial')
      assert.equal(second.data.authHeader, 'Bearer tok-initial')
      assert.equal(authAdapter.callCount, 1)
      assert.equal(apiAdapter.callCount, 2)
      client.dispose()
    })

    it('should create isolated clients for multiple external systems (systemA, systemB)', async () => {
      const authAdapterA = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapterA.callsFake(async config =>
        makeAxiosResponse(config, { access_token: 'tok-a', expires_in: 3600 })
      )
      const apiAdapterA = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapterA.callsFake(async config =>
        makeAxiosResponse(config, { auth: config.headers.get('Authorization') })
      )
      const apiAdapterB = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapterB.callsFake(async config =>
        makeAxiosResponse(config, { apiKey: config.headers.get('X-API-Key') })
      )

      const { context } = createServicesContext()
      const services = create(context)

      const clientA = services.createClient({
        baseUrl: 'https://a.example.com',
        http: { axiosConfig: { adapter: apiAdapterA } },
        login: {
          path: '/oauth/token',
          axiosConfig: { adapter: authAdapterA },
          method: {
            type: AuthMethodType.ClientCredentials,
            clientId: 'cid-a',
            clientSecret: 'csec-a',
          },
        },
      })
      const clientB = services.createClient({
        baseUrl: 'https://b.example.com',
        http: { axiosConfig: { adapter: apiAdapterB } },
        authorization: {
          header: 'X-API-Key',
          formatHeader: token => token,
        },
        login: {
          method: {
            type: AuthMethodType.ApiKey,
            apiKey: 'key-b',
            exchangeForToken: false,
          },
        },
      })

      const [resA, resB] = await Promise.all([
        clientA.http.get('/resource-a'),
        clientB.http.get('/resource-b'),
      ])

      assert.equal(resA.data.auth, 'Bearer tok-a')
      assert.equal(resB.data.apiKey, 'key-b')
      assert.equal(clientA.getState()?.accessToken, 'tok-a')
      assert.equal(clientB.getState()?.accessToken, 'key-b')
      clientA.dispose()
      clientB.dispose()
    })

    it('should refresh on-request when token is near expiry and coalesce concurrent refreshes', async () => {
      const clock = sinon.useFakeTimers({ now: 1_700_000_000_000 })
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.onCall(0).callsFake(async config =>
        makeAxiosResponse(config, {
          token: 'tok-1',
          refreshToken: 'ref-1',
          expiresIn: 100,
        })
      )
      authAdapter.onCall(1).callsFake(async config =>
        makeAxiosResponse(config, {
          token: 'tok-2',
          refreshToken: 'ref-2',
          expiresIn: 3600,
        })
      )
      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          authHeader: config.headers.get('Authorization'),
        })
      )

      const { context } = createServicesContext()
      const services = create(context)
      const client = services.createClient({
        baseUrl: 'https://api.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        login: {
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.UsernamePassword,
            username: 'svc',
            password: 'pw',
          },
        },
        refresh: {
          bufferMs: 30_000,
        },
      })

      return Promise.resolve()
        .then(async () => {
          const initial = await client.http.get('/items')
          assert.equal(initial.data.authHeader, 'Bearer tok-1')

          // Advance into the refresh buffer (75s into 100s TTL with 30s buffer)
          clock.tick(75_000)

          // Two parallel requests should trigger ONLY ONE refresh call (single-flight)
          const [resA, resB] = await Promise.all([
            client.http.get('/items/a'),
            client.http.get('/items/b'),
          ])

          assert.equal(resA.data.authHeader, 'Bearer tok-2')
          assert.equal(resB.data.authHeader, 'Bearer tok-2')
          assert.equal(authAdapter.callCount, 2)
        })
        .finally(() => {
          client.dispose()
          clock.restore()
        })
    })

    it('should explode and clear state when refresh fails', async () => {
      const clock = sinon.useFakeTimers({ now: 1_700_000_000_000 })
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.onCall(0).callsFake(async config =>
        makeAxiosResponse(config, {
          accessToken: 'tok-1',
          refreshToken: 'ref-1',
          expiresIn: 60,
        })
      )
      authAdapter.onCall(1).rejects(new Error('Refresh endpoint 500'))

      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.callsFake(async config =>
        makeAxiosResponse(config, { ok: true })
      )

      const { context, logger } = createServicesContext()
      const services = create(context)
      const client = services.createClient({
        baseUrl: 'https://api.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        login: {
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.UsernamePassword,
            username: 'svc',
            password: 'pw',
          },
        },
        refresh: {
          bufferMs: 10_000,
        },
      })

      return Promise.resolve()
        .then(async () => {
          await client.http.get('/items')
          clock.tick(55_000)

          const error = await client.http.get('/items').then(
            () => undefined,
            err => err as Error
          )
          assert.isDefined(error)
          assert.include(error?.message ?? '', 'Refresh endpoint 500')
          assert.isUndefined(client.getState())
          assert.isAbove(logger.error.callCount, 0)
        })
        .finally(() => {
          client.dispose()
          clock.restore()
        })
    })

    it('should retry once on 401 after refreshing token and explode if second 401 occurs', async () => {
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.onCall(0).callsFake(async config =>
        makeAxiosResponse(config, {
          accessToken: 'tok-stale',
          refreshToken: 'ref-1',
          expiresIn: 3600,
        })
      )
      authAdapter.onCall(1).callsFake(async config =>
        makeAxiosResponse(config, {
          accessToken: 'tok-fresh',
          refreshToken: 'ref-2',
          expiresIn: 3600,
        })
      )

      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.onCall(0).callsFake(async config => {
        return Promise.reject(make401Error(config))
      })
      apiAdapter.onCall(1).callsFake(async config =>
        makeAxiosResponse(config, {
          authHeader: config.headers.get('Authorization'),
        })
      )

      const { context } = createServicesContext()
      const services = create(context)
      const client = services.createClient({
        baseUrl: 'https://api.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        login: {
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.UsernamePassword,
            username: 'svc',
            password: 'pw',
          },
        },
      })

      const response = await client.http.get('/protected')
      assert.equal(response.data.authHeader, 'Bearer tok-fresh')
      assert.equal(authAdapter.callCount, 2)
      assert.equal(apiAdapter.callCount, 2)
      client.dispose()

      // Verify persistent 401 does NOT infinite-loop
      const loopingApiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      loopingApiAdapter.callsFake(async config =>
        Promise.reject(make401Error(config))
      )
      const loopingAuthAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      loopingAuthAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          accessToken: 'tok-any',
          refreshToken: 'ref-any',
          expiresIn: 3600,
        })
      )
      const isolated = services.createClient({
        baseUrl: 'https://api.example.com',
        http: { axiosConfig: { adapter: loopingApiAdapter } },
        login: {
          axiosConfig: { adapter: loopingAuthAdapter },
          method: {
            type: AuthMethodType.UsernamePassword,
            username: 'svc',
            password: 'pw',
          },
        },
      })
      const loopErr = await isolated.http.get('/always-401').then(
        () => undefined,
        err => err as AxiosError
      )
      assert.equal(loopErr?.response?.status, 401)
      assert.equal(loopingApiAdapter.callCount, 2)
      isolated.dispose()
    })

    it('should proactively refresh on a background timer when RefreshStrategy.Background is configured', async () => {
      const clock = sinon.useFakeTimers({ now: 1_700_000_000_000 })
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.onCall(0).callsFake(async config =>
        makeAxiosResponse(config, {
          accessToken: 'tok-bg-1',
          refreshToken: 'ref-bg-1',
          expiresIn: 120,
        })
      )
      authAdapter.onCall(1).callsFake(async config =>
        makeAxiosResponse(config, {
          accessToken: 'tok-bg-2',
          refreshToken: 'ref-bg-2',
          expiresIn: 3600,
        })
      )

      const { context } = createServicesContext()
      const services = create(context)
      const client = services.createClient({
        baseUrl: 'https://api.example.com',
        login: {
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.ClientCredentials,
            clientId: 'cid',
            clientSecret: 'csec',
          },
        },
        refresh: {
          strategy: RefreshStrategy.Background,
          bufferMs: 20_000,
        },
      })

      return Promise.resolve()
        .then(async () => {
          const initial = await client.authenticate({})
          assert.equal(initial.accessToken, 'tok-bg-1')

          // 120s TTL - 20s buffer = 100s delay
          await clock.tickAsync(100_000)

          const refreshed = client.getState()
          assert.equal(refreshed?.accessToken, 'tok-bg-2')
          assert.equal(authAdapter.callCount, 2)
        })
        .finally(() => {
          client.dispose()
          clock.restore()
        })
    })

    it('should support frontend flow: runtime login, custom header formatting, setState, and logout', async () => {
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          token: 'fe-token',
          expiresAt: '2099-01-01T00:00:00.000Z',
        })
      )
      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          sessionHeader: config.headers.get('X-Auth-Token'),
        })
      )

      const { context } = createServicesContext()
      const services = create(context)
      const client = services.createClient({
        baseUrl: 'https://backend.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        authorization: {
          header: 'X-Auth-Token',
          formatHeader: token => `Custom ${token}`,
        },
        login: {
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.UsernamePassword,
          },
        },
      })

      // Before login, unauthenticated request should explode
      const preLoginErr = await client.http.get('/profile').then(
        () => undefined,
        err => err as Error
      )
      assert.isDefined(preLoginErr)
      assert.include(preLoginErr?.message ?? '', 'not authenticated')

      // Interactive frontend login with runtime credentials
      await client.authenticate({ username: 'jane', password: 'secret' })
      const profile = await client.http.get('/profile')
      assert.equal(profile.data.sessionHeader, 'Custom fe-token')

      // Logout clears state
      client.logout()
      assert.isUndefined(client.getState())

      // Manual session hydration via setState works cleanly
      client.setState({
        accessToken: 'restored-token',
        expiresAt: '2099-01-01T00:00:00.000Z',
      })
      const restoredRes = await client.http.get('/profile')
      assert.equal(restoredRes.data.sessionHeader, 'Custom restored-token')

      // Passing null to setState clears state
      client.setState(null)
      assert.isUndefined(client.getState())
      client.dispose()
    })

    it('should support mTLS client_certificate strategy with custom login.headers, form-urlencoded body, and shared httpsAgent', async () => {
      const mtlsAgent = createMtlsHttpsAgent({
        cert: '-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----',
        key: '-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----',
        rejectUnauthorized: false,
      })
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          access_token: 'mtls-jwt',
          expires_in: 300,
        })
      )
      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          authHeader: config.headers.get('Authorization'),
          agent: config.httpsAgent,
        })
      )

      const { context } = createServicesContext()
      const services = create(context)
      const client = services.createClient({
        baseUrl: 'https://mtls-api.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        login: {
          path: 'https://whatever/token',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-Login-Only': 'initial',
          },
          axiosConfig: { adapter: authAdapter },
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

      const res = await client.http.get('/secure-data')
      const authReqConfig = authAdapter.firstCall.args[0]

      assert.equal(res.data.authHeader, 'Bearer mtls-jwt')
      assert.strictEqual(res.data.agent, mtlsAgent)
      assert.strictEqual(authReqConfig.httpsAgent, mtlsAgent)
      assert.equal(authReqConfig.url, 'https://whatever/token')
      assert.equal(
        authReqConfig.headers.get('Content-Type'),
        'application/x-www-form-urlencoded'
      )
      assert.equal(authReqConfig.headers.get('X-Login-Only'), 'initial')
      const serializedParams = new URLSearchParams(String(authReqConfig.data))
      assert.equal(serializedParams.get('grant_type'), 'password')
      assert.equal(serializedParams.get('client_id'), 'npe-direct-grant')
      assert.equal(serializedParams.get('scope'), 'openid profile email')
      client.dispose()
    })

    it('should support Custom auth method for arbitrary auth providers', async () => {
      const customAuth = sinon.stub().resolves({
        accessToken: 'custom-tok-1',
        expiresIn: 60,
      })
      const customRefresh = sinon.stub().resolves({
        accessToken: 'custom-tok-2',
        expiresIn: 3600,
      })
      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          auth: config.headers.get('Authorization'),
        })
      )

      const { context } = createServicesContext()
      const services = create(context)

      const customClient = services.createClient({
        baseUrl: 'https://custom.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        login: {
          method: {
            type: AuthMethodType.Custom,
            authenticate: customAuth,
            refresh: customRefresh,
          },
        },
      })

      const first = await customClient.http.get('/ping')
      assert.equal(first.data.auth, 'Bearer custom-tok-1')
      await customClient.refresh()
      const second = await customClient.http.get('/ping')
      assert.equal(second.data.auth, 'Bearer custom-tok-2')
      customClient.dispose()
    })

    it('should re-authenticate automatically when token expires and no refresh token exists', async () => {
      const clock = sinon.useFakeTimers({ now: 1_700_000_000_000 })
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.onCall(0).callsFake(async config =>
        makeAxiosResponse(config, {
          access_token: 'cc-tok-1',
          expires_in: 100,
        })
      )
      authAdapter.onCall(1).callsFake(async config =>
        makeAxiosResponse(config, {
          access_token: 'cc-tok-2',
          expires_in: 3600,
        })
      )
      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          auth: config.headers.get('Authorization'),
        })
      )

      const { context } = createServicesContext()
      const services = create(context)
      const client = services.createClient({
        baseUrl: 'https://api.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        login: {
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.ClientCredentials,
            clientId: 'cid',
            clientSecret: 'csec',
          },
        },
        refresh: {
          bufferMs: 20_000,
        },
      })

      return Promise.resolve()
        .then(async () => {
          const first = await client.http.get('/a')
          assert.equal(first.data.auth, 'Bearer cc-tok-1')
          clock.tick(85_000)
          const second = await client.http.get('/b')
          assert.equal(second.data.auth, 'Bearer cc-tok-2')
          assert.equal(authAdapter.callCount, 2)
        })
        .finally(() => {
          client.dispose()
          clock.restore()
        })
    })

    it('should attach default sanitizeLogging policy to createClient so secrets are never logged', () => {
      const { context } = createServicesContext()
      const services = create(context)

      const policy = getFunctionLoggingOptions(services.createClient)
      assert.isFunction(policy?.includeArgs)
      assert.isTrue(policy?.omitResponse)
      assert.deepEqual(
        (policy?.includeArgs as (arg: any) => unknown)({
          baseUrl: 'https://api.example.com',
          login: {
            baseUrl: 'https://auth.example.com',
            path: '/oauth/token',
            method: {
              type: AuthMethodType.ClientCredentials,
              clientId: 'cid',
              clientSecret: 'super-secret',
            },
          },
          refresh: {
            path: '/oauth/refresh',
            strategy: RefreshStrategy.Background,
          },
        }),
        {
          baseUrl: 'https://api.example.com',
          authBaseUrl: 'https://auth.example.com',
          loginPath: '/oauth/token',
          refreshPath: '/oauth/refresh',
          refreshStrategy: RefreshStrategy.Background,
          authMethodType: AuthMethodType.ClientCredentials,
        }
      )
    })

    it('should allow overriding createClient sanitizeLogging options via domain config', () => {
      const customIncludeArgs = ['baseUrl', 'login.path']
      const { context } = createServicesContext({
        logging: {
          createClient: {
            includeArgs: customIncludeArgs,
          },
        },
      })
      const services = create(context)

      const policy = getFunctionLoggingOptions(services.createClient)
      assert.deepEqual(policy?.includeArgs, customIncludeArgs)
      assert.isTrue(policy?.omitResponse)
    })

    it('should dispose all tracked clients, cancel background refresh timers, and remain idempotent when layer dispose() runs', async () => {
      const clock = sinon.useFakeTimers({ now: 1_700_000_000_000 })
      const authAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      authAdapter.callsFake(async config =>
        makeAxiosResponse(config, {
          access_token: 'bg-tok-1',
          refresh_token: 'bg-ref-1',
          expires_in: 120,
        })
      )
      const apiAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      apiAdapter.callsFake(async config =>
        makeAxiosResponse(config, { ok: true })
      )

      const { context } = createServicesContext()
      const services = create(context)

      const clientA = services.createClient({
        baseUrl: 'https://a.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        login: {
          path: '/token',
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.ApiKey,
            apiKey: 'k-a',
          },
        },
        refresh: {
          path: '/refresh',
          strategy: RefreshStrategy.Background,
          bufferMs: 30_000,
        },
      })

      const clientB = services.createClient({
        baseUrl: 'https://b.example.com',
        http: { axiosConfig: { adapter: apiAdapter } },
        login: {
          path: '/token',
          axiosConfig: { adapter: authAdapter },
          method: {
            type: AuthMethodType.ClientCredentials,
            clientId: 'cid',
            clientSecret: 'csec',
          },
        },
        refresh: {
          path: '/refresh',
          strategy: RefreshStrategy.Background,
          bufferMs: 30_000,
        },
      })

      await clientA.authenticate({})
      await clientB.authenticate({})
      assert.isDefined(clientA.getState())
      assert.isDefined(clientB.getState())
      const callsBeforeDispose = authAdapter.callCount

      // Manually disposing clientA removes it from tracking and is idempotent
      clientA.dispose()
      clientA.dispose()
      assert.isUndefined(clientA.getState())
      assert.isDefined(clientB.getState())

      // Layer dispose tears down remaining tracked clients (clientB) and cancels background timers
      services.dispose()
      services.dispose()
      assert.isUndefined(clientB.getState())

      // Advancing past refresh window must not fire any background refresh requests
      await clock.tickAsync(200_000)
      assert.equal(authAdapter.callCount, callsBeforeDispose)
      clock.restore()
    })

    it('should cover authenticate failure, non-Error throws, unauthenticated refresh, concurrent refresh dedupe, fallback re-auth, expired non-refreshable tokens, and background refresh failure', async () => {
      const { context } = createServicesContext()
      const services = create(context)

      // 1. No baseUrl, no login config, http.headers present; runtime authenticate error (Error & non-Error)
      const failingAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      failingAdapter.onCall(0).rejects(new Error('auth boom'))
      failingAdapter.onCall(1).callsFake(() => Promise.reject('raw-auth-err'))
      const bareClient = services.createClient({
        http: {
          headers: { 'x-app': '1' },
          axiosConfig: { adapter: failingAdapter },
        },
        login: { axiosConfig: { adapter: failingAdapter } },
      })
      const bareNoLogin = services.createClient({})
      assert.isDefined(bareNoLogin.http)
      bareNoLogin.dispose()

      const err1 = await bareClient
        .authenticate({ credentials: { u: '1' } })
        .then(
          () => undefined,
          e => e as Error
        )
      assert.equal(err1?.message, 'auth boom')

      const err2 = await bareClient
        .authenticate({ credentials: { u: '1' } })
        .then(
          () => undefined,
          e => e as Error
        )
      assert.equal(err2?.message, 'Failed to authenticate HTTP client')

      // Refresh while unauthenticated
      const errUnauthRefresh = await bareClient.refresh().then(
        () => undefined,
        e => e as Error
      )
      assert.match(errUnauthRefresh?.message || '', /not authenticated/)

      // Expired token that cannot be refreshed or re-authenticated
      bareClient.setState({
        accessToken: 'expired-tok',
        expiresAtMs: Date.now() - 10_000,
      })
      const errExpired = await bareClient.ensureAuthenticated().then(
        () => undefined,
        e => e as Error
      )
      assert.match(errExpired?.message || '', /expired and cannot be refreshed/)
      bareClient.dispose()

      // 2. Concurrent authenticate & refresh deduplication + non-Error refresh failure
      let resolveAuth!: (val: any) => void
      let resolveRefresh!: (val: any) => void
      const dedupeAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      dedupeAdapter.onCall(0).callsFake(
        config =>
          new Promise(resolve => {
            resolveAuth = () =>
              resolve(
                makeAxiosResponse(config, {
                  access_token: 'authed-tok',
                  refresh_token: 'ref-1',
                })
              )
          })
      )
      dedupeAdapter.onCall(1).callsFake(
        config =>
          new Promise(resolve => {
            resolveRefresh = () =>
              resolve(
                makeAxiosResponse(config, {
                  access_token: 'refreshed-tok',
                  refresh_token: 'ref-2',
                })
              )
          })
      )
      dedupeAdapter
        .onCall(2)
        .callsFake(() => Promise.reject('raw-refresh-error'))

      const dedupeClient = services.createClient({
        baseUrl: 'https://api.example.com',
        login: {
          axiosConfig: { adapter: dedupeAdapter },
          method: { type: AuthMethodType.ApiKey, apiKey: 'k-dedupe' },
        },
        refresh: { fallbackToAuthenticateOnFailure: false },
      })
      const a1 = dedupeClient.authenticate({})
      const a2 = dedupeClient.authenticate({})
      await Promise.resolve()
      await Promise.resolve()
      resolveAuth(undefined)
      const [ar1, ar2] = await Promise.all([a1, a2])
      assert.equal(ar1.accessToken, 'authed-tok')
      assert.equal(ar2.accessToken, 'authed-tok')
      assert.equal(dedupeAdapter.callCount, 1)

      const p1 = dedupeClient.refresh()
      const p2 = dedupeClient.refresh()
      await Promise.resolve()
      await Promise.resolve()
      resolveRefresh(undefined)
      const [r1, r2] = await Promise.all([p1, p2])
      assert.equal(r1.accessToken, 'refreshed-tok')
      assert.equal(r2.accessToken, 'refreshed-tok')
      assert.equal(dedupeAdapter.callCount, 2)

      const rawRefreshErr = await dedupeClient.refresh().then(
        () => undefined,
        e => e as Error
      )
      assert.equal(
        rawRefreshErr?.message,
        'Failed to refresh HTTP client token'
      )
      dedupeClient.dispose()

      // 3. Fallback to re-authenticate on refresh failure
      const fallbackAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      fallbackAdapter.onCall(0).rejects(new Error('refresh failed'))
      fallbackAdapter.onCall(1).callsFake(async config =>
        makeAxiosResponse(config, {
          access_token: 'reauthed-tok',
        })
      )
      const fallbackClient = services.createClient({
        baseUrl: 'https://api.example.com',
        login: {
          axiosConfig: { adapter: fallbackAdapter },
          method: {
            type: AuthMethodType.ApiKey,
            apiKey: 'k-1',
          },
        },
        refresh: {
          fallbackToAuthenticateOnFailure: true,
        },
      })
      fallbackClient.setState({ accessToken: 'old', refreshToken: 'bad-ref' })
      const fallbackRes = await fallbackClient.refresh()
      assert.equal(fallbackRes.accessToken, 'reauthed-tok')
      fallbackClient.dispose()

      // 4. Background refresh: no expiresAtMs returns early, and failed background refresh invokes onError
      const clock = sinon.useFakeTimers({ now: 1_700_000_000_000 })
      const onError = sinon.stub()
      const bgAdapter = sinon.stub<Parameters<AxiosAdapter>>()
      bgAdapter.onCall(0).callsFake(async config =>
        makeAxiosResponse(config, {
          access_token: 'no-exp-tok',
        })
      )
      bgAdapter.onCall(1).callsFake(async config =>
        makeAxiosResponse(config, {
          access_token: 'exp-tok',
          refresh_token: 'bg-ref',
          expires_in: 120,
        })
      )
      bgAdapter.onCall(2).rejects(new Error('bg refresh failed'))

      const bgClient = services.createClient({
        baseUrl: 'https://api.example.com',
        login: {
          axiosConfig: { adapter: bgAdapter },
          method: {
            type: AuthMethodType.ApiKey,
            apiKey: 'k-bg',
          },
        },
        refresh: {
          strategy: RefreshStrategy.Background,
          bufferMs: 30_000,
          fallbackToAuthenticateOnFailure: false,
          onError,
        },
      })

      try {
        await bgClient.authenticate({})
        await bgClient.authenticate({})
        await clock.tickAsync(100_000)
        assert.equal(onError.callCount, 1)
      } finally {
        bgClient.dispose()
        clock.restore()
      }
    })
  })
})
