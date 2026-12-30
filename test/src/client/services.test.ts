import { assert } from 'chai'
import sinon from 'sinon'
import {
  getFunctionLoggingOptions,
  ServicesContext,
} from '@node-in-layers/core'
import axios, { AxiosInstance } from 'axios'
import { z } from 'zod'
import { AuthNamespace } from '../../../src/types.js'
import { create } from '../../../src/client/services.js'
import { ClientAuthState } from '../../../src/client/types.js'

const makeStubAxiosInstance = (post: sinon.SinonStub): AxiosInstance =>
  ({
    post,
    request: sinon.stub(),
    interceptors: {
      request: { use: sinon.stub().returns(1), eject: sinon.stub() },
      response: { use: sinon.stub().returns(1), eject: sinon.stub() },
    },
  }) as unknown as AxiosInstance

describe('/src/client/services.ts', () => {
  describe('#create()', () => {
    afterEach(() => {
      sinon.restore()
    })

    it('should login and expose auth state', async () => {
      const post = sinon.stub()
      post.resolves({
        data: {
          token: 'token-1',
          refreshToken: 'refresh-1',
          loginApproach: 'oidc',
          user: {
            id: 'u1',
          },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))
      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
        },
      } as ServicesContext)

      const actual = await services.login({
        oidcAuth: {
          token: 'oidc-token',
        },
      })
      const auth = await services.getAuth()

      assert.equal(actual.token, 'token-1')
      assert.equal(actual.refreshToken, 'refresh-1')
      assert.equal(auth?.key, 'token-1')
      assert.equal(auth?.header, 'Authorization')
    })

    it('should refresh tokens from stored refresh token', async () => {
      const post = sinon.stub()
      post.onCall(0).resolves({
        data: {
          token: 'token-1',
          refreshToken: 'refresh-1',
          loginApproach: 'basic',
          user: {
            id: 'u1',
          },
        },
      })
      post.onCall(1).resolves({
        data: {
          token: 'token-2',
          refreshToken: 'refresh-2',
          user: {
            id: 'u1',
          },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))
      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
        },
      } as ServicesContext)

      await services.login({
        basicAuth: {
          identifier: 'someone@example.com',
          password: 'password',
        },
      })
      const actual = await services.refresh({})
      const auth = await services.getAuth()

      assert.equal(actual.token, 'token-2')
      assert.equal(actual.refreshToken, 'refresh-2')
      assert.equal(auth?.key, 'token-2')
    })

    it('should support explicit refreshToken override in refresh()', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'token-from-explicit',
          refreshToken: 'refresh-next',
          user: {
            id: 'u1',
          },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))
      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
        },
      } as ServicesContext)

      const actual = await services.refresh({
        refreshToken: 'explicit-refresh-tok',
      })
      assert.equal(actual.token, 'token-from-explicit')
      assert.equal(actual.refreshToken, 'refresh-next')
      assert.deepEqual(post.firstCall.args[1], {
        refreshToken: 'explicit-refresh-tok',
      })
    })

    it('should throw when refresh is called without available token', async () => {
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(sinon.stub()))
      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
        },
      } as ServicesContext)

      const actualError = await services.refresh({}).then(
        () => undefined,
        error => error as Error
      )

      assert.isDefined(actualError)
      assert.match(
        actualError?.message || '',
        /No refresh token available\. Call login first or pass refreshToken\./u
      )
    })

    it('should set and clear state manually', async () => {
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(sinon.stub()))
      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
        },
      } as ServicesContext)
      const state: ClientAuthState = {
        token: 'manual-token',
        refreshToken: 'manual-refresh',
        header: 'X-Custom-Auth',
        formatter: key => `Custom ${key}`,
      }

      await services.setState(state)
      const authBefore = await services.getAuth()
      await services.logout()
      const authAfter = await services.getAuth()

      assert.equal(authBefore?.key, 'manual-token')
      assert.equal(authBefore?.header, 'X-Custom-Auth')
      assert.equal(authBefore?.formatter?.('abc'), 'Custom abc')
      assert.isUndefined(authAfter)

      await services.setState(state)
      await services.setState(null)
      assert.isUndefined(await services.getState())
    })

    it('should use loginPropsSchema override from config', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'custom-token',
          refreshToken: 'custom-refresh',
          loginApproach: 'custom',
          user: {
            id: 'u1',
          },
        },
      })
      const context = {
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
          [AuthNamespace.Api]: {
            authentication: {
              loginPropsSchema: z.object({
                customToken: z.string(),
              }),
            },
          },
        },
      } as ServicesContext
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))
      const services = create(context)

      const actual = await services.login({
        customToken: 'abc123',
      })

      assert.equal(actual.token, 'custom-token')
      assert.equal(post.callCount, 1)
    })

    it('should resolve oauth client credentials from oauth root config', async () => {
      const post = sinon.stub().resolves({
        data: {
          access_token: 'oauth-token',
          expires_in: 300,
        },
      })
      const context = {
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
          [AuthNamespace.Api]: {
            authentication: {
              oauth: {
                tokenEndpoint: 'https://oauth.example/token',
                clientId: 'oauth-client-id',
                clientSecret: 'oauth-client-secret',
                scopes: ['scope-a'],
                clientCredentials: {
                  enabled: true,
                },
              },
            },
          },
        },
      } as ServicesContext
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))
      const services = create(context)

      const actual = await services.getAuth()

      assert.equal(actual?.key, 'oauth-token')
      assert.equal(post.callCount, 1)
      assert.equal(post.firstCall.args[0], 'https://oauth.example/token')
    })

    it('should login({}) using configured credentials.sharedSecretAuth', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'shared-token',
          refreshToken: 'shared-refresh',
          loginApproach: 'sharedSecret',
          user: {
            id: 'service-u1',
            email: 'worker@example.com',
            firstName: 'Worker',
            lastName: 'Service',
            enabled: true,
          },
        },
      })
      const context = {
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
            credentials: {
              sharedSecretAuth: {
                secret: 'top-secret',
                serviceName: 'worker',
              },
            },
          },
        },
      } as ServicesContext
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))
      const services = create(context)

      const loginResult = await services.login({})
      const auth = await services.getAuth()

      assert.equal(loginResult.token, 'shared-token')
      assert.equal(loginResult.user.id, 'service-u1')
      assert.equal(auth?.key, 'shared-token')
      assert.equal(post.callCount, 1)
      assert.deepEqual(post.firstCall.args[1], {
        sharedSecretAuth: {
          secret: 'top-secret',
          serviceName: 'worker',
        },
      })
    })

    it('should login({}) using configured credentials.oauth clientCredentials and return uniform user', async () => {
      const post = sinon.stub().resolves({
        data: {
          access_token: 'oauth-token',
          expires_in: 300,
        },
      })
      const context = {
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
            credentials: {
              oauth: {
                tokenEndpoint: 'https://oauth.example/token',
                clientId: 'oauth-worker',
                clientSecret: 'oauth-secret',
                scopes: ['read:all'],
                clientCredentials: {
                  enabled: true,
                },
              },
            },
          },
        },
      } as ServicesContext
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))
      const services = create(context)

      const loginResult = await services.login({})
      const auth = await services.getAuth()

      assert.equal(loginResult.token, 'oauth-token')
      assert.equal(loginResult.loginApproach, 'oauth2')
      assert.equal(loginResult.user.id, 'oauth-worker')
      assert.isUndefined(loginResult.refreshToken)
      assert.equal(auth?.key, 'oauth-token')
      assert.equal(post.callCount, 1)
    })

    it('should use framework-provided http-client services when registered in context.services', async () => {
      const fakeHttpClientHandle = {
        http: makeStubAxiosInstance(sinon.stub()),
        authenticate: sinon.stub().resolves({
          accessToken: 'from-framework-http-client',
          refreshToken: 'ref-fw',
          metadata: {
            user: { id: 'u-fw' },
            loginApproach: 'basic',
          },
        }),
        refresh: sinon.stub(),
        ensureAuthenticated: sinon.stub(),
        getState: sinon.stub().returns(undefined),
        setState: sinon.stub(),
        logout: sinon.stub(),
        dispose: sinon.stub(),
      }
      const createClientStub = sinon.stub().returns(fakeHttpClientHandle)
      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
        },
        services: {
          [AuthNamespace.HttpClient]: {
            createClient: createClientStub,
          },
        },
      } as unknown as ServicesContext)

      const res = await services.login({
        basicAuth: { identifier: 'a@b.com', password: 'pw' },
      })

      assert.equal(createClientStub.callCount, 1)
      assert.equal(res.token, 'from-framework-http-client')
      assert.equal(res.user.id, 'u-fw')
    })

    it('should allow creating an isolated separate client via services.createClient()', async () => {
      const post = sinon.stub()
      post.onCall(0).resolves({
        data: {
          token: 'default-token',
          loginApproach: 'apiKey',
          user: { id: 'default-u' },
        },
      })
      post.onCall(1).resolves({
        data: {
          token: 'secondary-token',
          loginApproach: 'sharedSecret',
          user: { id: 'secondary-u' },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))

      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://primary.example.com',
            credentials: {
              apiKeyAuth: { key: 'k-primary' },
            },
          },
        },
      } as ServicesContext)

      const secondary = services.createClient({
        baseUrl: 'https://secondary.example.com',
        credentials: {
          sharedSecretAuth: { secret: 's-secondary' },
        },
      })

      const primaryLogin = await services.login({})
      const secondaryLogin = await secondary.login({})

      assert.equal(primaryLogin.token, 'default-token')
      assert.equal(secondaryLogin.token, 'secondary-token')
      assert.equal((await services.getAuth())?.key, 'default-token')
      assert.equal((await secondary.getAuth())?.key, 'secondary-token')
      secondary.dispose()
    })

    it('should attach sanitizeLogging policies to sensitive client service functions', () => {
      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
        },
      } as ServicesContext)

      const loginPolicy = getFunctionLoggingOptions(services.login)
      const refreshPolicy = getFunctionLoggingOptions(services.refresh)
      const getAuthPolicy = getFunctionLoggingOptions(services.getAuth)
      const getStatePolicy = getFunctionLoggingOptions(services.getState)
      const setStatePolicy = getFunctionLoggingOptions(services.setState)
      const createClientPolicy = getFunctionLoggingOptions(
        services.createClient
      )

      assert.isTrue(loginPolicy?.omitArgs)
      assert.isFunction(loginPolicy?.includeResponse)
      assert.deepEqual(
        (loginPolicy?.includeResponse as (r: any) => unknown)({
          token: 'secret-jwt',
          refreshToken: 'secret-ref',
          loginApproach: 'basic',
          user: { id: 'u1' },
        }),
        {
          userId: 'u1',
          loginApproach: 'basic',
          hasRefreshToken: true,
        }
      )

      assert.isTrue(refreshPolicy?.omitArgs)
      assert.isFunction(refreshPolicy?.includeResponse)
      assert.isFunction(getAuthPolicy?.includeResponse)
      assert.isFunction(getStatePolicy?.includeResponse)
      assert.isFunction(setStatePolicy?.includeArgs)
      assert.isTrue(setStatePolicy?.omitResponse)
      assert.isFunction(createClientPolicy?.includeArgs)
      assert.isTrue(createClientPolicy?.omitResponse)
    })

    it('should dispose default and standalone client handles cleanly when layer dispose() runs', async () => {
      const ejectReqDefault = sinon.stub()
      const ejectResDefault = sinon.stub()
      const ejectReqSecondary = sinon.stub()
      const ejectResSecondary = sinon.stub()

      const makeTrackedAxios = (
        post: sinon.SinonStub,
        ejectReq: sinon.SinonStub,
        ejectRes: sinon.SinonStub
      ): AxiosInstance =>
        ({
          post,
          request: sinon.stub(),
          interceptors: {
            request: { use: sinon.stub().returns(11), eject: ejectReq },
            response: { use: sinon.stub().returns(22), eject: ejectRes },
          },
        }) as unknown as AxiosInstance

      const post = sinon.stub()
      post.onCall(0).resolves({
        data: {
          token: 'default-tok',
          loginApproach: 'apiKey',
          user: { id: 'u-1' },
        },
      })
      post.onCall(1).resolves({
        data: {
          token: 'secondary-tok',
          loginApproach: 'apiKey',
          user: { id: 'u-2' },
        },
      })

      const createStub = sinon.stub(axios, 'create')
      // http-client creates authHttpClient then http for each client
      createStub
        .onCall(0)
        .returns(makeTrackedAxios(post, sinon.stub(), sinon.stub()))
      createStub
        .onCall(1)
        .returns(makeTrackedAxios(post, ejectReqDefault, ejectResDefault))
      createStub
        .onCall(2)
        .returns(makeTrackedAxios(post, sinon.stub(), sinon.stub()))
      createStub
        .onCall(3)
        .returns(makeTrackedAxios(post, ejectReqSecondary, ejectResSecondary))

      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
            credentials: { apiKeyAuth: { key: 'k-1' } },
          },
        },
      } as ServicesContext)

      await services.login({})
      const secondary = services.createClient({
        baseUrl: 'https://other.example.com',
        credentials: { apiKeyAuth: { key: 'k-2' } },
      })
      await secondary.login({})

      assert.equal((await services.getState())?.token, 'default-tok')
      assert.equal((await secondary.getState())?.token, 'secondary-tok')

      services.dispose()
      services.dispose()

      assert.isUndefined(await secondary.getState())
      assert.equal(ejectReqDefault.callCount, 1)
      assert.equal(ejectResDefault.callCount, 1)
      assert.equal(ejectReqSecondary.callCount, 1)
      assert.equal(ejectResSecondary.callCount, 1)
    })

    it('should dispose framework-provided http-client handles when layer dispose() runs', async () => {
      const disposePrimary = sinon.stub()
      const disposeSecondary = sinon.stub()
      const makeHandle = (disposeStub: sinon.SinonStub) => ({
        http: makeStubAxiosInstance(sinon.stub()),
        authenticate: sinon.stub().resolves({
          accessToken: 'tok',
          metadata: { user: { id: 'u1' }, loginApproach: 'basic' },
        }),
        refresh: sinon.stub(),
        ensureAuthenticated: sinon.stub(),
        getState: sinon.stub().returns(undefined),
        setState: sinon.stub(),
        logout: sinon.stub(),
        dispose: disposeStub,
      })

      const createClientStub = sinon.stub()
      createClientStub.onCall(0).returns(makeHandle(disposePrimary))
      createClientStub.onCall(1).returns(makeHandle(disposeSecondary))

      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
          },
        },
        services: {
          [AuthNamespace.HttpClient]: {
            createClient: createClientStub,
          },
        },
      } as unknown as ServicesContext)

      await services.login({
        basicAuth: { identifier: 'a@b.com', password: 'pw' },
      })
      const secondary = services.createClient({
        baseUrl: 'https://other.example.com',
      })
      secondary.dispose()
      assert.equal(disposeSecondary.callCount, 1)

      services.dispose()
      assert.equal(disposePrimary.callCount, 1)
      // Already manually disposed, so layer dispose should not call it again
      assert.equal(disposeSecondary.callCount, 1)
    })

    it('should handle login without props, setState with formatter-only and plain state, and createClient without config', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'tok-default',
          loginApproach: 'apiKey',
          user: { id: 'u1' },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxiosInstance(post))

      const services = create({
        config: {
          [AuthNamespace.Client]: {
            baseUrl: 'https://api.example.com',
            credentials: { apiKeyAuth: { key: 'k-1' } },
          },
        },
      } as any)

      const loginRes = await services.login(undefined as any)
      assert.equal(loginRes.token, 'tok-default')

      await services.setState({
        token: 'tok-fmt',
        formatter: key => `Custom ${key}`,
      })
      assert.equal((await services.getAuth())?.key, 'tok-fmt')

      await services.setState({
        token: 'tok-plain',
      })
      assert.equal((await services.getState())?.token, 'tok-plain')

      const servicesNoConfig = create({
        services: {
          [AuthNamespace.HttpClient]: {
            createClient: sinon.stub().returns({
              http: makeStubAxiosInstance(sinon.stub()),
              authenticate: sinon.stub(),
              refresh: sinon.stub(),
              ensureAuthenticated: sinon.stub(),
              getState: sinon.stub(),
              setState: sinon.stub(),
              logout: sinon.stub(),
              dispose: sinon.stub(),
            }),
          },
        },
      } as any)
      const standalone = servicesNoConfig.createClient({
        baseUrl: 'https://standalone.example.com',
      })
      assert.isFunction(standalone.login)
      servicesNoConfig.dispose()

      const servicesWithApiConfig = create({
        config: {
          [AuthNamespace.Api]: {
            authentication: {
              clientBaseUrl: 'https://api-fallback.example.com',
              loginApproaches: [],
            },
          },
        },
      } as any)
      const apiStandalone = servicesWithApiConfig.createClient({})
      assert.isFunction(apiStandalone.login)
      servicesWithApiConfig.dispose()
      services.dispose()
    })
  })
})
