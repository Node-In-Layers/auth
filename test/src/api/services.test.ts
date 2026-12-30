import http from 'node:http'
import { assert } from 'chai'
import * as sinon from 'sinon'
import jwt from 'jsonwebtoken'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import axios from 'axios'
import { getFunctionLoggingOptions } from '@node-in-layers/core'
import {
  AuthNamespace,
  TokenExchangeClientAuth,
  type AuthConfig,
} from '../../../src/types.js'
import type { ServicesContext } from '@node-in-layers/core'
import type { User } from '../../../src/core/types.js'
import {
  authModelCrudsOverrides,
  create as createAuthApiServices,
} from '../../../src/api/services.js'
import { hashPassword } from '../../../src/api/internal-libs.js'

type _TestContext = ServicesContext<AuthConfig>

const createBaseContext = (
  apiConfigOverrides: Partial<any> = {},
  coreConfigOverrides: Partial<any> = {}
): _TestContext => {
  const apiConfig = {
    authentication: {
      loginApproaches: ['@node-in-layers/auth/api.apiKeyAuthLogin'] as string[],
      jwtSecret: 'jwt-secret',
      jwtIssuer: 'issuer',
      jwtAudience: 'audience',
      jwtExpiresInSeconds: 60,
      ...apiConfigOverrides,
    },
  }

  const coreConfig = {
    allowPasswordAuthentication: false,
    ...coreConfigOverrides,
  }

  const context = {
    config: {
      [AuthNamespace.Api]: apiConfig,
      [AuthNamespace.Core]: coreConfig,
    },
    services: {
      getServices: sinon.stub(),
    },
    log: {
      getInnerLogger: () => ({
        warn: sinon.stub(),
        debug: sinon.stub(),
      }),
    },
  } as unknown as _TestContext

  return context
}

/**
 * Attach fake core models to context so getModel(context, AuthNamespace.Core, name) resolves them.
 * getModel reads context.models[domain].getModels()[modelName]; we set that up here.
 */
const stubCoreModels = (context: _TestContext) => {
  const UserAuthIdentities: any = {}
  const ApiKeys: any = {
    getModelDefinition: () => ({ primaryKeyName: 'key' }),
  }
  const RefreshTokens: any = {
    getModelDefinition: () => ({ primaryKeyName: 'token' }),
    create: sinon.stub().returns({
      save: sinon.stub().resolves(),
    }),
    search: sinon.stub().resolves({ instances: [], total: 0 }),
    bulkDelete: sinon.stub().resolves(),
  }

  const models = (context as any).models ?? {}
  models[AuthNamespace.Core] = {
    getModels: () => ({
      UserAuthIdentities,
      ApiKeys,
      RefreshTokens,
    }),
  }
  ;(context as any).models = models
  return { UserAuthIdentities, ApiKeys, RefreshTokens }
}

describe('/src/api/services.ts', () => {
  afterEach(() => {
    sinon.restore()
  })

  describe('#create()', () => {
    it('should throw when Api configuration is missing', () => {
      const context = {
        config: {
          [AuthNamespace.Core]: {},
        },
        services: {
          getServices: sinon.stub(),
        },
        log: {
          getInnerLogger: () => ({
            warn: sinon.stub(),
          }),
        },
      } as unknown as _TestContext

      assert.throws(() => {
        createAuthApiServices(context)
      }, /configuration not found/)
    })

    it('should throw when Core configuration is missing', () => {
      const context = {
        config: {
          [AuthNamespace.Api]: {},
        },
        services: {
          getServices: sinon.stub(),
        },
        log: {
          getInnerLogger: () => ({
            warn: sinon.stub(),
          }),
        },
      } as unknown as _TestContext

      assert.throws(() => {
        createAuthApiServices(context)
      }, /configuration not found/)
    })
  })

  describe('#buildJwt()', () => {
    it('should delegate to jsonwebtoken.sign with expected payload and options', () => {
      const context = createBaseContext()
      stubCoreModels(context)

      const signStub = sinon
        .stub(jwt, 'sign')
        .returns('signed-token' as unknown as string)

      const services = createAuthApiServices(context)
      const user = { id: 'user-1' } as unknown as User

      const actual = services.buildJwt(user)

      assert.deepEqual(actual, { token: 'signed-token' })
      assert.isTrue(signStub.calledOnce)

      const [payload, secret, options] = signStub.firstCall.args
      assert.deepEqual(payload, { user })
      assert.equal(secret, 'jwt-secret')
      assert.equal(options.issuer, 'issuer')
      assert.equal(options.audience, 'audience')
      assert.equal(options.expiresIn, 60)
      assert.equal(options.algorithm, 'HS256')
    })
  })

  describe('#validateJwt()', () => {
    it('should verify token using jwtSecret and return user from payload', async () => {
      const context = createBaseContext()
      stubCoreModels(context)

      const user = { id: 'user-1' } as unknown as User
      const verifyStub = sinon
        .stub(jwt, 'verify')
        .returns({ user } as unknown as jwt.JwtPayload)

      const services = createAuthApiServices(context)

      const actual = await services.validateJwt('token-123')

      assert.strictEqual(actual, user)
      assert.isTrue(verifyStub.calledOnce)
    })
  })

  describe('#getUserCruds()', () => {
    it('should return default auth core Users cruds when userModel not configured', () => {
      const context = createBaseContext()
      const usersCruds = { retrieve: sinon.stub() }

      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({ cruds: { Users: usersCruds } })

      stubCoreModels(context)

      const services = createAuthApiServices(context)
      const actual = services.getUserCruds()

      assert.strictEqual(actual, usersCruds)
    })

    it('should resolve custom user model cruds from configured domain', () => {
      const usersCruds = { retrieve: sinon.stub() }
      const context = createBaseContext(
        {},
        { userModel: 'my-domain.CustomUsers' }
      )

      const getServicesStub = context.services.getServices as sinon.SinonStub<
        any[],
        any
      >

      getServicesStub.withArgs('my-domain').returns({
        cruds: { CustomUsers: usersCruds },
      })

      stubCoreModels(context)

      const services = createAuthApiServices(context)
      const actual = services.getUserCruds()

      assert.strictEqual(actual, usersCruds)
    })

    it('should throw when custom user model domain is not found', () => {
      const context = createBaseContext(
        {},
        { userModel: 'missing.CustomUsers' }
      )

      const getServicesStub = context.services.getServices as sinon.SinonStub<
        any[],
        any
      >

      getServicesStub.withArgs('missing').returns(undefined)

      stubCoreModels(context)

      const services = createAuthApiServices(context)

      assert.throws(() => {
        services.getUserCruds()
      }, /Domain "missing" not found/)
    })

    it('should throw when custom user model domain does not expose cruds', () => {
      const context = createBaseContext(
        {},
        { userModel: 'noCruds.CustomUsers' }
      )

      const getServicesStub = context.services.getServices as sinon.SinonStub<
        any[],
        any
      >

      getServicesStub.withArgs('noCruds').returns({})

      stubCoreModels(context)

      const services = createAuthApiServices(context)

      assert.throws(() => {
        services.getUserCruds()
      }, /does not expose cruds/)
    })

    it('should throw when custom user model is missing from domain cruds', () => {
      const context = createBaseContext({}, { userModel: 'my-domain.Missing' })

      const getServicesStub = context.services.getServices as sinon.SinonStub<
        any[],
        any
      >

      getServicesStub.withArgs('my-domain').returns({
        cruds: {},
      })

      stubCoreModels(context)

      const services = createAuthApiServices(context)

      assert.throws(() => {
        services.getUserCruds()
      }, /Model "Missing" not found in domain "my-domain"/)
    })
  })

  describe('#buildRefreshToken()', () => {
    it('should create refresh token with expected ttl and expiration', async () => {
      const context = createBaseContext({
        refreshTokens: {
          ttlDays: 2,
          expiresInMinutes: 5,
          cleanupBatchSize: 10,
          cleanupMaxQueries: 3,
        },
      })

      const { RefreshTokens } = stubCoreModels(context)

      const now = 1_000_000
      const dateNowStub = sinon.stub(Date, 'now').returns(now)

      const services = createAuthApiServices(context)
      const user = { id: 'user-1' } as unknown as User

      const actual = await services.buildRefreshToken(user)

      const expectedTtlSeconds = 2 * 24 * 60 * 60
      const expectedExpiresAt = new Date(now + 5 * 60 * 1000).toISOString()

      assert.equal(actual.ttlSeconds, expectedTtlSeconds)
      assert.equal(actual.expiresAt, expectedExpiresAt)
      assert.match(actual.token, /^[0-9a-f-]{36}$/i, 'token is UUID format')

      assert.isTrue(dateNowStub.called)
      assert.isTrue(RefreshTokens.create.calledOnce)
      const createArgs = RefreshTokens.create.firstCall.args[0]
      assert.equal(
        createArgs.token,
        actual.token,
        'same token returned and passed to create'
      )
      assert.equal(createArgs.userId, 'user-1')
      assert.equal(createArgs.expiresAt, expectedExpiresAt)
      assert.equal(createArgs.ttlSeconds, expectedTtlSeconds)
    })
  })

  describe('#exchangeAccessToken()', () => {
    it('should throw when tokenExchange is not enabled', async () => {
      const context = createBaseContext()
      stubCoreModels(context)
      const services = createAuthApiServices(context)

      let thrown: unknown
      try {
        await services.exchangeAccessToken({ audience: 'svc-b' })
      } catch (e) {
        thrown = e
      }
      assert.match(
        (thrown as Error)?.message ?? String(thrown),
        /tokenExchange is not enabled/
      )
    })

    it('should exchange using bearer from crossLayerProps and client_secret_basic', async () => {
      const context = createBaseContext({
        oauth: {
          tokenExchange: {
            enabled: true,
            tokenEndpoint: 'https://issuer.example/token',
            clientAuth: TokenExchangeClientAuth.ClientSecretBasic,
            clientId: 'cid',
            clientSecret: 'csecret',
            defaultAudience: 'svc-b',
            defaultScope: 'read:things',
          },
        },
      })
      stubCoreModels(context)

      const postStub = sinon.stub(axios, 'post').resolves({
        data: {
          access_token: 'downstream-token',
          token_type: 'Bearer',
          expires_in: 123,
          scope: 'read:things',
        },
      } as any)

      const services = createAuthApiServices(context)

      const crossLayerProps: any = {
        requestInfo: {
          headers: {
            Authorization: 'Bearer upstream-token',
          },
        },
      }

      const actual = await services.exchangeAccessToken(
        { audience: 'svc-b' },
        crossLayerProps
      )

      assert.deepEqual(actual, {
        accessToken: 'downstream-token',
        tokenType: 'Bearer',
        expiresInSeconds: 123,
        scope: 'read:things',
      })

      assert.isTrue(postStub.calledOnce)
      const [url, body, opts] = postStub.firstCall.args
      assert.equal(url, 'https://issuer.example/token')
      assert.equal(typeof body?.toString, 'function')
      const bodyString = body.toString()
      assert.include(
        bodyString,
        'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange'
      )
      assert.include(bodyString, 'subject_token=upstream-token')
      assert.include(bodyString, 'audience=svc-b')
      assert.include(bodyString, 'scope=read%3Athings')
      assert.match(opts.headers.Authorization, /^Basic\s+/)
    })

    it('should include client credentials in form when client_secret_post is used', async () => {
      const context = createBaseContext({
        oauth: {
          tokenExchange: {
            enabled: true,
            tokenEndpoint: 'https://issuer.example/token',
            clientAuth: TokenExchangeClientAuth.ClientSecretPost,
            clientId: 'cid',
            clientSecret: 'csecret',
          },
        },
      })
      stubCoreModels(context)

      const postStub = sinon.stub(axios, 'post').resolves({
        data: {
          access_token: 'downstream-token',
        },
      } as any)

      const services = createAuthApiServices(context)

      const actual = await services.exchangeAccessToken({
        subjectToken: 'upstream-token',
        audience: 'svc-b',
        scope: 'read:things',
      })

      assert.deepEqual(actual, {
        accessToken: 'downstream-token',
        tokenType: undefined,
        expiresInSeconds: undefined,
        scope: undefined,
      })

      assert.isTrue(postStub.calledOnce)
      const [_url, body] = postStub.firstCall.args
      const bodyString = body.toString()
      assert.include(bodyString, 'client_id=cid')
      assert.include(bodyString, 'client_secret=csecret')
    })

    it('should apply target overrides for audience/scope and extraParams', async () => {
      const context = createBaseContext({
        oauth: {
          tokenExchange: {
            enabled: true,
            tokenEndpoint: 'https://issuer.example/token',
            clientAuth: TokenExchangeClientAuth.ClientSecretPost,
            clientId: 'cid',
            clientSecret: 'csecret',
            defaultScope: 'default',
            extraParams: { global: '1' },
            targets: {
              files: {
                audience: 'files-svc',
                scope: 'files:read',
                extraParams: { target: '1' },
              },
            },
          },
        },
      })
      stubCoreModels(context)

      const postStub = sinon.stub(axios, 'post').resolves({
        data: { access_token: 'downstream-token' },
      } as any)

      const services = createAuthApiServices(context)

      await services.exchangeAccessToken({
        target: 'files',
        subjectToken: 'upstream-token',
        extraParams: { req: '1' },
      })

      assert.isTrue(postStub.calledOnce)
      const [_url, body] = postStub.firstCall.args
      const bodyString = body.toString()
      assert.include(bodyString, 'audience=files-svc')
      assert.include(bodyString, 'scope=files%3Aread')
      assert.include(bodyString, 'global=1')
      assert.include(bodyString, 'target=1')
      assert.include(bodyString, 'req=1')
    })
  })

  describe('#getOnBehalfOfHttpClient()', () => {
    it('should return axios instance with downstream bearer', async () => {
      const context = createBaseContext({
        oauth: {
          tokenExchange: {
            enabled: true,
            tokenEndpoint: 'https://issuer.example/token',
            clientAuth: TokenExchangeClientAuth.ClientSecretPost,
            clientId: 'cid',
            clientSecret: 'csecret',
          },
        },
      })
      stubCoreModels(context)

      sinon.stub(axios, 'post').resolves({
        data: { access_token: 'downstream-token' },
      } as any)

      const createStub = sinon.stub(axios, 'create').returns({} as any)

      const services = createAuthApiServices(context)
      await services.getOnBehalfOfHttpClient({ subjectToken: 'upstream-token' })

      assert.isTrue(createStub.calledOnce)
      const [opts] = createStub.firstCall.args
      assert.equal(opts.headers.Authorization, 'Bearer downstream-token')
    })
  })

  describe('sanitizeLogging policies', () => {
    it('should attach sanitizeLogging policies to sensitive api services so tokens and secrets are never logged', () => {
      const context = createBaseContext()
      stubCoreModels(context)
      const services = createAuthApiServices(context)

      const validateJwtPolicy = getFunctionLoggingOptions(services.validateJwt)
      assert.isTrue(validateJwtPolicy?.omitArgs)
      assert.deepEqual(
        (validateJwtPolicy?.includeResponse as (u: any) => unknown)({
          id: 'u-1',
          enabled: true,
          passwordHash: 'super-secret-hash',
        }),
        { userId: 'u-1', enabled: true }
      )

      const buildJwtPolicy = getFunctionLoggingOptions(services.buildJwt)
      assert.deepEqual(
        (buildJwtPolicy?.includeResponse as (r: any) => unknown)({
          token: 'secret-jwt',
        }),
        { hasToken: true }
      )

      const refreshTokenPolicy = getFunctionLoggingOptions(
        services.refreshToken
      )
      assert.isTrue(refreshTokenPolicy?.omitArgs)
      assert.deepEqual(
        (refreshTokenPolicy?.includeResponse as (r: any) => unknown)({
          user: { id: 'u-1', passwordHash: 'secret' },
          token: 'new-jwt',
          refreshToken: 'new-ref',
        }),
        { userId: 'u-1', hasToken: true, hasRefreshToken: true }
      )

      const sharedSecretPolicy = getFunctionLoggingOptions(
        services.sharedSecretAuthLogin
      )
      assert.deepEqual(
        (sharedSecretPolicy?.includeArgs as (props: any) => unknown)({
          request: { sharedSecretAuth: { secret: 'raw-secret' } },
          ip: '127.0.0.1',
          userAgent: 'axios',
        }),
        {
          ip: '127.0.0.1',
          userAgent: 'axios',
          requestKeys: ['sharedSecretAuth'],
        }
      )

      const exchangePolicy = getFunctionLoggingOptions(
        services.exchangeAccessToken
      )
      assert.deepEqual(
        (exchangePolicy?.includeArgs as (props: any) => unknown)({
          target: 'billing',
          subjectToken: 'raw-subject-jwt',
        }),
        { target: 'billing', hasSubjectToken: true }
      )
      assert.deepEqual(
        (exchangePolicy?.includeResponse as (r: any) => unknown)({
          accessToken: 'raw-downstream-jwt',
          tokenType: 'Bearer',
          expiresInSeconds: 300,
        }),
        { hasAccessToken: true, tokenType: 'Bearer', expiresInSeconds: 300 }
      )

      assert.isTrue(
        getFunctionLoggingOptions(services.getPassthroughHttpClient)
          ?.omitResponse
      )
      assert.isTrue(
        getFunctionLoggingOptions(services.getOnBehalfOfHttpClient)
          ?.omitResponse
      )
    })
  })

  describe('#buildJwt() missing config', () => {
    it('should throw when jwtSecret is missing', () => {
      const context = createBaseContext({ jwtSecret: undefined })
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      assert.throws(
        () => services.buildJwt({ id: 'u-1' } as User),
        /jwtSecret is required/
      )
    })

    it('should throw when jwtIssuer is missing', () => {
      const context = createBaseContext({ jwtIssuer: undefined })
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      assert.throws(
        () => services.buildJwt({ id: 'u-1' } as User),
        /jwtIssuer is required/
      )
    })

    it('should throw when jwtAudience is missing', () => {
      const context = createBaseContext({ jwtAudience: undefined })
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      assert.throws(
        () => services.buildJwt({ id: 'u-1' } as User),
        /jwtAudience is required/
      )
    })

    it('should throw when jwtExpiresInSeconds is missing', () => {
      const context = createBaseContext({ jwtExpiresInSeconds: undefined })
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      assert.throws(
        () => services.buildJwt({ id: 'u-1' } as User),
        /jwtExpiresInSeconds is required/
      )
    })
  })

  describe('#getUserCruds() default missing', () => {
    it('should throw when default Users cruds are missing', () => {
      const context = createBaseContext()
      stubCoreModels(context)
      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({})
      const services = createAuthApiServices(context)
      assert.throws(
        () => services.getUserCruds(),
        /Default auth core Users cruds not found/
      )
    })
  })

  describe('#validateJwt()', () => {
    it('should verify with jwks when jwtSecret is absent', async () => {
      const context = createBaseContext({
        jwtSecret: undefined,
        oauth: { oidc: { jwksUris: [] } },
      })
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      let thrown: unknown
      try {
        await services.validateJwt('token')
      } catch (error) {
        thrown = error
      }
      assert.match((thrown as Error).message, /jwksUris is required/)
    })
  })

  describe('#cleanupRefreshTokens()', () => {
    it('should delete expired refresh tokens and return the count', async () => {
      const context = createBaseContext({
        refreshTokens: {
          ttlDays: 1,
          cleanupBatchSize: 10,
          cleanupMaxQueries: 2,
        },
      })
      const { RefreshTokens } = stubCoreModels(context)
      RefreshTokens.search
        .onCall(0)
        .resolves({
          instances: [{ getPrimaryKey: () => 't-1' }],
        })
        .onCall(1)
        .resolves({ instances: [] })
      const services = createAuthApiServices(context)
      const actual = await services.cleanupRefreshTokens()
      assert.deepEqual(actual, { deletedCount: 1 })
      assert.equal(RefreshTokens.bulkDelete.callCount, 1)
    })
  })

  describe('#refreshToken()', () => {
    it('should throw when the refresh token is missing', async () => {
      const context = createBaseContext()
      const { RefreshTokens } = stubCoreModels(context)
      RefreshTokens.retrieve = sinon.stub().resolves(undefined)
      const services = createAuthApiServices(context)
      let thrown: unknown
      try {
        await services.refreshToken('missing')
      } catch (error) {
        thrown = error
      }
      assert.match((thrown as Error).message, /refresh token not found/)
    })

    it('should throw when the refresh token is expired', async () => {
      const context = createBaseContext()
      const { RefreshTokens } = stubCoreModels(context)
      RefreshTokens.retrieve = sinon.stub().resolves({
        toObj: async () => ({
          id: 't-1',
          token: 't-1',
          userId: 'u-1',
          expiresAt: '2000-01-01T00:00:00.000Z',
        }),
      })
      const services = createAuthApiServices(context)
      let thrown: unknown
      try {
        await services.refreshToken('t-1')
      } catch (error) {
        thrown = error
      }
      assert.match((thrown as Error).message, /refresh token expired/)
    })

    it('should throw when the user for the refresh token is missing', async () => {
      const context = createBaseContext()
      const { RefreshTokens } = stubCoreModels(context)
      RefreshTokens.retrieve = sinon.stub().resolves({
        toObj: async () => ({
          id: 't-1',
          token: 't-1',
          userId: 'u-1',
          expiresAt: '2999-01-01T00:00:00.000Z',
        }),
      })
      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({
          cruds: {
            Users: {
              retrieve: sinon.stub().resolves(undefined),
            },
          },
        })
      const services = createAuthApiServices(context)
      let thrown: unknown
      try {
        await services.refreshToken('t-1')
      } catch (error) {
        thrown = error
      }
      assert.match(
        (thrown as Error).message,
        /user not found for refresh token/
      )
    })

    it('should rotate the refresh token and return a new jwt', async () => {
      const context = createBaseContext()
      const { RefreshTokens } = stubCoreModels(context)
      RefreshTokens.retrieve = sinon.stub().resolves({
        toObj: async () => ({
          id: 't-1',
          token: 't-1',
          userId: 'u-1',
          expiresAt: '2999-01-01T00:00:00.000Z',
        }),
      })
      const user = {
        id: 'u-1',
        email: 'user@example.com',
        firstName: 'Pat',
        lastName: 'User',
        enabled: true,
      }
      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({
          cruds: {
            Users: {
              retrieve: sinon.stub().resolves({
                get: { enabled: async () => true },
                toObj: async () => user,
              }),
            },
          },
        })
      sinon.stub(jwt, 'sign').returns('signed-token' as unknown as string)
      const services = createAuthApiServices(context)
      const actual = await services.refreshToken('t-1')
      assert.equal(actual.token, 'signed-token')
      assert.equal(actual.user.id, 'u-1')
      assert.isString(actual.refreshToken)
    })
  })

  describe('#apiKeyAuthLogin()', () => {
    it('should return undefined when the request has no key', async () => {
      const context = createBaseContext()
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      const actual = await services.apiKeyAuthLogin({ request: {} })
      assert.isUndefined(actual)
    })

    it('should return undefined when the api key is missing', async () => {
      const context = createBaseContext()
      const { ApiKeys } = stubCoreModels(context)
      ApiKeys.retrieve = sinon.stub().resolves(undefined)
      const services = createAuthApiServices(context)
      const actual = await services.apiKeyAuthLogin({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.isUndefined(actual)
    })

    it('should return the user for a valid api key', async () => {
      const context = createBaseContext()
      const { ApiKeys } = stubCoreModels(context)
      ApiKeys.retrieve = sinon.stub().resolves({
        toObj: async () => ({
          key: 'k-1',
          userId: 'u-1',
        }),
      })
      const user = {
        id: 'u-1',
        email: 'user@example.com',
        firstName: 'Pat',
        lastName: 'User',
        enabled: true,
      }
      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({
          cruds: {
            Users: {
              retrieve: sinon.stub().resolves({
                get: { enabled: async () => true },
                toObj: async () => user,
              }),
            },
          },
        })
      const services = createAuthApiServices(context)
      const actual = await services.apiKeyAuthLogin({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.deepEqual(actual, user)
    })
  })

  describe('#basicAuthLogin()', () => {
    it('should return undefined when password authentication is disabled', async () => {
      const context = createBaseContext()
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      const actual = await services.basicAuthLogin({
        request: {
          basicAuth: { identifier: 'user@example.com', password: 'pw' },
        },
      })
      assert.isUndefined(actual)
    })
  })

  describe('#oidcAuthLogin()', () => {
    it('should return undefined when no token is provided', async () => {
      const context = createBaseContext()
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      const actual = await services.oidcAuthLogin({ request: {} })
      assert.isUndefined(actual)
    })
  })

  describe('#sharedSecretAuthLogin()', () => {
    it('should return undefined when no secret is provided', async () => {
      const context = createBaseContext()
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      const actual = await services.sharedSecretAuthLogin({ request: {} })
      assert.isUndefined(actual)
    })

    it('should return undefined when the secret does not match', async () => {
      const context = createBaseContext({
        sharedSecret: { secret: 'expected' },
      })
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      const actual = await services.sharedSecretAuthLogin({
        request: { sharedSecretAuth: { secret: 'wrong' } },
      })
      assert.isUndefined(actual)
    })
  })

  describe('#getPassthroughHttpClient()', () => {
    it('should create an axios client from request headers', () => {
      const context = createBaseContext()
      stubCoreModels(context)
      const services = createAuthApiServices(context)
      const actual = services.getPassthroughHttpClient({
        requestInfo: { headers: { authorization: 'Bearer abc' } },
      } as any)
      assert.isFunction(actual.get)
    })
  })

  describe('#authModelCrudsOverrides()', () => {
    it('should return an empty override list', () => {
      assert.deepEqual(authModelCrudsOverrides(), [])
    })
  })

  describe('#additional api services coverage (core config, basic auth, shared secret, oidc, jwks, non-key PKs)', () => {
    it('should throw when Core configuration is missing', () => {
      const context = {
        config: {
          [AuthNamespace.Api]: {
            authentication: { loginApproaches: [] },
          },
        },
        services: { getServices: sinon.stub() },
        log: { getInnerLogger: () => ({ warn: sinon.stub() }) },
      } as any
      assert.throws(
        () => createAuthApiServices(context),
        /configuration not found/
      )
    })

    it('should cover basicAuthLogin across identifiers, disabled users, wrong password, and valid password', async () => {
      const secretKey = 'pw-secret'
      const passwordHash = await hashPassword('good-pass', secretKey, {
        iterations: 1000,
        keyLength: 32,
        digest: 'sha256',
      })
      const enabledUser: User = {
        id: 'u-basic',
        email: 'basic@example.com',
        username: 'basicuser',
        firstName: 'Basic',
        lastName: 'User',
        enabled: true,
        passwordHash,
      }
      const makeUserInstance = (u: User, enabled: boolean) => ({
        get: { enabled: sinon.stub().resolves(enabled) },
        toObj: sinon.stub().resolves(u),
      })

      const search = sinon.stub()
      search.onCall(0).resolves({ instances: [] })
      search.onCall(1).resolves({
        instances: [makeUserInstance(enabledUser, false)],
      })
      search.onCall(2).resolves({
        instances: [makeUserInstance(enabledUser, true)],
      })
      search.onCall(3).resolves({
        instances: [makeUserInstance(enabledUser, true)],
      })

      const context = createBaseContext(
        {
          passwordHashSecretKey: secretKey,
          basicAuthIdentifiers: ['email'],
        },
        { allowPasswordAuthentication: true }
      )
      stubCoreModels(context)
      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({ cruds: { Users: { search } } })
      const services = createAuthApiServices(context)

      // Missing/whitespace identifier
      assert.isUndefined(
        await services.basicAuthLogin({
          request: { basicAuth: { identifier: '   ', password: 'good-pass' } },
        })
      )
      // User not found (via email fallback)
      assert.isUndefined(
        await services.basicAuthLogin({
          request: {
            basicAuth: { email: 'missing@example.com', password: 'good-pass' },
          },
        })
      )
      // Disabled user (via username fallback)
      assert.isUndefined(
        await services.basicAuthLogin({
          request: {
            basicAuth: { username: 'basicuser', password: 'good-pass' },
          },
        })
      )
      // Wrong password
      assert.isUndefined(
        await services.basicAuthLogin({
          request: {
            basicAuth: {
              identifier: 'basic@example.com',
              password: 'wrong-pass',
            },
          },
        })
      )
      // Valid password
      const actual = await services.basicAuthLogin({
        request: {
          basicAuth: {
            identifier: 'basic@example.com',
            password: 'good-pass',
          },
        },
      })
      assert.deepEqual(actual, enabledUser)

      // Default basicAuthIdentifiers (['email', 'username'])
      const defaultCtx = createBaseContext(
        { passwordHashSecretKey: secretKey },
        { allowPasswordAuthentication: true }
      )
      stubCoreModels(defaultCtx)
      const defaultSearch = sinon.stub().resolves({ instances: [] })
      ;(defaultCtx.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({ cruds: { Users: { search: defaultSearch } } })
      const defaultServices = createAuthApiServices(defaultCtx)
      assert.isUndefined(
        await defaultServices.basicAuthLogin({
          request: {
            basicAuth: { identifier: 'someone', password: 'good-pass' },
          },
        })
      )
      assert.equal(defaultSearch.callCount, 1)
    })

    it('should cover sharedSecretAuthLogin existing user, autoProvision=false, and auto-provisioning with defaults and custom user fields', async () => {
      const existingUser: User = {
        id: 'svc-existing',
        email: 'billing@service.local',
        username: 'service:billing',
        firstName: 'Service',
        lastName: 'billing',
        enabled: true,
      }
      const createdUser: User = {
        id: 'svc-created',
        email: 'worker@service.local',
        username: 'service:worker',
        firstName: 'Service',
        lastName: 'worker',
        enabled: true,
      }

      const search = sinon.stub()
      search.onCall(0).resolves({
        instances: [
          {
            get: { enabled: sinon.stub().resolves(true) },
            toObj: sinon.stub().resolves(existingUser),
          },
        ],
      })
      search.onCall(1).resolves({ instances: [] })
      search.onCall(2).resolves({ instances: [] })

      const createUser = sinon.stub().resolves({
        toObj: sinon.stub().resolves(createdUser),
      })

      const context = createBaseContext({
        sharedSecret: {
          services: {
            billing: { secret: 'sec-1' },
            worker: { secret: 'sec-2' },
            custom: {
              secret: 'sec-3',
              user: {
                username: 'custom-svc',
                email: 'custom@example.com',
                firstName: 'Custom',
                lastName: 'Svc',
                enabled: true,
                npeOrganization: false,
              },
            },
          },
        },
      })
      stubCoreModels(context)
      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({ cruds: { Users: { search, create: createUser } } })
      const services = createAuthApiServices(context)

      const found = await services.sharedSecretAuthLogin({
        request: { sharedSecretAuth: { secret: 'sec-1' } },
      })
      assert.deepEqual(found, existingUser)

      const provisionedDefault = await services.sharedSecretAuthLogin({
        request: { sharedSecretAuth: { secret: 'sec-2' } },
      })
      assert.deepEqual(provisionedDefault, createdUser)

      const provisionedCustom = await services.sharedSecretAuthLogin({
        request: { sharedSecretAuth: { secret: 'sec-3' } },
      })
      assert.deepEqual(provisionedCustom, createdUser)

      // autoProvision: false
      const noAutoCtx = createBaseContext({
        sharedSecret: {
          autoProvision: false,
          secret: 'sec-no-auto',
        },
      })
      stubCoreModels(noAutoCtx)
      ;(noAutoCtx.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({
          cruds: {
            Users: { search: sinon.stub().resolves({ instances: [] }) },
          },
        })
      const noAutoServices = createAuthApiServices(noAutoCtx)
      assert.isUndefined(
        await noAutoServices.sharedSecretAuthLogin({
          request: { sharedSecretAuth: { secret: 'sec-no-auto' } },
        })
      )
    })

    it('should cover OIDC identifier parsing, lookup, and passthrough user provisioning', async () => {
      const provisionedUser: User = {
        id: 'u-oidc-1',
        email: 'oidc@example.com',
        firstName: 'Oidc',
        lastName: 'User',
        enabled: true,
      }
      const identitySave = sinon.stub().resolves()
      const identityCreate = sinon.stub().returns({ save: identitySave })
      const identitySearch = sinon.stub()
      identitySearch.onCall(0).resolves({ instances: [] })
      identitySearch.onCall(1).resolves({
        instances: [
          {
            toObj: sinon.stub().resolves({ userId: 'u-oidc-1' }),
          },
        ],
      })

      const context = createBaseContext({
        jwtAlgorithms: ['HS384'],
        oauth: {
          oidc: {
            parsePayloadIdentifiers: (p: any) => ({
              sub: p.custom_sub,
              iss: p.custom_iss,
            }),
          },
          passthrough: {
            enabled: true,
            claimMapping: {
              email: 'custom_email',
              firstName: 'custom_first',
              lastName: 'custom_last',
              username: 'custom_user',
            },
          },
        },
      })
      const models = stubCoreModels(context)
      models.UserAuthIdentities.search = identitySearch
      models.UserAuthIdentities.create = identityCreate
      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({
          cruds: {
            Users: {
              create: sinon.stub().resolves({
                toObj: sinon.stub().resolves(provisionedUser),
              }),
              retrieve: sinon.stub().resolves({
                get: { enabled: sinon.stub().resolves(true) },
                toObj: sinon.stub().resolves(provisionedUser),
              }),
            },
          },
        })

      const services = createAuthApiServices(context)

      // buildJwt with custom jwtAlgorithms
      const built = services.buildJwt(provisionedUser)
      assert.isString(built.token)

      // Custom parsePayloadIdentifiers
      assert.deepEqual(
        services.getOidcUserLookupIdentifiers({
          custom_sub: '  Sub-1  ',
          custom_iss: '  HTTPS://IDP.TEST  ',
        }),
        { sub: 'Sub-1', iss: 'https://idp.test' }
      )
      assert.deepEqual(
        services.getOidcUserLookupIdentifiers({
          custom_sub: '   ',
          custom_iss: '',
        }),
        { sub: undefined, iss: undefined }
      )

      // findUserByOidcIdentifiers: missing sub/iss, not found, found
      assert.isUndefined(await services.findUserByOidcIdentifiers({}))
      assert.isUndefined(
        await services.findUserByOidcIdentifiers({ sub: 's', iss: 'i' })
      )
      assert.deepEqual(
        await services.findUserByOidcIdentifiers({ sub: 's', iss: 'i' }),
        provisionedUser
      )

      // provisionOidcPassthroughUser: missing sub/iss throws
      const provErr = await services.provisionOidcPassthroughUser({}, {}).then(
        () => undefined,
        e => e as Error
      )
      assert.match(provErr?.message || '', /requires sub and iss/)

      // provisionOidcPassthroughUser with custom claimMapping
      const created = await services.provisionOidcPassthroughUser(
        {
          custom_email: 'Oidc@Example.com',
          custom_first: 'Oidc',
          custom_last: 'User',
          custom_user: 'OidcUser',
        },
        { sub: 'sub-1', iss: 'https://idp.test' }
      )
      assert.deepEqual(created, provisionedUser)
      assert.equal(identitySave.callCount, 1)

      // Sanitize logging callback on provisionOidcPassthroughUser
      const provLogOpts = getFunctionLoggingOptions(
        services.provisionOidcPassthroughUser
      )
      assert.deepEqual(
        (provLogOpts?.includeArgs as (p: any, ids: any) => unknown)(
          {},
          { sub: 's', iss: 'i' }
        ),
        { identifiers: { sub: 's', iss: 'i' } }
      )

      // Default parser and default claimMapping fallbacks
      const defaultCtx = createBaseContext({})
      const defaultModels = stubCoreModels(defaultCtx)
      defaultModels.UserAuthIdentities.create = sinon.stub().returns({
        save: sinon.stub().resolves(),
      })
      ;(defaultCtx.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({
          cruds: {
            Users: {
              create: sinon.stub().resolves({
                toObj: sinon.stub().resolves(provisionedUser),
              }),
            },
          },
        })
      const defaultServices = createAuthApiServices(defaultCtx)
      assert.deepEqual(
        defaultServices.getOidcUserLookupIdentifiers({
          sub: 's-1',
          iss: 'https://iss',
        }),
        { sub: 's-1', iss: 'https://iss' }
      )
      assert.deepEqual(
        defaultServices.getOidcUserLookupIdentifiers({
          sub: 123 as any,
          iss: 456 as any,
        }),
        { sub: undefined, iss: undefined }
      )
      const createdFallback =
        await defaultServices.provisionOidcPassthroughUser(
          {},
          { sub: 'sub-2', iss: 'https://iss' }
        )
      assert.deepEqual(createdFallback, provisionedUser)

      // Empty claimName in claimMapping covers falsy claimName branch in _claimString
      const emptyClaimCtx = createBaseContext({
        oauth: {
          passthrough: {
            enabled: true,
            claimMapping: { email: '' },
          },
        },
      })
      const emptyClaimModels = stubCoreModels(emptyClaimCtx)
      emptyClaimModels.UserAuthIdentities.create = sinon.stub().returns({
        save: sinon.stub().resolves(),
      })
      ;(emptyClaimCtx.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({
          cruds: {
            Users: {
              create: sinon.stub().resolves({
                toObj: sinon.stub().resolves(provisionedUser),
              }),
            },
          },
        })
      const emptyClaimServices = createAuthApiServices(emptyClaimCtx)
      assert.deepEqual(
        await emptyClaimServices.provisionOidcPassthroughUser(
          {},
          { sub: 'sub-3', iss: 'https://iss' }
        ),
        provisionedUser
      )
    })

    it('should cover non-key primaryKeyName lookups for ApiKeys and RefreshTokens', async () => {
      const user: User = {
        id: 'u-pk',
        email: 'pk@example.com',
        firstName: 'Pk',
        lastName: 'User',
        enabled: true,
      }
      const context = createBaseContext()
      const models = stubCoreModels(context)
      models.ApiKeys.getModelDefinition = () => ({ primaryKeyName: 'id' })
      models.ApiKeys.search = sinon.stub()
      models.ApiKeys.search.onCall(0).resolves({ instances: [] })
      models.ApiKeys.search.onCall(1).resolves({
        instances: [
          {
            toObj: sinon.stub().resolves({
              id: 'ak-1',
              key: 'k-1',
              userId: 'u-pk',
            }),
          },
        ],
      })

      models.RefreshTokens.getModelDefinition = () => ({ primaryKeyName: 'id' })
      models.RefreshTokens.search = sinon.stub()
      models.RefreshTokens.search.onCall(0).resolves({ instances: [] })
      models.RefreshTokens.search.onCall(1).resolves({
        instances: [
          {
            toObj: sinon.stub().resolves({
              id: 'rt-1',
              token: 'tok-1',
              userId: 'u-pk',
            }),
          },
        ],
      })
      models.RefreshTokens.search.onCall(2).resolves({
        instances: [
          {
            toObj: sinon.stub().resolves({
              token: 'tok-no-id',
              userId: 'u-pk',
            }),
          },
        ],
      })
      ;(context.services.getServices as sinon.SinonStub)
        .withArgs(AuthNamespace.Core)
        .returns({
          cruds: {
            Users: {
              retrieve: sinon.stub().resolves({
                get: { enabled: sinon.stub().resolves(true) },
                toObj: sinon.stub().resolves(user),
              }),
            },
          },
        })

      const services = createAuthApiServices(context)
      assert.isUndefined(
        await services.apiKeyAuthLogin({
          request: { apiKeyAuth: { key: 'missing' } },
        })
      )
      assert.deepEqual(
        await services.apiKeyAuthLogin({
          request: { apiKeyAuth: { key: 'k-1' } },
        }),
        user
      )

      const missingRefErr = await services.refreshToken('missing').then(
        () => undefined,
        e => e as Error
      )
      assert.match(missingRefErr?.message || '', /refresh token not found/)

      const refreshed = await services.refreshToken('tok-1')
      assert.deepEqual(refreshed.user, user)
      assert.isTrue(models.RefreshTokens.bulkDelete.calledWith(['rt-1']))

      const refreshedNoId = await services.refreshToken('tok-no-id')
      assert.deepEqual(refreshedNoId.user, user)
      assert.isTrue(models.RefreshTokens.bulkDelete.calledWith(['tok-no-id']))
    })

    it('should cover verifyWithJwks, verifyJwtWithJwks, validateJwt via JWKS, and oidcAuthLogin against a local JWKS endpoint', async () => {
      const { publicKey, privateKey } = await generateKeyPair('RS256')
      const jwk = await exportJWK(publicKey)
      const jwksBody = JSON.stringify({
        keys: [{ ...jwk, kid: 'test-kid', use: 'sig', alg: 'RS256' }],
      })

      const server = http.createServer((_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(jwksBody)
      })
      await new Promise<void>(resolve => {
        server.listen(0, '127.0.0.1', () => resolve())
      })
      const addr = server.address() as { port: number }
      const jwksUri = `http://127.0.0.1:${addr.port}/jwks`

      try {
        const oidcUser: User = {
          id: 'u-jwks',
          email: 'jwks@example.com',
          firstName: 'Jwks',
          lastName: 'User',
          enabled: true,
        }
        const signedJwt = await new SignJWT({ user: oidcUser })
          .setProtectedHeader({ alg: 'RS256', kid: 'test-kid' })
          .setSubject('sub-jwks')
          .setIssuer('issuer')
          .setAudience('audience')
          .setExpirationTime('2m')
          .sign(privateKey)

        const context = createBaseContext({
          jwtSecret: undefined,
          oauth: {
            oidc: {
              jwksUris: [jwksUri],
            },
          },
        })
        context.log = {
          getInnerLogger: () => ({
            warn: sinon.stub(),
            debug: sinon.stub(),
            trace: sinon.stub(),
          }),
        } as any
        const models = stubCoreModels(context)
        models.UserAuthIdentities.search = sinon.stub().resolves({
          instances: [
            {
              toObj: sinon.stub().resolves({ userId: 'u-jwks' }),
            },
          ],
        })
        ;(context.services.getServices as sinon.SinonStub)
          .withArgs(AuthNamespace.Core)
          .returns({
            cruds: {
              Users: {
                retrieve: sinon.stub().resolves({
                  get: { enabled: sinon.stub().resolves(true) },
                  toObj: sinon.stub().resolves(oidcUser),
                }),
              },
            },
          })

        const services = createAuthApiServices(context)

        // verifyJwtWithJwks success
        const payload = await services.verifyJwtWithJwks(signedJwt)
        assert.equal(payload.sub, 'sub-jwks')

        // validateJwt via JWKS (when jwtSecret is undefined)
        const validatedUser = await services.validateJwt(signedJwt)
        assert.deepEqual(validatedUser, oidcUser)

        // oidcAuthLogin success
        const loggedInUser = await services.oidcAuthLogin({
          request: { oidcAuth: { token: signedJwt } },
        })
        assert.deepEqual(loggedInUser, oidcUser)

        // oidcAuthLogin invalid token -> verifyWithJwks catch -> returns undefined
        const failedLogin = await services.oidcAuthLogin({
          request: { oidcAuth: { token: 'invalid.jwt.token' } },
        })
        assert.isUndefined(failedLogin)
      } finally {
        await new Promise<void>(resolve => {
          server.close(() => resolve())
        })
      }
    })
  })
})
