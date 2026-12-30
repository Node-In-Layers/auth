import { assert } from 'chai'
import { describe, it } from 'mocha'
import sinon from 'sinon'
import {
  createErrorObject,
  getFunctionLoggingOptions,
  isErrorObject,
} from '@node-in-layers/core'
import { create } from '../../../src/api/features.js'
import {
  AuthNamespace,
  LoginApproachServiceName,
  OAuthPassthroughValidateMode,
  PolicyAction,
} from '../../../src/types.js'
import {
  ActionForPolicy,
  ResourceTypeForPolicy,
} from '../../../src/core/types.js'

const user = {
  id: 'u-1',
  email: 'user@example.com',
  firstName: 'Pat',
  lastName: 'User',
  enabled: true,
}

const createFeaturesContext = (
  overrides: Readonly<{
    loginApproaches?: readonly string[]
    loginFn?: sinon.SinonStub
    noSaveLoginAttempts?: boolean
    loginPropsSchema?: unknown
    oauthPassthrough?: Record<string, unknown>
    jwtSecret?: string
    loginAttemptsSave?: sinon.SinonStub
    apiServices?: Record<string, unknown>
    coreServices?: Record<string, unknown>
    userInstance?: unknown
  }> = {}
) => {
  const loginFn = overrides.loginFn ?? sinon.stub().resolves(user)
  const save = overrides.loginAttemptsSave ?? sinon.stub().resolves()
  const LoginAttempts = {
    create: sinon.stub().returns({ save }),
  }
  const apiServices = {
    buildJwt: sinon.stub().returns({ token: 'jwt-1' }),
    buildRefreshToken: sinon.stub().resolves({ token: 'refresh-1' }),
    validateJwt: sinon.stub().resolves(user),
    verifyJwtWithJwks: sinon.stub().resolves({ sub: 's', iss: 'i' }),
    getOidcUserLookupIdentifiers: sinon.stub().returns({ sub: 's', iss: 'i' }),
    findUserByOidcIdentifiers: sinon.stub().resolves(user),
    provisionOidcPassthroughUser: sinon.stub().resolves(user),
    refreshToken: sinon.stub().resolves({
      user,
      token: 'jwt-2',
      refreshToken: 'refresh-2',
    }),
    cleanupRefreshTokens: sinon.stub().resolves({ deletedCount: 2 }),
    getUserCruds: sinon.stub().returns({
      retrieve: sinon.stub().resolves(overrides.userInstance),
    }),
    apiKeyAuthLogin: loginFn,
    ...overrides.apiServices,
  }
  const coreServices = {
    isUserSystemAdmin: sinon.stub().resolves(true),
    getUserOrganizationAttributes: sinon.stub().resolves({}),
    isOrganizationAdmin: sinon.stub().resolves(false),
    ...overrides.coreServices,
  }
  const getServices = sinon.stub()
  getServices.withArgs(AuthNamespace.Api).returns(apiServices)

  const context = {
    config: {
      [AuthNamespace.Core]: {},
      [AuthNamespace.Api]: {
        authentication: {
          loginApproaches: overrides.loginApproaches ?? [
            LoginApproachServiceName.ApiKeyAuthLogin,
          ],
          noSaveLoginAttempts: overrides.noSaveLoginAttempts,
          loginPropsSchema: overrides.loginPropsSchema,
          jwtSecret: overrides.jwtSecret,
          oauth: overrides.oauthPassthrough
            ? { passthrough: overrides.oauthPassthrough }
            : undefined,
        },
      },
    },
    services: {
      [AuthNamespace.Core]: coreServices,
      [AuthNamespace.Api]: apiServices,
      getServices,
    },
    models: {
      [AuthNamespace.Core]: {
        getModels: () => ({
          LoginAttempts,
        }),
      },
    },
    log: {
      getInnerLogger: () => ({
        warn: sinon.stub(),
      }),
    },
  }

  return {
    context: context as any,
    apiServices,
    coreServices,
    loginFn,
    LoginAttempts,
    save,
  }
}

describe('/src/api/features.ts', () => {
  describe('#create()', () => {
    it('should sanitize login, authenticate, and refresh logs while preserving annotatedFunction metadata', () => {
      const input = createFeaturesContext()
      const features = create(input.context)

      assert.equal(features.login.functionName, 'login')
      assert.equal(features.authenticate.functionName, 'authenticate')
      assert.equal(features.refresh.functionName, 'refresh')

      const loginPolicy = getFunctionLoggingOptions(features.login)
      assert.isFunction(loginPolicy?.includeArgs)
      assert.deepEqual(
        (loginPolicy?.includeArgs as (props: any) => unknown)({
          request: {
            sharedSecretAuth: { secret: 'super-secret-value' },
          },
          ip: '127.0.0.1',
          userAgent: 'axios/1.23.0',
        }),
        {
          ip: '127.0.0.1',
          userAgent: 'axios/1.23.0',
          requestKeys: ['sharedSecretAuth'],
        }
      )
      assert.deepEqual(
        (loginPolicy?.includeResponse as (r: any) => unknown)({
          user: { id: 'u-1', passwordHash: 'secret-hash' },
          token: 'eyJ-secret-jwt',
          refreshToken: 'secret-refresh-token',
          loginApproach: '@node-in-layers/auth/api.sharedSecretAuthLogin',
        }),
        {
          userId: 'u-1',
          loginApproach: '@node-in-layers/auth/api.sharedSecretAuthLogin',
          hasToken: true,
          hasRefreshToken: true,
        }
      )

      const authPolicy = getFunctionLoggingOptions(features.authenticate)
      assert.isTrue(authPolicy?.omitArgs)
      assert.deepEqual(
        (authPolicy?.includeResponse as (r: any) => unknown)({
          id: 'u-1',
          enabled: true,
          passwordHash: 'secret-hash',
        }),
        {
          userId: 'u-1',
          enabled: true,
        }
      )

      const refreshPolicy = getFunctionLoggingOptions(features.refresh)
      assert.deepEqual(
        (refreshPolicy?.includeArgs as (props: any) => unknown)({
          request: { refreshToken: 'raw-refresh-token' },
          ip: '127.0.0.1',
        }),
        {
          ip: '127.0.0.1',
          hasRefreshToken: true,
        }
      )
      assert.deepEqual(
        (refreshPolicy?.includeResponse as (r: any) => unknown)({
          user: { id: 'u-1' },
          token: 'new-jwt',
          refreshToken: 'new-refresh',
        }),
        {
          userId: 'u-1',
          hasToken: true,
          hasRefreshToken: true,
        }
      )
    })
  })

  describe('#login()', () => {
    it('should return tokens when a login approach succeeds', async () => {
      const input = createFeaturesContext()
      const features = create(input.context)
      const actual = await features.login({
        request: { apiKeyAuth: { key: 'k-1' } },
        ip: '127.0.0.1',
      })
      assert.isFalse(isErrorObject(actual))
      assert.equal((actual as any).token, 'jwt-1')
      assert.equal((actual as any).refreshToken, 'refresh-1')
      assert.equal(input.LoginAttempts.create.callCount, 1)
    })

    it('should return LOGIN_SCHEMA_INVALID when the request fails the schema', async () => {
      const input = createFeaturesContext()
      const features = create(input.context)
      const actual = await features.login({
        request: {},
      })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'LOGIN_SCHEMA_INVALID')
    })

    it('should return LOGIN_FAILED when no approach succeeds', async () => {
      const input = createFeaturesContext({
        loginFn: sinon.stub().resolves(undefined),
      })
      const features = create(input.context)
      const actual = await features.login({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'LOGIN_FAILED')
    })

    it('should treat a thrown login approach as a failed approach', async () => {
      const input = createFeaturesContext({
        loginFn: sinon.stub().rejects(new Error('boom')),
      })
      const features = create(input.context)
      const actual = await features.login({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'LOGIN_FAILED')
    })

    it('should return LOGIN_ERROR when jwt construction throws', async () => {
      const input = createFeaturesContext({
        apiServices: {
          buildJwt: sinon.stub().throws(new Error('jwt failed')),
        },
      })
      const features = create(input.context)
      const actual = await features.login({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'LOGIN_ERROR')
    })

    it('should return the original error object when login throws one', async () => {
      const errorObject = createErrorObject('CUSTOM', 'custom login error')
      const input = createFeaturesContext({
        apiServices: {
          buildJwt: sinon.stub().throws(errorObject),
        },
      })
      const features = create(input.context)
      const actual = await features.login({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.deepEqual(actual, errorObject)
    })

    it('should skip saving login attempts when configured', async () => {
      const input = createFeaturesContext({ noSaveLoginAttempts: true })
      const features = create(input.context)
      await features.login({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.equal(input.LoginAttempts.create.callCount, 0)
    })

    it('should ignore login attempt save failures', async () => {
      const input = createFeaturesContext({
        loginAttemptsSave: sinon.stub().rejects(new Error('db down')),
      })
      const features = create(input.context)
      const actual = await features.login({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.isFalse(isErrorObject(actual))
    })

    it('should stop trying subsequent login approaches after the first succeeds', async () => {
      const secondApproach = sinon.stub().resolves(user)
      const input = createFeaturesContext({
        loginApproaches: [
          LoginApproachServiceName.ApiKeyAuthLogin,
          LoginApproachServiceName.BasicAuthLogin,
        ],
        apiServices: {
          basicAuthLogin: secondApproach,
        },
      })
      const features = create(input.context)
      const actual = await features.login({
        request: { apiKeyAuth: { key: 'k-1' } },
      })
      assert.isFalse(isErrorObject(actual))
      assert.equal(secondApproach.callCount, 0)
    })
  })

  describe('#authenticate()', () => {
    it('should return the user from local jwt validation', async () => {
      const input = createFeaturesContext()
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'jwt-1' })
      assert.deepEqual(actual, user)
    })

    it('should return AUTH_FAILED when local jwt validation fails', async () => {
      const input = createFeaturesContext({
        apiServices: {
          validateJwt: sinon.stub().rejects(new Error('bad jwt')),
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'bad' })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'AUTH_FAILED')
    })

    it('should accept a non-empty opaque passthrough token', async () => {
      const input = createFeaturesContext({
        oauthPassthrough: {
          enabled: true,
          validateMode: OAuthPassthroughValidateMode.Opaque,
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'opaque' })
      assert.isUndefined(actual)
    })

    it('should reject an empty opaque passthrough token', async () => {
      const input = createFeaturesContext({
        oauthPassthrough: {
          enabled: true,
          validateMode: OAuthPassthroughValidateMode.Opaque,
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: '   ' })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'AUTH_FAILED')
    })

    it('should return an existing user for jwks passthrough', async () => {
      const input = createFeaturesContext({
        oauthPassthrough: {
          enabled: true,
          validateMode: OAuthPassthroughValidateMode.Jwks,
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'jwt' })
      assert.deepEqual(actual, user)
    })

    it('should auto-provision a user when jwks passthrough finds none', async () => {
      const input = createFeaturesContext({
        oauthPassthrough: {
          enabled: true,
          autoProvision: true,
        },
        apiServices: {
          findUserByOidcIdentifiers: sinon.stub().resolves(undefined),
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'jwt' })
      assert.deepEqual(actual, user)
      assert.equal(input.apiServices.provisionOidcPassthroughUser.callCount, 1)
    })

    it('should fail jwks passthrough when the user is missing and autoProvision is false', async () => {
      const input = createFeaturesContext({
        oauthPassthrough: {
          enabled: true,
          autoProvision: false,
        },
        apiServices: {
          findUserByOidcIdentifiers: sinon.stub().resolves(undefined),
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'jwt' })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'AUTH_FAILED')
    })

    it('should fall back to local jwt validation when jwks fails and jwtSecret is set', async () => {
      const input = createFeaturesContext({
        jwtSecret: 'secret',
        oauthPassthrough: { enabled: true },
        apiServices: {
          verifyJwtWithJwks: sinon.stub().rejects(new Error('jwks failed')),
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'jwt' })
      assert.deepEqual(actual, user)
    })

    it('should fail when jwks validation fails and no jwtSecret is configured', async () => {
      const input = createFeaturesContext({
        oauthPassthrough: { enabled: true },
        apiServices: {
          verifyJwtWithJwks: sinon.stub().rejects(new Error('jwks failed')),
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'jwt' })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'AUTH_FAILED')
    })

    it('should fail when passthrough validateMode is unsupported', async () => {
      const input = createFeaturesContext({
        oauthPassthrough: {
          enabled: true,
          validateMode: 'unsupported',
        },
      })
      const features = create(input.context)
      const actual = await features.authenticate({ token: 'jwt' })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'AUTH_FAILED')
    })
  })

  describe('#refresh()', () => {
    it('should return REFRESH_TOKEN_MISSING when the request has no refresh token', async () => {
      const input = createFeaturesContext()
      const features = create(input.context)
      const actual = await features.refresh({ request: {} })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'REFRESH_TOKEN_MISSING')
    })

    it('should return refreshed tokens', async () => {
      const input = createFeaturesContext()
      const features = create(input.context)
      const actual = await features.refresh({
        request: { refreshToken: 'r-1' },
      })
      assert.equal((actual as any).token, 'jwt-2')
    })

    it('should return REFRESH_FAILED when refreshToken throws', async () => {
      const input = createFeaturesContext({
        apiServices: {
          refreshToken: sinon.stub().rejects(new Error('expired')),
        },
      })
      const features = create(input.context)
      const actual = await features.refresh({
        request: { refreshToken: 'r-1' },
      })
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'REFRESH_FAILED')
    })
  })

  describe('#cleanupRefreshTokens()', () => {
    it('should return the deleted count', async () => {
      const input = createFeaturesContext()
      const features = create(input.context)
      const actual = await features.cleanupRefreshTokens({})
      assert.deepEqual(actual, { deletedCount: 2 })
    })

    it('should return REFRESH_TOKEN_CLEANUP_FAILED when cleanup throws', async () => {
      const input = createFeaturesContext({
        apiServices: {
          cleanupRefreshTokens: sinon.stub().rejects(new Error('cleanup')),
        },
      })
      const features = create(input.context)
      const actual = await features.cleanupRefreshTokens({})
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'REFRESH_TOKEN_CLEANUP_FAILED')
    })
  })

  describe('#authorize()', () => {
    const policyProps = {
      domain: 'auth',
      resourceType: ResourceTypeForPolicy.Models,
      resource: 'Users',
      action: ActionForPolicy.Retrieve,
      userId: 'u-1',
    }

    it('should return USER_NOT_FOUND when the user cannot be retrieved', async () => {
      const input = createFeaturesContext({ userInstance: undefined })
      const features = create(input.context)
      const actual = await features.authorize(policyProps)
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'USER_NOT_FOUND')
    })

    it('should return USER_NOT_ENABLED when the user is disabled', async () => {
      const input = createFeaturesContext({
        userInstance: {
          get: { enabled: () => false },
          toObj: async () => user,
        },
      })
      const features = create(input.context)
      const actual = await features.authorize(policyProps)
      assert.isTrue(isErrorObject(actual))
      assert.equal((actual as any).error.code, 'USER_NOT_ENABLED')
    })

    it('should allow a system admin', async () => {
      const input = createFeaturesContext({
        userInstance: {
          get: { enabled: () => true },
          toObj: async () => user,
        },
      })
      const features = create(input.context)
      const actual = await features.authorize(policyProps)
      assert.deepEqual(actual, { action: PolicyAction.Allow })
    })

    it('should check organization admin when organizationId is present', async () => {
      const input = createFeaturesContext({
        userInstance: {
          get: { enabled: () => true },
          toObj: async () => user,
        },
        coreServices: {
          isUserSystemAdmin: sinon.stub().resolves(false),
          isOrganizationAdmin: sinon.stub().resolves(true),
        },
      })
      const features = create(input.context)
      const actual = await features.authorize({
        ...policyProps,
        organizationId: 'org-1',
      })
      assert.deepEqual(actual, { action: PolicyAction.Allow })
      assert.equal(input.coreServices.isOrganizationAdmin.callCount, 1)
    })

    it('should deny a non-admin user because no policies are loaded', async () => {
      const input = createFeaturesContext({
        userInstance: {
          get: { enabled: () => true },
          toObj: async () => user,
        },
        coreServices: {
          isUserSystemAdmin: sinon.stub().resolves(false),
          isOrganizationAdmin: sinon.stub().resolves(false),
        },
      })
      const features = create(input.context)
      const actual = await features.authorize(policyProps)
      assert.deepEqual(actual, { action: PolicyAction.Deny })
    })
  })
})
