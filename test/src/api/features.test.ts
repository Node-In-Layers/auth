import { assert } from 'chai'
import { getFunctionLoggingOptions } from '@node-in-layers/core'
import { create } from '../../../src/api/features.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/api/features.ts', () => {
  describe('#create()', () => {
    it('should sanitize login, authenticate, and refresh logs while preserving annotatedFunction metadata', () => {
      const features = create({
        config: {
          [AuthNamespace.Core]: {},
          [AuthNamespace.Api]: {
            authentication: {
              loginApproaches: [],
            },
          },
        },
        services: {
          [AuthNamespace.Core]: {},
          [AuthNamespace.Api]: {},
        },
        models: {
          [AuthNamespace.Core]: {
            getModels: () => ({
              LoginAttempts: {},
            }),
          },
        },
        log: {
          getInnerLogger: () => ({ warn: () => undefined }),
        },
      } as any)

      // Annotated function metadata must remain intact after sanitizeLogging()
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
})
