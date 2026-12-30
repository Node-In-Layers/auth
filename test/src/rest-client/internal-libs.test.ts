import { assert } from 'chai'
import { Domain } from '@node-in-layers/core'
import { RestClientNamespace } from '@node-in-layers/rest-client/types.js'
import * as authClient from '../../../src/client/index.js'
import {
  buildMergedRestClientConfig,
  mergeAuthClientDomain,
  resolveAuthClientSlice,
} from '../../../src/rest-client/internal-libs.js'
import { AuthNamespace } from '../../../src/types.js'

const dummyDomain = {
  name: 'widgets',
} as unknown as Domain

const baseRestSlice = {
  domains: [dummyDomain],
  baseUrl: 'https://api.example.com',
}

describe('/src/rest-client/internal-libs.ts', () => {
  describe('#mergeAuthClientDomain()', () => {
    it('should append authClient when not present without mutating input array', () => {
      const input: readonly Domain[] = [dummyDomain]
      const result = mergeAuthClientDomain(input)
      assert.equal(input.length, 1)
      assert.deepEqual(
        result.map(d => d.name),
        ['widgets', authClient.name]
      )
    })

    it('should not duplicate authClient when already present', () => {
      const input: readonly Domain[] = [
        dummyDomain,
        authClient as unknown as Domain,
      ]
      const result = mergeAuthClientDomain(input)
      assert.strictEqual(result, input)
      assert.equal(result.filter(d => d.name === authClient.name).length, 1)
    })
  })

  describe('#resolveAuthClientSlice()', () => {
    it('should prefer explicit [AuthNamespace.Client].baseUrl over api clientBaseUrl and restBaseUrl', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [RestClientNamespace.Client]: baseRestSlice,
          [AuthNamespace.Api]: {
            authentication: {
              clientBaseUrl: 'https://api-fallback.example.com',
              loginApproaches: [],
            },
          },
          [AuthNamespace.Client]: {
            baseUrl: 'https://explicit-auth.example.com',
            loginPath: '/v2/login',
          },
        },
        'https://api.example.com'
      )
      assert.deepEqual(slice, {
        baseUrl: 'https://explicit-auth.example.com',
        loginPath: '/v2/login',
      })
    })

    it('should synthesize [AuthNamespace.Client] from api clientBaseUrl when slice is omitted', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [RestClientNamespace.Client]: baseRestSlice,
          [AuthNamespace.Api]: {
            authentication: {
              clientBaseUrl: 'https://legacy-auth.example.com',
              loginApproaches: [],
            },
          },
        },
        'https://api.example.com'
      )
      assert.deepEqual(slice, {
        baseUrl: 'https://legacy-auth.example.com',
      })
    })

    it('should default baseUrl from restBaseUrl when slice and api clientBaseUrl are omitted', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [RestClientNamespace.Client]: baseRestSlice,
        },
        'https://api.example.com'
      )
      assert.deepEqual(slice, {
        baseUrl: 'https://api.example.com',
      })
    })

    it('should return undefined when no baseUrl can be resolved', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [RestClientNamespace.Client]: {
            domains: [dummyDomain],
            baseUrl: '',
          },
        },
        ''
      )
      assert.isUndefined(slice)
    })
  })

  describe('#buildMergedRestClientConfig()', () => {
    it('should throw when [RestClientNamespace.Client] slice is missing', () => {
      assert.throws(
        () => buildMergedRestClientConfig({ environment: 'test' } as any),
        /Missing required @node-in-layers\/rest-client\/client configuration/u
      )
    })

    it('should default authAdapter module and authFunctionName while preserving custom overrides', () => {
      const defaultMerged = buildMergedRestClientConfig({
        environment: 'test',
        [RestClientNamespace.Client]: baseRestSlice,
      })
      assert.equal(
        defaultMerged[RestClientNamespace.Client].authAdapter.module,
        authClient.name
      )
      assert.equal(
        defaultMerged[RestClientNamespace.Client].authAdapter.authFunctionName,
        'getAuth'
      )
      assert.deepEqual(defaultMerged[AuthNamespace.Client], {
        baseUrl: 'https://api.example.com',
      })

      const customMerged = buildMergedRestClientConfig({
        environment: 'test',
        [RestClientNamespace.Client]: {
          ...baseRestSlice,
          authAdapter: {
            module: 'custom-auth',
            authFunctionName: 'resolveAuth',
          },
        },
      })
      assert.equal(
        customMerged[RestClientNamespace.Client].authAdapter.module,
        'custom-auth'
      )
      assert.equal(
        customMerged[RestClientNamespace.Client].authAdapter.authFunctionName,
        'resolveAuth'
      )
    })

    it('should omit [AuthNamespace.Client] when no baseUrl can be resolved', () => {
      const actual = buildMergedRestClientConfig({
        environment: 'test',
        [RestClientNamespace.Client]: {
          domains: [dummyDomain],
          baseUrl: '',
        },
      })
      assert.isUndefined(actual[AuthNamespace.Client])
    })
  })
})
