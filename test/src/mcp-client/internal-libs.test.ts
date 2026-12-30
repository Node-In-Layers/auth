import { assert } from 'chai'
import { Domain } from '@node-in-layers/core'
import { McpClientNamespace } from '@node-in-layers/mcp-client/types.js'
import * as authClient from '../../../src/client/index.js'
import {
  buildMergedMcpClientConfig,
  mergeAuthClientDomain,
  resolveAuthClientSlice,
  resolveMcpHttpBaseUrl,
} from '../../../src/mcp-client/internal-libs.js'
import { AuthNamespace } from '../../../src/types.js'

const dummyDomain = {
  name: 'widgets',
} as unknown as Domain

const baseMcpSlice = {
  domains: [dummyDomain],
  mcp: {
    connection: {
      type: 'http' as const,
      url: 'https://mcp.example.com',
    },
  },
}

describe('/src/mcp-client/internal-libs.ts', () => {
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

  describe('#resolveMcpHttpBaseUrl()', () => {
    it('should return connection.url for http connections', () => {
      assert.equal(
        resolveMcpHttpBaseUrl(baseMcpSlice),
        'https://mcp.example.com'
      )
    })

    it('should return undefined for cli connections', () => {
      assert.isUndefined(
        resolveMcpHttpBaseUrl({
          domains: [dummyDomain],
          mcp: {
            connection: {
              type: 'cli',
              path: '/usr/local/bin/mcp',
            },
          },
        })
      )
    })
  })

  describe('#resolveAuthClientSlice()', () => {
    it('should prefer explicit [AuthNamespace.Client].baseUrl over api clientBaseUrl and mcpBaseUrl', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [McpClientNamespace.client]: baseMcpSlice,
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
        'https://mcp.example.com'
      )
      assert.deepEqual(slice, {
        baseUrl: 'https://explicit-auth.example.com',
        loginPath: '/v2/login',
      })
    })

    it('should fill missing baseUrl on [AuthNamespace.Client] from api clientBaseUrl before mcpBaseUrl', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [McpClientNamespace.client]: baseMcpSlice,
          [AuthNamespace.Api]: {
            authentication: {
              clientBaseUrl: 'https://api-fallback.example.com',
              loginApproaches: [],
            },
          },
          [AuthNamespace.Client]: {
            credentials: { apiKeyAuth: { key: 'k-1' } },
          },
        },
        'https://mcp.example.com'
      )
      assert.deepEqual(slice, {
        baseUrl: 'https://api-fallback.example.com',
        credentials: { apiKeyAuth: { key: 'k-1' } },
      })
    })

    it('should fill missing baseUrl on [AuthNamespace.Client] from mcpBaseUrl when api clientBaseUrl is absent', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [McpClientNamespace.client]: baseMcpSlice,
          [AuthNamespace.Client]: {
            credentials: { apiKeyAuth: { key: 'k-1' } },
          },
        },
        'https://mcp.example.com'
      )
      assert.deepEqual(slice, {
        baseUrl: 'https://mcp.example.com',
        credentials: { apiKeyAuth: { key: 'k-1' } },
      })
    })

    it('should synthesize [AuthNamespace.Client] from api clientBaseUrl when slice is omitted', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [McpClientNamespace.client]: baseMcpSlice,
          [AuthNamespace.Api]: {
            authentication: {
              clientBaseUrl: 'https://legacy-auth.example.com',
              loginApproaches: [],
            },
          },
        },
        'https://mcp.example.com'
      )
      assert.deepEqual(slice, {
        baseUrl: 'https://legacy-auth.example.com',
      })
    })

    it('should synthesize [AuthNamespace.Client] from mcpBaseUrl when slice and api clientBaseUrl are omitted', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [McpClientNamespace.client]: baseMcpSlice,
        },
        'https://mcp.example.com'
      )
      assert.deepEqual(slice, {
        baseUrl: 'https://mcp.example.com',
      })
    })

    it('should return the auth client slice unchanged when no baseUrl can be derived', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [McpClientNamespace.client]: {
            domains: [dummyDomain],
            mcp: {
              connection: {
                type: 'cli',
                path: '/usr/local/bin/mcp',
              },
            },
          },
          [AuthNamespace.Client]: {
            credentials: { apiKeyAuth: { key: 'k-1' } },
          },
        },
        undefined
      )
      assert.deepEqual(slice, {
        credentials: { apiKeyAuth: { key: 'k-1' } },
      })
    })

    it('should return undefined when slice is omitted and no baseUrl can be derived (cli connection)', () => {
      const slice = resolveAuthClientSlice(
        {
          environment: 'test',
          [McpClientNamespace.client]: {
            domains: [dummyDomain],
            mcp: {
              connection: {
                type: 'cli',
                path: '/usr/local/bin/mcp',
              },
            },
          },
        },
        undefined
      )
      assert.isUndefined(slice)
    })
  })

  describe('#buildMergedMcpClientConfig()', () => {
    it('should throw when [McpClientNamespace.client] slice is missing', () => {
      assert.throws(
        () => buildMergedMcpClientConfig({ environment: 'test' } as any),
        /Missing required @node-in-layers\/mcp-client\/client configuration/u
      )
    })

    it('should default authAdapter module and authFunctionName while preserving custom overrides', () => {
      const defaultMerged = buildMergedMcpClientConfig({
        environment: 'test',
        [McpClientNamespace.client]: baseMcpSlice,
      })
      assert.equal(
        defaultMerged[McpClientNamespace.client].authAdapter.module,
        authClient.name
      )
      assert.equal(
        defaultMerged[McpClientNamespace.client].authAdapter.authFunctionName,
        'getAuth'
      )
      assert.deepEqual(defaultMerged[AuthNamespace.Client], {
        baseUrl: 'https://mcp.example.com',
      })

      const customMerged = buildMergedMcpClientConfig({
        environment: 'test',
        [McpClientNamespace.client]: {
          ...baseMcpSlice,
          authAdapter: {
            module: 'custom-auth',
            authFunctionName: 'resolveAuth',
          },
        },
      })
      assert.equal(
        customMerged[McpClientNamespace.client].authAdapter.module,
        'custom-auth'
      )
      assert.equal(
        customMerged[McpClientNamespace.client].authAdapter.authFunctionName,
        'resolveAuth'
      )
    })

    it('should omit the auth client slice when no baseUrl can be resolved', () => {
      const merged = buildMergedMcpClientConfig({
        environment: 'test',
        [McpClientNamespace.client]: {
          domains: [dummyDomain],
          mcp: {
            connection: {
              type: 'cli',
              path: '/usr/local/bin/mcp',
            },
          },
        },
      })
      assert.isUndefined(merged[AuthNamespace.Client])
    })
  })
})
