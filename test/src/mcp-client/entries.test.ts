import { assert } from 'chai'
import sinon from 'sinon'
import axios, { AxiosInstance } from 'axios'
import { annotatedFunction, FeaturesContext } from '@node-in-layers/core'
import {
  McpClientNamespace,
  data as mcpClientData,
  mcp as mcpClientMcp,
} from '@node-in-layers/mcp-client'
import { z } from 'zod'
import { createClient } from '../../../src/mcp-client/entries.js'
import * as authClient from '../../../src/client/index.js'
import { AuthNamespace } from '../../../src/types.js'

const widgetAnnotation = {
  domain: 'widgets',
  functionName: 'getWidget',
  description: 'Fetch a widget by id',
  args: z.object({ id: z.string() }),
  returns: z.object({ id: z.string(), title: z.string() }),
}

const makeWidgetsDomain = () => ({
  name: 'widgets',
  services: {
    create: () => ({}),
  },
  features: {
    create: (context: FeaturesContext) => {
      const mcpServices = context.services[McpClientNamespace.mcp] as {
        createMcpFeature: (
          props: typeof widgetAnnotation
        ) => ReturnType<typeof annotatedFunction>
      }
      return {
        getWidget: mcpServices.createMcpFeature(widgetAnnotation),
      }
    },
  },
})

const makeStubAxios = (post: sinon.SinonStub): AxiosInstance =>
  ({
    post,
    request: sinon.stub(),
    interceptors: {
      request: { use: sinon.stub().returns(1), eject: sinon.stub() },
      response: { use: sinon.stub().returns(1), eject: sinon.stub() },
    },
  }) as unknown as AxiosInstance

const getHeaderFromInit = (
  init: RequestInit | undefined,
  name: string
): string | undefined => {
  const headers = init?.headers
  if (!headers) {
    return undefined
  }
  if (headers instanceof Headers) {
    return headers.get(name) ?? undefined
  }
  if (Array.isArray(headers)) {
    const found = headers.find(([k]) => k.toLowerCase() === name.toLowerCase())
    return found?.[1]
  }
  const key = Object.keys(headers).find(
    k => k.toLowerCase() === name.toLowerCase()
  )
  return key ? (headers as Record<string, string>)[key] : undefined
}

const makeStubMcpFetch = (toolPayload: Record<string, unknown>) => {
  const authHeadersSeen: Array<string | undefined> = []
  const fetchStub = sinon
    .stub(globalThis, 'fetch')
    .callsFake(async (_input, init) => {
      authHeadersSeen.push(getHeaderFromInit(init, 'authorization'))
      const bodyText = typeof init?.body === 'string' ? init.body : '{}'
      const rpc = JSON.parse(bodyText) as {
        id?: string | number
        method?: string
      }
      if (rpc.method === 'initialize') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              protocolVersion: '2025-03-26',
              capabilities: {},
              serverInfo: { name: 'test-mcp', version: '1.0.0' },
            },
          }),
          {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }
        )
      }
      if (rpc.method === 'notifications/initialized') {
        return new Response(null, { status: 202 })
      }
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(toolPayload) }],
          },
        }),
        {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }
      )
    })
  return { fetchStub, authHeadersSeen }
}

describe('/src/mcp-client/entries.ts', () => {
  describe('#createClient()', () => {
    afterEach(() => {
      sinon.restore()
    })

    it('should throw when mcp-client config slice is missing', async () => {
      const err = await createClient({
        environment: 'test',
      } as any).then(
        () => undefined,
        error => error as Error
      )
      assert.isDefined(err)
      assert.match(
        err?.message || '',
        /Missing required @node-in-layers\/mcp-client\/client configuration/u
      )
    })

    it('should compose mcp-client with auth/client, default auth baseUrl from http connection.url, and attach Bearer token to MCP feature calls', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'mcp-jwt-1',
          refreshToken: 'mcp-refresh-1',
          loginApproach: 'sharedSecret',
          user: { id: 'svc-1' },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post))
      const { authHeadersSeen } = makeStubMcpFetch({ id: 'w-1', title: 'Cog' })

      const client = await createClient<{
        widgets: {
          getWidget: (args: {
            id: string
          }) => Promise<{ id: string; title: string }>
        }
      }>({
        environment: 'test',
        [McpClientNamespace.client]: {
          domains: [mcpClientData, mcpClientMcp, makeWidgetsDomain()],
          mcp: {
            connection: {
              type: 'http',
              url: 'https://mcp.example.com',
            },
          },
        },
        [AuthNamespace.Client]: {
          credentials: {
            sharedSecretAuth: {
              secret: 'top-secret',
              serviceName: 'billing-worker',
            },
          },
        },
      })

      assert.isFunction(client.login)
      assert.isFunction(client.refresh)
      assert.isFunction(client.getAuth)
      assert.isFunction(client.getState)
      assert.isFunction(client.setState)
      assert.isFunction(client.logout)

      const widget = await client.widgets.getWidget({ id: 'w-1' })

      assert.deepEqual(widget, { id: 'w-1', title: 'Cog' })
      assert.equal(post.callCount, 1)
      assert.equal(post.firstCall.args[0], 'https://mcp.example.com/login')
      assert.deepEqual(post.firstCall.args[1], {
        sharedSecretAuth: {
          secret: 'top-secret',
          serviceName: 'billing-worker',
        },
      })
      assert.isAbove(authHeadersSeen.length, 0)
      assert.isTrue(authHeadersSeen.every(h => h === 'Bearer mcp-jwt-1'))
    })

    it('should support manual login() when [AuthNamespace.Client] slice is omitted completely', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'manual-mcp-jwt',
          refreshToken: 'manual-mcp-ref',
          loginApproach: 'basic',
          user: {
            id: 'user-1',
            email: 'user@example.com',
            firstName: 'Test',
            lastName: 'User',
            enabled: true,
          },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post))
      const { authHeadersSeen } = makeStubMcpFetch({
        id: 'w-2',
        title: 'Sprocket',
      })

      const client = await createClient<{
        widgets: {
          getWidget: (args: {
            id: string
          }) => Promise<{ id: string; title: string }>
        }
      }>({
        environment: 'test',
        [McpClientNamespace.client]: {
          domains: [mcpClientData, mcpClientMcp, makeWidgetsDomain()],
          mcp: {
            connection: {
              type: 'http',
              url: 'https://mcp.example.com',
            },
          },
        },
      })

      const loginResult = await client.login({
        basicAuth: { identifier: 'user@example.com', password: 'secret' },
      })
      assert.equal(loginResult.token, 'manual-mcp-jwt')
      assert.equal(post.firstCall.args[0], 'https://mcp.example.com/login')

      const widget = await client.widgets.getWidget({ id: 'w-2' })
      assert.deepEqual(widget, { id: 'w-2', title: 'Sprocket' })
      assert.isAbove(authHeadersSeen.length, 0)
      assert.isTrue(authHeadersSeen.every(h => h === 'Bearer manual-mcp-jwt'))
    })

    it('should honor explicit [AuthNamespace.Client].baseUrl and avoid duplicating authClient in domains', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'separate-auth-jwt',
          loginApproach: 'apiKey',
          user: { id: 'u-sep' },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post))
      const { authHeadersSeen } = makeStubMcpFetch({ id: 'w-3', title: 'Bolt' })

      const client = await createClient<{
        widgets: {
          getWidget: (args: {
            id: string
          }) => Promise<{ id: string; title: string }>
        }
      }>({
        environment: 'test',
        [McpClientNamespace.client]: {
          domains: [
            mcpClientData,
            mcpClientMcp,
            authClient as any,
            makeWidgetsDomain(),
          ],
          mcp: {
            connection: {
              type: 'http',
              url: 'https://mcp.example.com',
            },
          },
        },
        [AuthNamespace.Client]: {
          baseUrl: 'https://auth.example.com',
          loginPath: '/v2/login',
          credentials: {
            apiKeyAuth: { key: 'api-key-xyz' },
          },
        },
      })

      await client.widgets.getWidget({ id: 'w-3' })
      assert.equal(post.firstCall.args[0], 'https://auth.example.com/v2/login')
      assert.isAbove(authHeadersSeen.length, 0)
      assert.isTrue(
        authHeadersSeen.every(h => h === 'Bearer separate-auth-jwt')
      )
    })

    it('should respect [AuthNamespace.Api].authentication.clientBaseUrl when [AuthNamespace.Client] is omitted', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'api-config-jwt',
          loginApproach: 'basic',
          user: {
            id: 'u-api',
            email: 'api@example.com',
            firstName: 'Api',
            lastName: 'User',
            enabled: true,
          },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post))

      const client = await createClient({
        environment: 'test',
        [AuthNamespace.Api]: {
          authentication: {
            clientBaseUrl: 'https://legacy-auth.example.com',
            loginApproaches: [],
          },
        },
        [McpClientNamespace.client]: {
          domains: [mcpClientData, mcpClientMcp, makeWidgetsDomain()],
          mcp: {
            connection: {
              type: 'http',
              url: 'https://mcp.example.com',
            },
          },
        },
      })

      const loginResult = await client.login({
        basicAuth: { identifier: 'u', password: 'p' },
      })
      assert.equal(loginResult.token, 'api-config-jwt')
      assert.equal(
        post.firstCall.args[0],
        'https://legacy-auth.example.com/login'
      )
    })

    it('should keep auth state isolated across separate createClient() connections', async () => {
      const post = sinon.stub()
      post.onCall(0).resolves({
        data: {
          token: 'tenant-a-jwt',
          loginApproach: 'apiKey',
          user: { id: 'u-a' },
        },
      })
      post.onCall(1).resolves({
        data: {
          token: 'tenant-b-jwt',
          loginApproach: 'apiKey',
          user: { id: 'u-b' },
        },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post))

      const clientA = await createClient({
        environment: 'test',
        [McpClientNamespace.client]: {
          domains: [mcpClientData, mcpClientMcp, makeWidgetsDomain()],
          mcp: {
            connection: {
              type: 'http',
              url: 'https://a.example.com',
            },
          },
        },
        [AuthNamespace.Client]: {
          credentials: { apiKeyAuth: { key: 'key-a' } },
        },
      })

      const clientB = await createClient({
        environment: 'test',
        [McpClientNamespace.client]: {
          domains: [mcpClientData, mcpClientMcp, makeWidgetsDomain()],
          mcp: {
            connection: {
              type: 'http',
              url: 'https://b.example.com',
            },
          },
        },
        [AuthNamespace.Client]: {
          credentials: { apiKeyAuth: { key: 'key-b' } },
        },
      })

      assert.equal((await clientA.getAuth())?.key, 'tenant-a-jwt')
      assert.equal((await clientB.getAuth())?.key, 'tenant-b-jwt')
      await clientA.logout()
      assert.equal((await clientB.getAuth())?.key, 'tenant-b-jwt')
    })

    it('should fall back to an empty object when the auth client domain exposes no features', async () => {
      const customAuthDomain = {
        name: authClient.name,
      }
      const client = await createClient({
        environment: 'test',
        [McpClientNamespace.client]: {
          domains: [
            mcpClientData,
            mcpClientMcp,
            customAuthDomain as any,
            makeWidgetsDomain(),
          ],
          mcp: {
            connection: {
              type: 'http',
              url: 'https://mcp.example.com',
            },
          },
        },
      })
      assert.isUndefined((client as any).login)
    })
  })
})
