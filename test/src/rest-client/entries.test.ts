import { assert } from 'chai'
import sinon from 'sinon'
import axios, { AxiosInstance } from 'axios'
import { annotatedFunction, FeaturesContext } from '@node-in-layers/core'
import { RestClientNamespace } from '@node-in-layers/rest-client/types.js'
import * as restData from '@node-in-layers/rest-client/data/index.js'
import * as restCore from '@node-in-layers/rest-client/core/index.js'
import { z } from 'zod'
import { createClient } from '../../../src/rest-client/entries.js'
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
      const restCoreServices = context.services[RestClientNamespace.Core] as {
        createRestFeature: (
          props: typeof widgetAnnotation
        ) => ReturnType<typeof annotatedFunction>
      }
      return {
        getWidget: restCoreServices.createRestFeature(widgetAnnotation),
      }
    },
  },
})

const makeStubAxios = (
  post: sinon.SinonStub,
  request: sinon.SinonStub
): AxiosInstance =>
  ({
    post,
    request,
    interceptors: {
      request: { use: sinon.stub().returns(1), eject: sinon.stub() },
      response: { use: sinon.stub().returns(1), eject: sinon.stub() },
    },
  }) as unknown as AxiosInstance

describe('/src/rest-client/entries.ts', () => {
  describe('#createClient()', () => {
    afterEach(() => {
      sinon.restore()
    })

    it('should throw when rest-client config slice is missing', async () => {
      const err = await createClient({
        environment: 'test',
      } as any).then(
        () => undefined,
        error => error as Error
      )
      assert.isDefined(err)
      assert.match(
        err?.message || '',
        /Missing required @node-in-layers\/rest-client\/client configuration/u
      )
    })

    it('should compose rest-client with auth/client, default auth baseUrl from rest baseUrl, and attach Bearer token to REST feature calls', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'rest-jwt-1',
          refreshToken: 'rest-refresh-1',
          loginApproach: 'sharedSecret',
          user: { id: 'svc-1' },
        },
      })
      const request = sinon.stub().resolves({
        data: { id: 'w-1', title: 'Cog' },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post, request))

      const client = await createClient<{
        widgets: {
          getWidget: (args: {
            id: string
          }) => Promise<{ id: string; title: string }>
        }
      }>({
        environment: 'test',
        [RestClientNamespace.Client]: {
          domains: [restData, restCore, makeWidgetsDomain()],
          baseUrl: 'https://api.example.com',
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
      assert.equal(post.firstCall.args[0], 'https://api.example.com/login')
      assert.deepEqual(post.firstCall.args[1], {
        sharedSecretAuth: {
          secret: 'top-secret',
          serviceName: 'billing-worker',
        },
      })
      assert.equal(request.callCount, 1)
      assert.equal(
        request.firstCall.args[0].headers.Authorization,
        'Bearer rest-jwt-1'
      )
    })

    it('should support manual login() when [AuthNamespace.Client] slice is omitted completely', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'manual-jwt',
          refreshToken: 'manual-ref',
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
      const request = sinon.stub().resolves({
        data: { id: 'w-2', title: 'Sprocket' },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post, request))

      const client = await createClient<{
        widgets: {
          getWidget: (args: {
            id: string
          }) => Promise<{ id: string; title: string }>
        }
      }>({
        environment: 'test',
        [RestClientNamespace.Client]: {
          domains: [restData, restCore, makeWidgetsDomain()],
          baseUrl: 'https://api.example.com',
        },
      })

      const loginResult = await client.login({
        basicAuth: { identifier: 'user@example.com', password: 'secret' },
      })
      assert.equal(loginResult.token, 'manual-jwt')
      assert.equal(post.firstCall.args[0], 'https://api.example.com/login')

      const widget = await client.widgets.getWidget({ id: 'w-2' })
      assert.deepEqual(widget, { id: 'w-2', title: 'Sprocket' })
      assert.equal(
        request.firstCall.args[0].headers.Authorization,
        'Bearer manual-jwt'
      )
    })

    it('should honor explicit [AuthNamespace.Client].baseUrl and avoid duplicating authClient in domains', async () => {
      const post = sinon.stub().resolves({
        data: {
          token: 'separate-auth-jwt',
          loginApproach: 'apiKey',
          user: { id: 'u-sep' },
        },
      })
      const request = sinon.stub().resolves({
        data: { id: 'w-3', title: 'Bolt' },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post, request))

      const client = await createClient<{
        widgets: {
          getWidget: (args: {
            id: string
          }) => Promise<{ id: string; title: string }>
        }
      }>({
        environment: 'test',
        [RestClientNamespace.Client]: {
          domains: [restData, restCore, authClient as any, makeWidgetsDomain()],
          baseUrl: 'https://api.example.com',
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
      assert.equal(
        request.firstCall.args[0].headers.Authorization,
        'Bearer separate-auth-jwt'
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
      const request = sinon.stub().resolves({
        data: { id: 'w-x', title: 'Gear' },
      })
      sinon.stub(axios, 'create').returns(makeStubAxios(post, request))

      const clientA = await createClient({
        environment: 'test',
        [RestClientNamespace.Client]: {
          domains: [restData, restCore, makeWidgetsDomain()],
          baseUrl: 'https://a.example.com',
        },
        [AuthNamespace.Client]: {
          credentials: { apiKeyAuth: { key: 'key-a' } },
        },
      })

      const clientB = await createClient({
        environment: 'test',
        [RestClientNamespace.Client]: {
          domains: [restData, restCore, makeWidgetsDomain()],
          baseUrl: 'https://b.example.com',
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
        [RestClientNamespace.Client]: {
          domains: [
            restData,
            restCore,
            customAuthDomain as any,
            makeWidgetsDomain(),
          ],
          baseUrl: 'https://api.example.com',
        },
      })
      assert.isUndefined((client as any).login)
    })
  })
})
