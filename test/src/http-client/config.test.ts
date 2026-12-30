import { assert } from 'chai'
import { describe, it } from 'mocha'
import { z } from 'zod'
import {
  httpClientConfigSchema,
  schema,
} from '../../../src/http-client/config.js'
import {
  ApiKeyPlacement,
  AuthMethodType,
  ClientCredentialsAuthMode,
  HttpMethod,
  RefreshStrategy,
} from '../../../src/http-client/types.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/http-client/config.ts', () => {
  describe('#schema', () => {
    it('should accept when http-client domain slice is omitted', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })

    it('should accept optional logging.createClient sanitizeLogging overrides', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.HttpClient]: {
          logging: {
            createClient: {
              includeArgs: ['baseUrl', 'login.path'],
              omitResponse: true,
            },
          },
        },
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })

    it('should accept custom includeArgs function in logging.createClient', () => {
      const input = {
        [AuthNamespace.HttpClient]: {
          logging: {
            createClient: {
              includeArgs: (cfg: { baseUrl?: string }) => ({
                baseUrl: cfg.baseUrl,
              }),
            },
          },
        },
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })
  })

  describe('#httpClientConfigSchema', () => {
    it('should accept a full nested username_password configuration', () => {
      const input = {
        baseUrl: 'https://api.example.com',
        http: {
          headers: { 'x-client': 'app' },
          timeoutMs: 15_000,
        },
        authorization: {
          header: 'Authorization',
        },
        login: {
          baseUrl: 'https://auth.example.com',
          path: '/oauth/login',
          httpMethod: HttpMethod.Post,
          method: {
            type: AuthMethodType.UsernamePassword,
            username: 'svc-user',
            password: 'secret',
            sendAsBasicAuthHeader: false,
          },
        },
        refresh: {
          path: '/oauth/refresh',
          httpMethod: HttpMethod.Post,
          strategy: RefreshStrategy.OnRequest,
          bufferMs: 30_000,
          retryOn401: true,
        },
      }
      const actual = httpClientConfigSchema.safeParse(input)
      assert.isTrue(actual.success)
    })

    it('should compose cleanly inside multi-system domain config schemas', () => {
      const systemConfigSchema = z.looseObject({
        systemA: z.object({
          auth: httpClientConfigSchema,
        }),
        systemB: z.object({
          auth: httpClientConfigSchema,
        }),
      })
      const input = {
        systemName: 'my-app',
        environment: 'test',
        systemA: {
          auth: {
            baseUrl: 'https://a.example.com',
            login: {
              path: '/oauth/token',
              method: {
                type: AuthMethodType.ClientCredentials,
                clientId: 'client-a',
                clientSecret: 'secret-a',
              },
            },
          },
        },
        systemB: {
          auth: {
            baseUrl: 'https://b.example.com',
            authorization: {
              header: 'X-API-Key',
            },
            login: {
              method: {
                type: AuthMethodType.ApiKey,
                apiKey: 'key-b',
                exchangeForToken: false,
              },
            },
          },
        },
      }
      const actual = systemConfigSchema.safeParse(input)
      assert.isTrue(actual.success)
    })

    it('should accept client_credentials, client_certificate, api_key, and custom auth methods', () => {
      const inputs = [
        {
          baseUrl: 'https://api.example.com',
          login: {
            method: {
              type: AuthMethodType.ClientCredentials,
              clientId: 'client-1',
              clientSecret: 'secret-1',
              clientAuth: ClientCredentialsAuthMode.Basic,
              scopes: ['read', 'write'],
            },
          },
        },
        {
          baseUrl: 'https://api.example.com',
          login: {
            method: {
              type: AuthMethodType.ClientCertificate,
              httpsAgent: {},
              useCertForApiRequests: true,
              clientId: 'mtls-client',
            },
          },
        },
        {
          baseUrl: 'https://api.example.com',
          login: {
            method: {
              type: AuthMethodType.ApiKey,
              apiKey: 'key-123',
              placement: ApiKeyPlacement.Header,
              headerName: 'x-api-key',
              exchangeForToken: true,
            },
          },
        },
        {
          baseUrl: 'https://api.example.com',
          login: {
            method: {
              type: AuthMethodType.Custom,
              authenticate: async () => ({ accessToken: 'tok' }),
              refresh: async () => ({ accessToken: 'tok-2' }),
            },
          },
          refresh: {
            strategy: RefreshStrategy.Background,
          },
        },
      ]

      const actual = inputs.map(
        cfg => httpClientConfigSchema.safeParse(cfg).success
      )
      const expected = [true, true, true, true]
      assert.deepEqual(actual, expected)
    })

    it('should reject invalid refresh.strategy value', () => {
      const input = {
        baseUrl: 'https://api.example.com',
        refresh: {
          strategy: 'invalid_mode',
        },
      }
      const actual = httpClientConfigSchema.safeParse(input)
      assert.isFalse(actual.success)
    })

    it('should reject client_credentials without clientSecret', () => {
      const input = {
        login: {
          method: {
            type: AuthMethodType.ClientCredentials,
            clientId: 'client-1',
          },
        },
      }
      const actual = httpClientConfigSchema.safeParse(input)
      assert.isFalse(actual.success)
    })

    it('should reject negative refresh.bufferMs', () => {
      const input = {
        refresh: {
          bufferMs: -100,
        },
      }
      const actual = httpClientConfigSchema.safeParse(input)
      assert.isFalse(actual.success)
    })

    it('should reject non-object or null client_certificate httpsAgent', () => {
      const actualNull = httpClientConfigSchema.safeParse({
        login: {
          method: {
            type: AuthMethodType.ClientCertificate,
            httpsAgent: null,
          },
        },
      })
      const actualPrimitive = httpClientConfigSchema.safeParse({
        login: {
          method: {
            type: AuthMethodType.ClientCertificate,
            httpsAgent: 'not-an-agent',
          },
        },
      })
      assert.isFalse(actualNull.success)
      assert.isFalse(actualPrimitive.success)
    })
  })
})
