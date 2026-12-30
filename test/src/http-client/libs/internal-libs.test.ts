import { assert } from 'chai'
import { describe, it } from 'mocha'
import {
  buildApiKeyRequestConfig,
  buildAuthRequestConfig,
  buildClientCertificateRequestConfig,
  buildClientCredentialsRequestConfig,
  buildRefreshRequestConfig,
  buildUsernamePasswordRequestConfig,
  canAutoAuthenticate,
  canRefreshTokenState,
  resolveSharedHttpsAgent,
  summarizeConfigForLog,
} from '../../../../src/http-client/libs/internal-libs.js'
import {
  ApiKeyPlacement,
  AuthMethodType,
  ClientCredentialsAuthMode,
  HttpMethod,
} from '../../../../src/http-client/types.js'

describe('/src/http-client/libs/internal-libs.ts', () => {
  describe('#buildUsernamePasswordRequestConfig()', () => {
    it('should build JSON body request with configurable field names', () => {
      const actual = buildUsernamePasswordRequestConfig({
        authMethod: {
          type: AuthMethodType.UsernamePassword,
          username: 'alice',
          password: 'pw',
          usernameField: 'email',
          passwordField: 'secret',
          extraBody: { tenant: 'acme' },
        },
        loginUrl: 'https://auth.example.com/login',
        loginMethod: HttpMethod.Post,
      })

      assert.equal(actual.method, HttpMethod.Post)
      assert.equal(actual.url, 'https://auth.example.com/login')
      assert.deepEqual(actual.data, {
        tenant: 'acme',
        email: 'alice',
        secret: 'pw',
      })
    })

    it('should support runtime credential overrides and Basic auth header mode', () => {
      const actual = buildUsernamePasswordRequestConfig({
        authMethod: {
          type: AuthMethodType.UsernamePassword,
          sendAsBasicAuthHeader: true,
        },
        loginUrl: 'https://auth.example.com/login',
        loginMethod: HttpMethod.Post,
        runtimeCredentials: { username: 'bob', password: 'pw2' },
      })

      const expectedHeader = `Basic ${Buffer.from('bob:pw2').toString('base64')}`
      assert.equal(actual.headers?.Authorization, expectedHeader)
    })
  })

  describe('#buildClientCredentialsRequestConfig()', () => {
    it('should build Basic auth form request by default', () => {
      const actual = buildClientCredentialsRequestConfig({
        authMethod: {
          type: AuthMethodType.ClientCredentials,
          clientId: 'cid',
          clientSecret: 'csec',
          scopes: ['read', 'write'],
        },
        loginUrl: 'https://idp.example.com/oauth/token',
        loginMethod: HttpMethod.Post,
      })

      const expectedAuth = `Basic ${Buffer.from('cid:csec').toString('base64')}`
      assert.equal(actual.headers?.Authorization, expectedAuth)
      assert.equal(
        actual.headers?.['Content-Type'],
        'application/x-www-form-urlencoded'
      )
      assert.equal(
        (actual.data as URLSearchParams).toString(),
        'grant_type=client_credentials&scope=read+write'
      )
    })

    it('should include client_id and client_secret in form body for client_secret_post', () => {
      const actual = buildClientCredentialsRequestConfig({
        authMethod: {
          type: AuthMethodType.ClientCredentials,
          clientId: 'cid',
          clientSecret: 'csec',
          clientAuth: ClientCredentialsAuthMode.Post,
          extraParams: { audience: 'https://api.example.com' },
        },
        loginUrl: 'https://idp.example.com/oauth/token',
        loginMethod: HttpMethod.Post,
      })

      assert.isUndefined(actual.headers?.Authorization)
      const params = actual.data as URLSearchParams
      assert.equal(params.get('grant_type'), 'client_credentials')
      assert.equal(params.get('client_id'), 'cid')
      assert.equal(params.get('client_secret'), 'csec')
      assert.equal(params.get('audience'), 'https://api.example.com')
    })
  })

  describe('#buildClientCertificateRequestConfig()', () => {
    it('should attach httpsAgent and optional clientId body', () => {
      const fakeAgent = { kind: 'mtls-agent' }
      const actual = buildClientCertificateRequestConfig({
        authMethod: {
          type: AuthMethodType.ClientCertificate,
          httpsAgent: fakeAgent,
          clientId: 'svc-a',
          body: { grant_type: 'client_credentials' },
          sendAsFormUrlEncoded: true,
        },
        loginUrl: 'https://mtls.example.com/token',
        loginMethod: HttpMethod.Post,
      })

      assert.equal(actual.httpsAgent, fakeAgent)
      assert.equal(
        actual.headers?.['Content-Type'],
        'application/x-www-form-urlencoded'
      )
      const params = actual.data as URLSearchParams
      assert.equal(params.get('client_id'), 'svc-a')
      assert.equal(params.get('grant_type'), 'client_credentials')
    })
  })

  describe('#buildApiKeyRequestConfig()', () => {
    it('should place API key in header by default and support body placement', () => {
      const headerReq = buildApiKeyRequestConfig({
        authMethod: {
          type: AuthMethodType.ApiKey,
          apiKey: 'secret-key',
          headerName: 'X-Api-Key',
          headerFormatter: k => `Key ${k}`,
        },
        loginUrl: 'https://auth.example.com/login',
        loginMethod: HttpMethod.Post,
      })
      const bodyReq = buildApiKeyRequestConfig({
        authMethod: {
          type: AuthMethodType.ApiKey,
          apiKey: 'secret-key',
          placement: ApiKeyPlacement.Body,
          bodyField: 'key',
        },
        loginUrl: 'https://auth.example.com/login',
        loginMethod: HttpMethod.Post,
      })

      assert.equal(headerReq.headers?.['X-Api-Key'], 'Key secret-key')
      assert.deepEqual(bodyReq.data, { key: 'secret-key' })
    })
  })

  describe('#buildAuthRequestConfig()', () => {
    it('should allow passing raw runtime credentials when authMethod is omitted', () => {
      const actual = buildAuthRequestConfig({
        loginUrl: 'https://auth.example.com/login',
        loginMethod: HttpMethod.Post,
        loginHeaders: { 'X-Login-Source': 'web' },
        runtimeCredentials: { otp: '123456' },
      })
      assert.deepEqual(actual.data, { otp: '123456' })
      assert.equal(actual.headers?.['X-Login-Source'], 'web')
    })

    it('should merge loginHeaders over authMethod headers on initial login', () => {
      const actual = buildAuthRequestConfig({
        authMethod: {
          type: AuthMethodType.ClientCertificate,
          clientId: 'npe-direct-grant',
          sendAsFormUrlEncoded: true,
          headers: { 'X-From-Method': '1' },
          body: {
            grant_type: 'password',
            scope: 'openid profile email',
          },
        },
        loginUrl: 'https://whatever/token',
        loginMethod: HttpMethod.Post,
        loginHeaders: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Initial-Login': 'true',
        },
      })
      assert.equal(
        actual.headers?.['Content-Type'],
        'application/x-www-form-urlencoded'
      )
      assert.equal(actual.headers?.['X-From-Method'], '1')
      assert.equal(actual.headers?.['X-Initial-Login'], 'true')
      const params = actual.data as URLSearchParams
      assert.equal(params.get('grant_type'), 'password')
      assert.equal(params.get('client_id'), 'npe-direct-grant')
      assert.equal(params.get('scope'), 'openid profile email')
    })

    it('should throw when both authMethod and runtimeCredentials are missing', () => {
      assert.throws(
        () =>
          buildAuthRequestConfig({
            loginUrl: 'https://auth.example.com/login',
            loginMethod: HttpMethod.Post,
          }),
        'Cannot authenticate'
      )
    })
  })

  describe('#buildRefreshRequestConfig()', () => {
    it('should build default refresh request payload with refreshTokenField', () => {
      const actual = buildRefreshRequestConfig({
        config: {},
        state: { accessToken: 'a1', refreshToken: 'r1' },
        refreshUrl: 'https://auth.example.com/token/refresh',
        refreshMethod: HttpMethod.Post,
        refreshTokenField: 'refresh_token',
      })
      assert.deepEqual(actual, {
        method: HttpMethod.Post,
        url: 'https://auth.example.com/token/refresh',
        data: { refresh_token: 'r1' },
      })
    })

    it('should use custom refresh.buildRequest hook when provided', () => {
      const actual = buildRefreshRequestConfig({
        config: {
          refresh: {
            buildRequest: ({ refreshUrl, state }) => ({
              method: HttpMethod.Post,
              url: refreshUrl,
              headers: { 'x-refresh': state.refreshToken ?? '' },
            }),
          },
        },
        state: { accessToken: 'a1', refreshToken: 'r1' },
        refreshUrl: 'https://auth.example.com/token/refresh',
        refreshMethod: HttpMethod.Post,
        refreshTokenField: 'refreshToken',
      })
      assert.equal(actual.headers?.['x-refresh'], 'r1')
    })
  })

  describe('#canAutoAuthenticate(), #canRefreshTokenState(), #resolveSharedHttpsAgent()', () => {
    it('should identify auto-authentication capability accurately', () => {
      assert.isFalse(canAutoAuthenticate({}))
      assert.isFalse(
        canAutoAuthenticate({
          login: {
            method: { type: AuthMethodType.UsernamePassword },
          },
        })
      )
      assert.isTrue(
        canAutoAuthenticate({
          login: {
            method: {
              type: AuthMethodType.UsernamePassword,
              username: 'u',
              password: 'p',
            },
          },
        })
      )
      assert.isTrue(
        canAutoAuthenticate({
          login: {
            method: { type: AuthMethodType.ClientCertificate },
          },
        })
      )
    })

    it('should evaluate refresh capability and respect disabled refresh.path', () => {
      assert.isTrue(
        canRefreshTokenState({
          config: {},
          state: { accessToken: 'a', refreshToken: 'r' },
        })
      )
      assert.isFalse(
        canRefreshTokenState({
          config: { refresh: { path: '' } },
          state: { accessToken: 'a', refreshToken: 'r' },
        })
      )
    })

    it('should resolve shared httpsAgent only when useCertForApiRequests is not false', () => {
      const agent = { id: 'agent-1' }
      assert.equal(
        resolveSharedHttpsAgent({
          login: {
            method: {
              type: AuthMethodType.ClientCertificate,
              httpsAgent: agent,
            },
          },
        }),
        agent
      )
      assert.isUndefined(
        resolveSharedHttpsAgent({
          login: {
            method: {
              type: AuthMethodType.ClientCertificate,
              httpsAgent: agent,
              useCertForApiRequests: false,
            },
          },
        })
      )
      assert.isUndefined(summarizeConfigForLog(undefined))
    })

    it('should cover username_password runtime fallbacks, validation, btoa fallback, and empty-body basic mode', () => {
      const fromUsername = buildUsernamePasswordRequestConfig({
        authMethod: {
          type: AuthMethodType.UsernamePassword,
          usernameField: 'email',
          passwordField: 'pass',
          sendAsBasicAuthHeader: true,
          headers: { 'x-auth': '1' },
        },
        loginUrl: 'https://api.example.com/login',
        loginMethod: HttpMethod.Post,
        runtimeCredentials: { username: 'bob', password: 'pw' },
      })
      assert.isUndefined(fromUsername.data)
      assert.equal(fromUsername.headers?.['x-auth'], '1')

      const basicWithBody = buildUsernamePasswordRequestConfig({
        authMethod: {
          type: AuthMethodType.UsernamePassword,
          username: 'bob',
          password: 'pw',
          sendAsBasicAuthHeader: true,
          extraBody: { tenant: 't1' },
        },
        loginUrl: 'https://api.example.com/login',
        loginMethod: HttpMethod.Post,
      })
      assert.deepEqual(basicWithBody.data, { tenant: 't1' })

      const fromIdentifier = buildUsernamePasswordRequestConfig({
        authMethod: {
          type: AuthMethodType.UsernamePassword,
          headers: { 'x-up': '1' },
        },
        loginUrl: 'https://api.example.com/login',
        loginMethod: HttpMethod.Post,
        runtimeCredentials: { identifier: 'id-1', password: 'pw' },
      })
      assert.equal((fromIdentifier.data as any).username, 'id-1')
      assert.equal(fromIdentifier.headers?.['x-up'], '1')

      assert.throws(
        () =>
          buildUsernamePasswordRequestConfig({
            authMethod: { type: AuthMethodType.UsernamePassword },
            loginUrl: 'https://api.example.com/login',
            loginMethod: HttpMethod.Post,
          }),
        /Username and password are required/
      )

      const originalBuffer = globalThis.Buffer
      const originalBtoa = globalThis.btoa
      try {
        ;(globalThis as any).Buffer = undefined
        const withBtoa = buildUsernamePasswordRequestConfig({
          authMethod: {
            type: AuthMethodType.UsernamePassword,
            username: 'u',
            password: 'p',
            sendAsBasicAuthHeader: true,
          },
          loginUrl: 'https://api.example.com/login',
          loginMethod: HttpMethod.Post,
        })
        assert.match(String(withBtoa.headers?.Authorization), /^Basic /)
        ;(globalThis as any).btoa = undefined
        assert.throws(
          () =>
            buildUsernamePasswordRequestConfig({
              authMethod: {
                type: AuthMethodType.UsernamePassword,
                username: 'u',
                password: 'p',
                sendAsBasicAuthHeader: true,
              },
              loginUrl: 'https://api.example.com/login',
              loginMethod: HttpMethod.Post,
            }),
          /Base64 encoding is not available/
        )
      } finally {
        ;(globalThis as any).Buffer = originalBuffer
        ;(globalThis as any).btoa = originalBtoa
      }
    })

    it('should cover client_certificate form-urlencoded and empty-body modes, api_key defaults/extraBody, and unsupported methods', () => {
      const certEmpty = buildClientCertificateRequestConfig({
        authMethod: {
          type: AuthMethodType.ClientCertificate,
        },
        loginUrl: 'https://api.example.com/cert',
        loginMethod: HttpMethod.Post,
      })
      assert.isUndefined(certEmpty.data)
      assert.isUndefined(certEmpty.headers)

      const certForm = buildClientCertificateRequestConfig({
        authMethod: {
          type: AuthMethodType.ClientCertificate,
          body: { scope: 'read' },
          sendAsFormUrlEncoded: true,
        },
        loginUrl: 'https://api.example.com/cert',
        loginMethod: HttpMethod.Post,
      })
      assert.equal(
        certForm.headers?.['Content-Type'],
        'application/x-www-form-urlencoded'
      )
      assert.equal(String(certForm.data), 'scope=read')

      const certJson = buildClientCertificateRequestConfig({
        authMethod: {
          type: AuthMethodType.ClientCertificate,
          body: { scope: 'read' },
        },
        loginUrl: 'https://api.example.com/cert',
        loginMethod: HttpMethod.Post,
      })
      assert.deepEqual(certJson.data, { scope: 'read' })

      const apiKeyBody = buildApiKeyRequestConfig({
        authMethod: {
          type: AuthMethodType.ApiKey,
          apiKey: 'k-1',
          placement: ApiKeyPlacement.Body,
          headers: { 'x-api': '1' },
        },
        loginUrl: 'https://api.example.com/key',
        loginMethod: HttpMethod.Post,
      })
      assert.equal((apiKeyBody.data as any).apiKey, 'k-1')
      assert.equal(apiKeyBody.headers?.['x-api'], '1')

      const apiKeyHeaderExtra = buildApiKeyRequestConfig({
        authMethod: {
          type: AuthMethodType.ApiKey,
          apiKey: 'k-1',
          placement: ApiKeyPlacement.Header,
          extraBody: { extra: 'yes' },
        },
        loginUrl: 'https://api.example.com/key',
        loginMethod: HttpMethod.Post,
      })
      assert.deepEqual(apiKeyHeaderExtra.data, { extra: 'yes' })

      assert.throws(
        () =>
          buildAuthRequestConfig({
            authMethod: {
              type: AuthMethodType.Custom,
              authenticate: async () => ({ accessToken: 't' }),
            },
            loginUrl: 'https://api.example.com/login',
            loginMethod: HttpMethod.Post,
          }),
        /Custom authMethod must be executed/
      )

      assert.throws(
        () =>
          buildAuthRequestConfig({
            authMethod: { type: 'unknown' } as any,
            loginUrl: 'https://api.example.com/login',
            loginMethod: HttpMethod.Post,
          }),
        /Unsupported authentication method/
      )

      assert.throws(
        () =>
          buildRefreshRequestConfig({
            config: {},
            state: { accessToken: 'a' },
            refreshUrl: 'https://api.example.com/refresh',
            refreshMethod: HttpMethod.Post,
            refreshTokenField: 'refreshToken',
          }),
        /No refresh token available/
      )

      assert.isFalse(
        canAutoAuthenticate({
          login: { method: { type: 'unknown' } as any },
        })
      )
      assert.isFalse(canRefreshTokenState({ config: {}, state: undefined }))
      assert.isTrue(
        canRefreshTokenState({
          config: {
            login: {
              method: {
                type: AuthMethodType.Custom,
                authenticate: async () => ({ accessToken: 'a' }),
                refresh: async () => ({ accessToken: 'b' }),
              },
            },
          },
          state: { accessToken: 'a' },
        })
      )
      assert.isTrue(
        canRefreshTokenState({
          config: {
            refresh: {
              buildRequest: () => ({ url: '/r' }),
            },
          },
          state: { accessToken: 'a' },
        })
      )
    })
  })
})
