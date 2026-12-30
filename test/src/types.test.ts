import { assert } from 'chai'
import { describe, it } from 'mocha'
import {
  AuthNamespace,
  LoginApproachServiceName,
  OAuthPassthroughValidateMode,
  PolicyAction,
  TokenExchangeClientAuth,
  apiAuthenticationOAuthConfigSchema,
  oauthClientCredentialsConfigSchema,
  oauthOidcConfigSchema,
  oauthPassthroughConfigSchema,
  oauthTokenExchangeConfigSchema,
  oauthTokenExchangeTargetConfigSchema,
  serviceSecretDefinitionSchema,
  sharedSecretAuthConfigSchema,
} from '../../src/types.js'

describe('/src/types.ts', () => {
  it('should expose auth namespaces and enums', () => {
    assert.equal(AuthNamespace.Core, '@node-in-layers/auth/core')
    assert.equal(
      LoginApproachServiceName.ApiKeyAuthLogin,
      '@node-in-layers/auth/api.apiKeyAuthLogin'
    )
    assert.equal(PolicyAction.Allow, 'ALLOW')
    assert.equal(OAuthPassthroughValidateMode.Jwks, 'jwks')
    assert.equal(TokenExchangeClientAuth.ClientSecretPost, 'client_secret_post')
  })

  describe('#oauthOidcConfigSchema', () => {
    it('should accept oidc config with jwks uris', () => {
      const actual = oauthOidcConfigSchema.safeParse({
        jwksUris: ['https://example.com/jwks'],
        parsePayloadIdentifiers: () => ({ sub: 's', iss: 'i' }),
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#oauthPassthroughConfigSchema', () => {
    it('should accept enabled passthrough config', () => {
      const actual = oauthPassthroughConfigSchema.safeParse({
        enabled: true,
        validateMode: OAuthPassthroughValidateMode.Opaque,
        autoProvision: false,
      })
      assert.isTrue(actual.success)
    })

    it('should accept disabled passthrough config', () => {
      const actual = oauthPassthroughConfigSchema.safeParse({
        enabled: false,
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#oauthTokenExchangeTargetConfigSchema', () => {
    it('should accept a token exchange target', () => {
      const actual = oauthTokenExchangeTargetConfigSchema.safeParse({
        audience: 'api',
        tokenEndpoint: 'https://example.com/token',
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#oauthTokenExchangeConfigSchema', () => {
    it('should accept enabled token exchange config', () => {
      const actual = oauthTokenExchangeConfigSchema.safeParse({
        enabled: true,
        clientId: 'client',
        clientSecret: 'secret',
        tokenEndpoint: 'https://example.com/token',
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#oauthClientCredentialsConfigSchema', () => {
    it('should accept enabled client credentials config', () => {
      const actual = oauthClientCredentialsConfigSchema.safeParse({
        enabled: true,
        clientId: 'client',
        clientSecret: 'secret',
        tokenEndpoint: 'https://example.com/token',
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#apiAuthenticationOAuthConfigSchema', () => {
    it('should accept oauth authentication config', () => {
      const actual = apiAuthenticationOAuthConfigSchema.safeParse({
        oidc: { jwksUris: ['https://example.com/jwks'] },
        passthrough: { enabled: true },
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#serviceSecretDefinitionSchema', () => {
    it('should accept a service secret definition', () => {
      const actual = serviceSecretDefinitionSchema.safeParse({
        secret: ['s-1'],
        roles: ['billing'],
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#sharedSecretAuthConfigSchema', () => {
    it('should accept a single shared secret', () => {
      const actual = sharedSecretAuthConfigSchema.safeParse({
        secret: 'shared',
      })
      assert.isTrue(actual.success)
    })

    it('should accept a services map of secrets', () => {
      const actual = sharedSecretAuthConfigSchema.safeParse({
        services: {
          billing: 's-1',
        },
      })
      assert.isTrue(actual.success)
    })
  })
})
