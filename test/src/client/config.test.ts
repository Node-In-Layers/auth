import { assert } from 'chai'
import { describe, it } from 'mocha'
import { authClientConfigSchema, schema } from '../../../src/client/config.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/client/config.ts', () => {
  describe('#schema', () => {
    it('should accept valid client auth configuration', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Client]: {
          baseUrl: 'https://auth.example.com',
          headers: {
            'x-custom': 'value',
          },
          credentials: {
            apiKeyAuth: {
              key: 'api-key-123',
            },
          },
        },
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })
    it('should accept when client slice is omitted', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })
    it('should reject when baseUrl is missing in client slice', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Client]: {},
      }
      const actual = schema.safeParse(input)
      assert.isFalse(actual.success)
    })
    it('should reject when baseUrl is not a string', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Client]: {
          baseUrl: 12345,
        },
      }
      const actual = schema.safeParse(input)
      assert.isFalse(actual.success)
    })
  })

  describe('#authClientConfigSchema', () => {
    it('should validate a standalone AuthClientConfig for createClient()', () => {
      assert.isTrue(
        authClientConfigSchema.safeParse({
          baseUrl: 'https://secondary.example.com',
          credentials: {
            sharedSecretAuth: { secret: 's3cr3t' },
          },
        }).success
      )
      assert.isFalse(authClientConfigSchema.safeParse({}).success)
    })
  })
})
