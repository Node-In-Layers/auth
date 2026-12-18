import { assert } from 'chai'
import { describe, it } from 'mocha'
import { schema } from '../../../src/api/config.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/api/config.ts', () => {
  describe('#schema', () => {
    it('should accept valid api auth configuration', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Api]: {
          authentication: {
            loginApproaches: ['auth.apiKeyAuthLogin'],
            jwtSecret: 'super-secret',
          },
        },
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })
    it('should accept when api slice is omitted', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })
    it('should reject when authentication is missing inside api slice', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Api]: {},
      }
      const actual = schema.safeParse(input)
      assert.isFalse(actual.success)
    })
    it('should reject when loginApproaches is missing inside authentication', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Api]: {
          authentication: {
            jwtSecret: 'secret',
          },
        },
      }
      const actual = schema.safeParse(input)
      assert.isFalse(actual.success)
    })
  })
})
