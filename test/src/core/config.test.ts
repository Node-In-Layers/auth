import { assert } from 'chai'
import { describe, it } from 'mocha'
import { schema } from '../../../src/core/config.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/core/config.ts', () => {
  describe('#schema', () => {
    it('should accept an empty core slice', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Core]: {},
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })
    it('should accept core configuration with userModel and allowPasswordAuthentication', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Core]: {
          userModel: 'auth.CustomUsers',
          allowPasswordAuthentication: true,
          systemLevelPolicies: [],
        },
      }
      const actual = schema.safeParse(input)
      assert.isTrue(actual.success)
    })
    it('should reject when core slice is omitted', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
      }
      const actual = schema.safeParse(input)
      assert.isFalse(actual.success)
    })
    it('should reject invalid userModel type', () => {
      const input = {
        systemName: 'my-system',
        environment: 'test',
        [AuthNamespace.Core]: {
          userModel: 12345,
        },
      }
      const actual = schema.safeParse(input)
      assert.isFalse(actual.success)
    })
  })
})
