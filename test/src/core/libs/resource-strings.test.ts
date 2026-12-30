import { assert } from 'chai'
import { describe, it } from 'mocha'
import {
  buildResourceString,
  formatResourceSegment,
  matchResourceSegment,
  matchesResource,
} from '../../../../src/core/libs/resource-strings.js'

describe('/src/core/libs/resource-strings.ts', () => {
  describe('#formatResourceSegment()', () => {
    it('should keep a wildcard segment unchanged', () => {
      assert.equal(formatResourceSegment('*'), '*')
    })

    it('should kebab-case a named segment', () => {
      assert.equal(formatResourceSegment('UserAccounts'), 'user-accounts')
    })
  })

  describe('#matchResourceSegment()', () => {
    it('should match any requested segment when the policy segment is a wildcard', () => {
      assert.isTrue(matchResourceSegment('Users', '*'))
    })

    it('should compare kebab-cased segments', () => {
      assert.isTrue(matchResourceSegment('UserAccounts', 'user-accounts'))
      assert.isFalse(matchResourceSegment('Users', 'Policies'))
    })
  })

  describe('#matchesResource()', () => {
    it('should match any request when the policy string is a wildcard', () => {
      assert.isTrue(matchesResource('auth:models:Users:read', '*'))
    })

    it('should fall back to kebab comparison when either string is not four segments', () => {
      assert.isTrue(matchesResource('UserAccounts', 'user-accounts'))
      assert.isFalse(matchesResource('Users', 'Policies'))
    })

    it('should match four-segment resource strings including wildcards', () => {
      assert.isTrue(
        matchesResource('auth:models:Users:read', 'auth:models:*:read')
      )
      assert.isFalse(
        matchesResource('auth:models:Users:read', 'auth:models:Policies:read')
      )
    })

    it('should treat a missing policy segment as an empty string', () => {
      assert.isFalse(matchesResource('a:b:c:d', 'a:b:c:'))
    })
  })

  describe('#buildResourceString()', () => {
    it('should join kebab-cased domain, type, resource, and action', () => {
      const actual = buildResourceString(
        'AuthCore',
        'Models',
        'UserAccounts',
        'BulkInsert'
      )
      assert.equal(actual, 'auth-core:models:user-accounts:bulk-insert')
    })
  })
})
