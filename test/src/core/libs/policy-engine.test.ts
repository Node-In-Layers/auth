import { assert } from 'chai'
import { describe, it } from 'mocha'
import { policyEngine } from '../../../../src/core/libs/policy-engine.js'
import { PolicyAction } from '../../../../src/types.js'
import {
  ActionForPolicy,
  ResourceTypeForPolicy,
} from '../../../../src/core/types.js'

const baseRequest = {
  domain: 'auth',
  resourceType: ResourceTypeForPolicy.Models,
  resource: 'Users',
  action: ActionForPolicy.Retrieve,
  userId: 'user-1',
}

const baseContext = {
  request: baseRequest,
  isSystemAdmin: false,
  isOrgAdmin: false,
  userAttributes: { role: 'editor', dept: 'eng' },
}

const allowUsers = {
  id: 'p-allow',
  name: 'allow-users',
  action: PolicyAction.Allow,
  resources: ['auth:models:Users:retrieve'],
}

describe('/src/core/libs/policy-engine.ts', () => {
  describe('#policyEngine()', () => {
    it('should allow system admins without evaluating policies', () => {
      const actual = policyEngine([], {
        ...baseContext,
        isSystemAdmin: true,
      })
      assert.equal(actual, PolicyAction.Allow)
    })

    it('should allow organization admins for org-scoped requests', () => {
      const actual = policyEngine([], {
        ...baseContext,
        isOrgAdmin: true,
        request: { ...baseRequest, organizationId: 'org-1' },
      })
      assert.equal(actual, PolicyAction.Allow)
    })

    it('should deny when no matching allow policy exists', () => {
      const actual = policyEngine([], baseContext)
      assert.equal(actual, PolicyAction.Deny)
    })

    it('should allow when a matching allow policy applies to everyone', () => {
      const actual = policyEngine([allowUsers], baseContext)
      assert.equal(actual, PolicyAction.Allow)
    })

    it('should deny when a matching deny policy exists even if an allow also matches', () => {
      const actual = policyEngine(
        [
          allowUsers,
          {
            id: 'p-deny',
            name: 'deny-users',
            action: PolicyAction.Deny,
            resources: ['auth:models:Users:retrieve'],
          },
        ],
        baseContext
      )
      assert.equal(actual, PolicyAction.Deny)
    })

    it('should apply a policy that targets the user id', () => {
      const actual = policyEngine(
        [{ ...allowUsers, userIds: ['user-1'] }],
        baseContext
      )
      assert.equal(actual, PolicyAction.Allow)
    })

    it('should skip a user-id policy that does not include the requester', () => {
      const actual = policyEngine(
        [{ ...allowUsers, userIds: ['other-user'] }],
        baseContext
      )
      assert.equal(actual, PolicyAction.Deny)
    })

    it('should apply a policy when every attribute in a group matches', () => {
      const actual = policyEngine(
        [{ ...allowUsers, attributes: [{ role: 'editor', dept: 'eng' }] }],
        baseContext
      )
      assert.equal(actual, PolicyAction.Allow)
    })

    it('should skip an attribute policy when any key in the group does not match', () => {
      const actual = policyEngine(
        [{ ...allowUsers, attributes: [{ role: 'editor', dept: 'sales' }] }],
        baseContext
      )
      assert.equal(actual, PolicyAction.Deny)
    })

    it('should allow when either user id or attributes match', () => {
      const actual = policyEngine(
        [
          {
            ...allowUsers,
            userIds: ['other-user'],
            attributes: [{ role: 'editor' }],
          },
        ],
        baseContext
      )
      assert.equal(actual, PolicyAction.Allow)
    })

    it('should deny when both user id and attributes fail to match', () => {
      const actual = policyEngine(
        [
          {
            ...allowUsers,
            userIds: ['other-user'],
            attributes: [{ role: 'admin' }],
          },
        ],
        baseContext
      )
      assert.equal(actual, PolicyAction.Deny)
    })

    it('should treat empty userIds and attributes as applying to everyone', () => {
      const actual = policyEngine(
        [{ ...allowUsers, userIds: [], attributes: [] }],
        baseContext
      )
      assert.equal(actual, PolicyAction.Allow)
    })
  })
})
