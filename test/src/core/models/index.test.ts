import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as models from '../../../../src/core/models/index.js'

describe('/src/core/models/index.ts', () => {
  it('should export every auth model create function', () => {
    assert.isFunction(models.Organizations.create)
    assert.isFunction(models.Users.create)
    assert.isFunction(models.OrganizationAdmins.create)
    assert.isFunction(models.OrganizationAttributes.create)
    assert.isFunction(models.Policies.create)
    assert.isFunction(models.LoginAttempts.create)
    assert.isFunction(models.ApiKeys.create)
    assert.isFunction(models.UserAuthIdentities.create)
    assert.isFunction(models.RefreshTokens.create)
  })
})
