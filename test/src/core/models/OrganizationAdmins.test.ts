import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../../src/core/models/OrganizationAdmins.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/OrganizationAdmins.ts', () => {
  describe('#create()', () => {
    it('should define the OrganizationAdmins model', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'OrganizationAdmins')
      assert.property(definition.properties, 'organizationId')
      assert.property(definition.properties, 'userId')
    })
  })
})
