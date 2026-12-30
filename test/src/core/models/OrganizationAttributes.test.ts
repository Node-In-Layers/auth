import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../../src/core/models/OrganizationAttributes.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/OrganizationAttributes.ts', () => {
  describe('#create()', () => {
    it('should define the OrganizationAttributes model', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'OrganizationAttributes')
      assert.property(definition.properties, 'key')
      assert.property(definition.properties, 'value')
    })
  })
})
