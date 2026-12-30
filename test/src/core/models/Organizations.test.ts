import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../../src/core/models/Organizations.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/Organizations.ts', () => {
  describe('#create()', () => {
    it('should define the Organizations model', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'Organizations')
      assert.equal(definition.singularName, 'Organization')
      assert.equal(definition.primaryKeyName, 'id')
      assert.property(definition.properties, 'ownerUserId')
    })
  })
})
