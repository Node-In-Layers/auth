import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../../src/core/models/Policies.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/Policies.ts', () => {
  describe('#create()', () => {
    it('should define the Policies model', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'Policies')
      assert.property(definition.properties, 'resources')
      assert.property(definition.properties, 'action')
    })
  })
})
