import { assert } from 'chai'
import { describe, it } from 'mocha'
import { PropertyType } from 'functional-models'
import { create } from '../../../../src/core/models/ApiKeys.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/ApiKeys.ts', () => {
  describe('#create()', () => {
    it('should use key as the primary key when ids are unique ids', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'ApiKeys')
      assert.equal(definition.primaryKeyName, 'key')
    })

    it('should use id as the primary key when ids are integers', () => {
      const actual = create(
        createModelProps({ modelIdPropertyType: PropertyType.Integer })
      )
      const definition = actual.getModelDefinition()
      assert.equal(definition.primaryKeyName, 'id')
    })
  })
})
