import { assert } from 'chai'
import { describe, it } from 'mocha'
import { PropertyType } from 'functional-models'
import { create } from '../../../../src/core/models/RefreshTokens.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/RefreshTokens.ts', () => {
  describe('#create()', () => {
    it('should use token as the primary key when ids are unique ids', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'RefreshTokens')
      assert.equal(definition.primaryKeyName, 'token')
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
