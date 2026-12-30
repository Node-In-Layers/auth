import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../../src/core/models/UserAuthIdentities.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/UserAuthIdentities.ts', () => {
  describe('#create()', () => {
    it('should define the UserAuthIdentities model', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'UserAuthIdentities')
      assert.property(definition.properties, 'iss')
      assert.property(definition.properties, 'sub')
    })
  })
})
