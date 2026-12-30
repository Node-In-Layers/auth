import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../../src/core/models/LoginAttempts.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/LoginAttempts.ts', () => {
  describe('#create()', () => {
    it('should define the LoginAttempts model', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'LoginAttempts')
      assert.property(definition.properties, 'startedAt')
      assert.property(definition.properties, 'result')
    })
  })
})
