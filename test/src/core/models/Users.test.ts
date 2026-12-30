import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../../src/core/models/Users.js'
import { createModelProps } from './helpers.js'

describe('/src/core/models/Users.ts', () => {
  describe('#create()', () => {
    it('should define Users with passwordHash optional when password auth is disabled', () => {
      const actual = create(createModelProps())
      const definition = actual.getModelDefinition()
      assert.equal(definition.pluralName, 'Users')
      assert.equal(definition.primaryKeyName, 'id')
      assert.isFalse(
        (
          definition.properties.passwordHash.getConfig() as {
            required?: boolean
          }
        ).required
      )
    })

    it('should require passwordHash when password authentication is allowed', () => {
      const actual = create(
        createModelProps({ allowPasswordAuthentication: true })
      )
      const definition = actual.getModelDefinition()
      assert.isTrue(
        (
          definition.properties.passwordHash.getConfig() as {
            required?: boolean
          }
        ).required
      )
    })

    it('should apply user property overrides for email', () => {
      const actual = create(
        createModelProps({
          userPropertyOverrides: {
            email: { required: false },
          },
        })
      )
      const definition = actual.getModelDefinition()
      assert.isFalse(
        (definition.properties.email.getConfig() as { required?: boolean })
          .required
      )
    })
  })
})
