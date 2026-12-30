import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../../src/api/libs/authCrudsFactory.js'

const authProps = {
  logging: { ids: [{ requestId: 'r-1' }] },
  user: { id: 'u-1' },
}

describe('/src/api/libs/authCrudsFactory.ts', () => {
  describe('#create()', () => {
    it('should return the model when given a model instance', () => {
      const model = { name: 'Users' }
      const cruds = create(model as any, {} as any)
      assert.strictEqual(cruds.getModel(), model)
    })

    it('should resolve a model factory function', () => {
      const model = { name: 'Users' }
      const cruds = create((() => model) as any, {} as any)
      assert.strictEqual(cruds.getModel(), model)
    })

    it('should throw when create is called without auth cross-layer props', async () => {
      const cruds = create({} as any, {} as any)
      try {
        await cruds.create({} as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Cross layer props are required')
      }
    })

    it('should throw not implemented when create is called with auth props', async () => {
      const cruds = create({} as any, {} as any)
      try {
        await cruds.create({} as any, authProps as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Not implemented')
      }
    })

    it('should throw for retrieve without auth props and with auth props', async () => {
      const cruds = create({} as any, {} as any)
      try {
        await cruds.retrieve('id-1')
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Cross layer props are required')
      }
      try {
        await cruds.retrieve('id-1', authProps as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Not implemented')
      }
    })

    it('should throw for search without auth props and with auth props', async () => {
      const cruds = create({} as any, {} as any)
      try {
        await cruds.search({ query: [] } as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Cross layer props are required')
      }
      try {
        await cruds.search({ query: [] } as any, authProps as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Not implemented')
      }
    })

    it('should throw for bulkInsert without auth props and with auth props', async () => {
      const cruds = create({} as any, {} as any)
      try {
        await cruds.bulkInsert([])
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Cross layer props are required')
      }
      try {
        await cruds.bulkInsert([], authProps as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Not implemented')
      }
    })

    it('should throw for bulkDelete without auth props and with auth props', async () => {
      const cruds = create({} as any, {} as any)
      try {
        await cruds.bulkDelete([])
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Cross layer props are required')
      }
      try {
        await cruds.bulkDelete([], authProps as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Not implemented')
      }
    })

    it('should throw for update without auth props and with auth props', async () => {
      const cruds = create({} as any, {} as any)
      try {
        await cruds.update('id-1', {} as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Cross layer props are required')
      }
      try {
        await cruds.update('id-1', {} as any, authProps as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Not implemented')
      }
    })

    it('should throw for delete without auth props and with auth props', async () => {
      const cruds = create({} as any, {} as any)
      try {
        await cruds.delete('id-1')
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Cross layer props are required')
      }
      try {
        await cruds.delete('id-1', authProps as any)
        assert.fail('expected throw')
      } catch (error) {
        assert.equal((error as Error).message, 'Not implemented')
      }
    })
  })
})
