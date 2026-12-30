import { assert } from 'chai'
import sinon from 'sinon'
import { getFunctionLoggingOptions } from '@node-in-layers/core'
import { create } from '../../../src/client/features.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/client/features.ts', () => {
  describe('#create()', () => {
    it('should proxy login, refresh, and logout to client services', async () => {
      const login = sinon.stub().resolves({
        token: 't1',
        refreshToken: 'r1',
        loginApproach: 'basic',
        user: {
          id: 'u1',
          email: 'test@example.com',
          firstName: 'Test',
          lastName: 'User',
          enabled: true,
        },
      })
      const refresh = sinon.stub().resolves({
        token: 't2',
        refreshToken: 'r2',
        user: {
          id: 'u1',
          email: 'test@example.com',
          firstName: 'Test',
          lastName: 'User',
          enabled: true,
        },
      })
      const logout = sinon.stub().resolves({ loggedOut: true })
      const getAuth = sinon
        .stub()
        .resolves({ key: 't1', header: 'Authorization' })
      const getState = sinon.stub().resolves({ token: 't1' })
      const setState = sinon.stub().resolves()
      const features = create({
        services: {
          [AuthNamespace.Client]: {
            login,
            refresh,
            logout,
            getAuth,
            getState,
            setState,
          },
        },
      } as any)

      const loginActual = await features.login({
        basicAuth: {
          identifier: 'someone@example.com',
          password: 'password',
        },
      })
      const refreshActual = await features.refresh({})
      const authActual = await features.getAuth()
      const stateActual = await features.getState()
      await features.setState({ token: 't1' })
      await features.logout({})

      assert.equal(loginActual.token, 't1')
      assert.equal(refreshActual.token, 't2')
      assert.equal(authActual?.key, 't1')
      assert.equal(login.callCount, 1)
      assert.equal(refresh.callCount, 1)
      assert.equal(getAuth.callCount, 1)
      assert.equal(stateActual?.token, 't1')
      assert.equal(getState.callCount, 1)
      assert.equal(setState.callCount, 1)
      assert.equal(logout.callCount, 1)

      const loginPolicy = getFunctionLoggingOptions(features.login)
      const refreshPolicy = getFunctionLoggingOptions(features.refresh)
      const getAuthPolicy = getFunctionLoggingOptions(features.getAuth)
      const getStatePolicy = getFunctionLoggingOptions(features.getState)
      const setStatePolicy = getFunctionLoggingOptions(features.setState)

      assert.isTrue(loginPolicy?.omitArgs)
      assert.isFunction(loginPolicy?.includeResponse)
      assert.isTrue(refreshPolicy?.omitArgs)
      assert.isFunction(refreshPolicy?.includeResponse)
      assert.isFunction(getAuthPolicy?.includeResponse)
      assert.isFunction(getStatePolicy?.includeResponse)
      assert.isFunction(setStatePolicy?.includeArgs)
      assert.isTrue(setStatePolicy?.omitResponse)
    })
  })
})
