import { assert } from 'chai'
import { describe, it } from 'mocha'
import sinon from 'sinon'
import { getFunctionLoggingOptions } from '@node-in-layers/core'
import { create } from '../../../src/core/services.js'
import { AuthNamespace } from '../../../src/types.js'

const createContext = (models: Record<string, unknown>) =>
  ({
    models: {
      [AuthNamespace.Core]: {
        getModels: () => models,
      },
    },
  }) as any

describe('/src/core/services.ts', () => {
  describe('#create()', () => {
    it('should treat a user with a null-organization admin row as a system admin', async () => {
      const search = sinon.stub().resolves({
        instances: [{ id: 'admin-1' }],
      })
      const services = create(
        createContext({
          OrganizationAdmins: { search },
        })
      )
      const input = {
        id: 'user-1',
        email: 'admin@example.com',
        firstName: 'Sys',
        lastName: 'Admin',
        enabled: true,
      }
      const actual = await services.isUserSystemAdmin(input as any)
      assert.isTrue(actual)
      assert.equal(search.callCount, 1)
    })

    it('should return false when the user has no system admin row', async () => {
      const search = sinon.stub().resolves({ instances: [] })
      const services = create(
        createContext({
          OrganizationAdmins: { search },
        })
      )
      const actual = await services.isUserSystemAdmin({
        id: 12,
        email: 'user@example.com',
        firstName: 'Pat',
        lastName: 'User',
        enabled: true,
      } as any)
      assert.isFalse(actual)
    })

    it('should return true when the user is an organization admin', async () => {
      const search = sinon.stub().resolves({
        instances: [{ id: 'org-admin-1' }],
      })
      const services = create(
        createContext({
          OrganizationAdmins: { search },
        })
      )
      const actual = await services.isOrganizationAdmin(
        {
          id: 'user-1',
          email: 'org@example.com',
          firstName: 'Org',
          lastName: 'Admin',
          enabled: true,
        } as any,
        'org-1'
      )
      assert.isTrue(actual)
    })

    it('should return false when the user is not an organization admin', async () => {
      const search = sinon.stub().resolves({ instances: [] })
      const services = create(
        createContext({
          OrganizationAdmins: { search },
        })
      )
      const actual = await services.isOrganizationAdmin(
        {
          id: 7,
          email: 'member@example.com',
          firstName: 'Mem',
          lastName: 'Ber',
          enabled: true,
        } as any,
        99
      )
      assert.isFalse(actual)
    })

    it('should merge organization attributes into a key/value map', async () => {
      const search = sinon.stub().resolves({
        instances: [
          {
            toObj: async () => ({ key: 'role', value: 'editor' }),
          },
          {
            toObj: async () => ({ key: 'dept', value: 'eng' }),
          },
        ],
      })
      const services = create(
        createContext({
          OrganizationAttributes: { search },
        })
      )
      const actual = await services.getUserOrganizationAttributes({
        id: 'user-1',
        email: 'user@example.com',
        firstName: 'Pat',
        lastName: 'User',
        enabled: true,
      } as any)
      const expected = { role: 'editor', dept: 'eng' }
      assert.deepEqual(actual, expected)
    })

    it('should query numeric user ids with a number datastore type', async () => {
      const search = sinon.stub().resolves({ instances: [] })
      const services = create(
        createContext({
          OrganizationAttributes: { search },
        })
      )
      const actual = await services.getUserOrganizationAttributes({
        id: 42,
        email: 'n@example.com',
        firstName: 'N',
        lastName: 'User',
        enabled: true,
      } as any)
      assert.deepEqual(actual, {})
      assert.equal(search.callCount, 1)
    })

    it('should attach sanitizeLogging includeArgs options to all core service methods', () => {
      const services = create(createContext({}))
      const sysAdminOpts = getFunctionLoggingOptions(services.isUserSystemAdmin)
      const orgAdminOpts = getFunctionLoggingOptions(
        services.isOrganizationAdmin
      )
      const attrOpts = getFunctionLoggingOptions(
        services.getUserOrganizationAttributes
      )

      assert.deepEqual(
        (sysAdminOpts?.includeArgs as (u: any) => unknown)({ id: 'u-1' }),
        { userId: 'u-1' }
      )
      assert.deepEqual(
        (orgAdminOpts?.includeArgs as (u: any, orgId: any) => unknown)(
          { id: 'u-1' },
          'org-1'
        ),
        { userId: 'u-1', organizationId: 'org-1' }
      )
      assert.deepEqual(
        (attrOpts?.includeArgs as (u: any) => unknown)({ id: 'u-2' }),
        { userId: 'u-2' }
      )
    })
  })
})
