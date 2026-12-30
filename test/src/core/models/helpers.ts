import {
  ForeignKeyProperty,
  Model,
  PrimaryKeyUuidProperty,
  PropertyType,
  TextProperty,
} from 'functional-models'
import { CoreNamespace } from '@node-in-layers/core'
import { AuthNamespace } from '../../../../src/types.js'

export const createModelProps = (
  options: Readonly<{
    allowPasswordAuthentication?: boolean
    modelIdPropertyType?: PropertyType
    userPropertyOverrides?: Record<string, unknown>
  }> = {}
) => {
  return {
    context: {
      config: {
        [CoreNamespace.root]: {
          modelIdPropertyType: options.modelIdPropertyType,
        },
        [AuthNamespace.Core]: {
          allowPasswordAuthentication: options.allowPasswordAuthentication,
          userPropertyOverrides: options.userPropertyOverrides,
        },
      },
    },
    Model,
    fetcher: async () => undefined,
    getPrimaryKeyProperty: () => PrimaryKeyUuidProperty({ required: true }),
    getForeignKeyProperty: () => TextProperty({ required: true }),
    getModel: () => () =>
      Model({
        pluralName: 'Users',
        namespace: AuthNamespace.Core,
        properties: {
          id: PrimaryKeyUuidProperty(),
        },
      }),
  } as any
}

export const integerForeignKey = () =>
  ForeignKeyProperty({ dataType: PropertyType.Integer })
