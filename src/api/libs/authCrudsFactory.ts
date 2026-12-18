import {
  memoizeValueSync,
  ModelCrudsFactory,
  type BulkDeleteFunction,
  type BulkInsertFunction,
  type CreateFunction,
  type DeleteFunction,
  type RetrieveFunction,
  type SearchFunction,
  type UpdateFunction,
} from '@node-in-layers/core'
import { DataDescription, OrmModel } from 'functional-models'
import { isAuthCrossLayerProps } from '../../core/libs/index.js'

export const create: ModelCrudsFactory = <TData extends DataDescription>(
  model
  //context,
  //options
) => {
  const _getModel = memoizeValueSync((): OrmModel<TData> => {
    if (typeof model === 'function') {
      return model()
    }
    return model
  })

  const createFunction: CreateFunction<TData> = (_data, crossLayerProps) => {
    if (!isAuthCrossLayerProps(crossLayerProps)) {
      throw new Error('Cross layer props are required')
    }
    throw new Error('Not implemented')
  }

  const retrieveFunction: RetrieveFunction<TData> = (
    _primaryKey,
    crossLayerProps
  ) => {
    if (!isAuthCrossLayerProps(crossLayerProps)) {
      throw new Error('Cross layer props are required')
    }
    throw new Error('Not implemented')
  }

  const searchFunction: SearchFunction<TData> = (
    _ormSearch,
    crossLayerProps
  ) => {
    if (!isAuthCrossLayerProps(crossLayerProps)) {
      throw new Error('Cross layer props are required')
    }
    throw new Error('Not implemented')
  }

  const bulkInsertFunction: BulkInsertFunction<TData> = async (
    _data,
    crossLayerProps
  ) => {
    if (!isAuthCrossLayerProps(crossLayerProps)) {
      throw new Error('Cross layer props are required')
    }
    throw new Error('Not implemented')
  }

  const bulkDeleteFunction: BulkDeleteFunction = async (
    _primaryKeys,
    crossLayerProps
  ) => {
    if (!isAuthCrossLayerProps(crossLayerProps)) {
      throw new Error('Cross layer props are required')
    }
    throw new Error('Not implemented')
  }

  const updateFunction: UpdateFunction<TData> = (
    _primaryKey,
    _data,
    crossLayerProps
  ) => {
    if (!isAuthCrossLayerProps(crossLayerProps)) {
      throw new Error('Cross layer props are required')
    }
    throw new Error('Not implemented')
  }

  const deleteFunction: DeleteFunction = async (
    _primaryKey,
    crossLayerProps
  ) => {
    if (!isAuthCrossLayerProps(crossLayerProps)) {
      throw new Error('Cross layer props are required')
    }
    throw new Error('Not implemented')
  }

  return {
    getModel: _getModel,
    create: createFunction,
    retrieve: retrieveFunction,
    update: updateFunction,
    delete: deleteFunction,
    search: searchFunction,
    bulkInsert: bulkInsertFunction,
    bulkDelete: bulkDeleteFunction,
  }
}
