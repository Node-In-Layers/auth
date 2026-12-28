import { AuthNamespace } from '../types.js'

export const name = AuthNamespace.RestClient

export * as entries from './entries.js'
export { createClient } from './entries.js'
export * as types from './types.js'
