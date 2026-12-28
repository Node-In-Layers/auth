import { createClient as createRestClient } from '@node-in-layers/rest-client/client/entries.js'
import * as authClient from '../client/index.js'
import { ClientFeatures } from '../client/types.js'
import { buildMergedRestClientConfig } from './internal-libs.js'
import { AuthRestClient, AuthRestClientConfig } from './types.js'

export const createClient = async <T extends Record<string, any>>(
  config: AuthRestClientConfig
): Promise<AuthRestClient<T>> => {
  const mergedConfig = buildMergedRestClientConfig(config)
  const restClient = await createRestClient<T>(mergedConfig)
  const authFeaturesInstance =
    (restClient[authClient.name] as ClientFeatures | undefined) || {}
  return {
    ...restClient,
    ...authFeaturesInstance,
  } as AuthRestClient<T>
}
