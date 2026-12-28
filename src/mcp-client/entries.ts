import { createClient as createMcpClient } from '@node-in-layers/mcp-client/client/entries.js'
import * as authClient from '../client/index.js'
import { ClientFeatures } from '../client/types.js'
import { buildMergedMcpClientConfig } from './internal-libs.js'
import { AuthMcpClientConfig, AuthClient } from './types.js'

export const createClient = async <T extends Record<string, any>>(
  config: AuthMcpClientConfig
): Promise<AuthClient<T>> => {
  const mergedConfig = buildMergedMcpClientConfig(config)
  const mcpClient = await createMcpClient<T>(mergedConfig)
  const authFeaturesInstance =
    (mcpClient[authClient.name] as ClientFeatures | undefined) || {}
  return {
    ...mcpClient,
    ...authFeaturesInstance,
  } as AuthClient<T>
}
