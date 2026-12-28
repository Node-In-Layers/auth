import { Domain } from '@node-in-layers/core'
import { McpClientNamespace } from '@node-in-layers/mcp-client/types.js'
import * as authClient from '../client/index.js'
import { AuthClientConfig, AuthNamespace } from '../types.js'
import { AuthMcpClientConfig } from './types.js'

export const mergeAuthClientDomain = (
  domains: readonly Domain[]
): readonly Domain[] => {
  const hasAuthClientDomain = domains.some(
    domain => domain.name === authClient.name
  )
  return hasAuthClientDomain
    ? domains
    : domains.concat([authClient as unknown as Domain])
}

export const resolveMcpHttpBaseUrl = (
  mcpConfig: AuthMcpClientConfig[typeof McpClientNamespace.client]
): string | undefined => {
  const connection = mcpConfig.mcp?.connection
  if (connection?.type === 'http' && typeof connection.url === 'string') {
    return connection.url
  }
  return undefined
}

export const resolveAuthClientSlice = (
  config: AuthMcpClientConfig,
  mcpBaseUrl: string | undefined
): AuthClientConfig | undefined => {
  const authClientSlice = config[AuthNamespace.Client]
  const apiClientBaseUrl =
    config[AuthNamespace.Api]?.authentication?.clientBaseUrl
  const resolvedBaseUrl =
    authClientSlice?.baseUrl || apiClientBaseUrl || mcpBaseUrl

  if (authClientSlice) {
    return resolvedBaseUrl
      ? {
          ...authClientSlice,
          baseUrl: resolvedBaseUrl,
        }
      : (authClientSlice as AuthClientConfig)
  }

  return resolvedBaseUrl ? { baseUrl: resolvedBaseUrl } : undefined
}

export const buildMergedMcpClientConfig = (config: AuthMcpClientConfig) => {
  const mcpConfig = config[McpClientNamespace.client]
  if (!mcpConfig) {
    throw new Error(
      `Missing required ${McpClientNamespace.client} configuration for auth/mcp-client`
    )
  }
  const mcpBaseUrl = resolveMcpHttpBaseUrl(mcpConfig)
  const resolvedAuthClientSlice = resolveAuthClientSlice(config, mcpBaseUrl)
  return {
    ...config,
    ...(resolvedAuthClientSlice
      ? { [AuthNamespace.Client]: resolvedAuthClientSlice }
      : {}),
    [McpClientNamespace.client]: {
      ...mcpConfig,
      domains: mergeAuthClientDomain(mcpConfig.domains),
      authAdapter: {
        ...mcpConfig.authAdapter,
        // Sets our auth client, unless otherwise specified
        module: mcpConfig.authAdapter?.module || authClient.name,
        authFunctionName: mcpConfig.authAdapter?.authFunctionName || 'getAuth',
      },
    },
  }
}
