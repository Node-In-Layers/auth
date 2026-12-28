import { Domain } from '@node-in-layers/core'
import { RestClientNamespace } from '@node-in-layers/rest-client/types.js'
import * as authClient from '../client/index.js'
import { AuthClientConfig, AuthNamespace } from '../types.js'
import { AuthRestClientConfig } from './types.js'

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

export const resolveAuthClientSlice = (
  config: AuthRestClientConfig,
  restBaseUrl: string
): AuthClientConfig | undefined => {
  const authClientSlice = config[AuthNamespace.Client]
  const apiClientBaseUrl =
    config[AuthNamespace.Api]?.authentication?.clientBaseUrl
  const resolvedBaseUrl =
    authClientSlice?.baseUrl || apiClientBaseUrl || restBaseUrl

  if (authClientSlice) {
    return {
      ...authClientSlice,
      baseUrl: resolvedBaseUrl,
    }
  }

  return resolvedBaseUrl ? { baseUrl: resolvedBaseUrl } : undefined
}

export const buildMergedRestClientConfig = (config: AuthRestClientConfig) => {
  const restConfig = config[RestClientNamespace.Client]
  if (!restConfig) {
    throw new Error(
      `Missing required ${RestClientNamespace.Client} configuration for auth/rest-client`
    )
  }
  const resolvedAuthClientSlice = resolveAuthClientSlice(
    config,
    restConfig.baseUrl
  )
  return {
    ...config,
    ...(resolvedAuthClientSlice
      ? { [AuthNamespace.Client]: resolvedAuthClientSlice }
      : {}),
    [RestClientNamespace.Client]: {
      ...restConfig,
      domains: mergeAuthClientDomain(restConfig.domains),
      authAdapter: {
        ...restConfig.authAdapter,
        // Sets our auth client unless otherwise specified
        module: restConfig.authAdapter?.module || authClient.name,
        authFunctionName: restConfig.authAdapter?.authFunctionName || 'getAuth',
      },
    },
  }
}
