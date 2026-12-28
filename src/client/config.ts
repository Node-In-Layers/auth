import { z } from 'zod'
import {
  apiAuthenticationOAuthConfigSchema,
  AuthNamespace,
  type AuthClientConfig,
  type AuthClientCredentials,
} from '../types.js'

const authClientCredentialsSchema: z.ZodType<AuthClientCredentials> = z.object({
  basicAuth: z
    .object({
      identifier: z.string(),
      password: z.string(),
    })
    .optional(),
  apiKeyAuth: z
    .object({
      key: z.string(),
    })
    .optional(),
  oidcAuth: z
    .object({
      token: z.string(),
    })
    .optional(),
  sharedSecretAuth: z
    .object({
      secret: z.string(),
      serviceName: z.string().optional(),
    })
    .optional(),
  oauth: apiAuthenticationOAuthConfigSchema.optional(),
})

/**
 * Composable Zod schema for {@link AuthClientConfig}.
 */
export const authClientConfigSchema: z.ZodType<AuthClientConfig> = z.object({
  baseUrl: z.string(),
  headers: z.record(z.string(), z.string()).optional(),
  loginPath: z.string().optional(),
  refreshPath: z.string().optional(),
  refreshBufferMs: z.number().optional(),
  credentials: authClientCredentialsSchema.optional(),
})

/**
 * Domain config schema for {@link AuthNamespace.Client}.
 * Validates the post-globals system config against {@link AuthClientDomainConfig}.
 */
export const schema = z.looseObject({
  [AuthNamespace.Client]: authClientConfigSchema.optional(),
})
