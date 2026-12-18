import type { JsonObj } from 'functional-models'
import { z } from 'zod'
import {
  apiAuthenticationOAuthConfigSchema,
  AuthNamespace,
  sharedSecretAuthConfigSchema,
  type ApiAuthenticationConfig,
  type ApiConfig,
} from '../types.js'

const loginPropsSchemaSchema = z.instanceof(z.ZodType) as z.ZodType<
  z.ZodType<JsonObj>
>

const apiAuthenticationConfigSchema: z.ZodType<ApiAuthenticationConfig> =
  z.object({
    skipAllAuthentication: z.boolean().optional(),
    loginApproaches: z.array(z.string()),
    loginPropsSchema: loginPropsSchemaSchema.optional(),
    loginPath: z.string().optional(),
    loginMethod: z.string().optional(),
    refreshPath: z.string().optional(),
    refreshMethod: z.string().optional(),
    clientBaseUrl: z.string().optional(),
    clientHeaders: z.record(z.string(), z.string()).optional(),
    clientRefreshBufferMs: z.number().optional(),
    basicAuthIdentifiers: z
      .array(z.union([z.literal('email'), z.literal('username')]))
      .optional(),
    oauth: apiAuthenticationOAuthConfigSchema.optional(),
    passwordHashSecretKey: z.string().optional(),
    noSaveLoginAttempts: z.boolean().optional(),
    jwtSecret: z.string().optional(),
    jwtIssuer: z.string().optional(),
    jwtAudience: z.string().optional(),
    jwtExpiresInSeconds: z.number().optional(),
    refreshTokens: z
      .object({
        ttlDays: z.number().optional(),
        expiresInMinutes: z.number().optional(),
        cleanupBatchSize: z.number().optional(),
        cleanupMaxQueries: z.number().optional(),
      })
      .optional(),
    jwtAlgorithms: z.array(z.string()).optional(),
    sharedSecret: sharedSecretAuthConfigSchema.optional(),
  })

const apiConfigSchema: z.ZodType<ApiConfig> = z.object({
  authorization: z
    .object({
      skipAllAuthorization: z.boolean().optional(),
    })
    .optional(),
  authentication: apiAuthenticationConfigSchema,
})

/**
 * Domain config schema for {@link AuthNamespace.Api}.
 * Validates the post-globals system config against {@link AuthApiConfig}.
 */
export const schema = z.looseObject({
  [AuthNamespace.Api]: apiConfigSchema.optional(),
})
