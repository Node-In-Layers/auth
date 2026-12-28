import type { AxiosRequestConfig } from 'axios'
import { z } from 'zod'
import { AuthNamespace } from '../types.js'
import {
  ApiKeyPlacement,
  AuthMethodType,
  ClientCredentialsAuthMode,
  HttpMethod,
  RefreshStrategy,
  type ApplyAuthToRequestFn,
  type AuthTokenResponse,
  type BuildRefreshRequestArgs,
  type CustomAuthCallbackArgs,
  type CustomRefreshCallbackArgs,
  type FormatAuthorizationHeaderFn,
  type HttpClientAuthMethod,
  type HttpClientConfig,
  type HttpClientCreateClientLoggingOptions,
  type HttpClientHttpsAgent,
  type ParseTokenResponseFn,
} from './types.js'

const fnSchema = <T extends (...args: any[]) => any>() =>
  z.custom<T>(value => typeof value === 'function', {
    message: 'Expected a function',
  })

const jsonRecordSchema = z.record(z.string(), z.any())

const httpsAgentSchema = z.custom<HttpClientHttpsAgent>(
  value => typeof value === 'object' && value !== null,
  {
    message: 'Expected an HTTPS agent object',
  }
)

const usernamePasswordAuthMethodSchema = z.object({
  type: z.literal(AuthMethodType.UsernamePassword),
  username: z.string().optional(),
  password: z.string().optional(),
  usernameField: z.string().optional(),
  passwordField: z.string().optional(),
  sendAsBasicAuthHeader: z.boolean().optional(),
  extraBody: jsonRecordSchema.optional(),
  headers: z.record(z.string(), z.string()).optional(),
})

const clientCredentialsAuthMethodSchema = z.object({
  type: z.literal(AuthMethodType.ClientCredentials),
  clientId: z.string().min(1),
  clientSecret: z.string().min(1),
  scopes: z.array(z.string()).optional(),
  clientAuth: z.enum(ClientCredentialsAuthMode).optional(),
  extraParams: z.record(z.string(), z.string()).optional(),
  headers: z.record(z.string(), z.string()).optional(),
})

const clientCertificateAuthMethodSchema = z.object({
  type: z.literal(AuthMethodType.ClientCertificate),
  httpsAgent: httpsAgentSchema.optional(),
  useCertForApiRequests: z.boolean().optional(),
  clientId: z.string().optional(),
  clientIdField: z.string().optional(),
  body: jsonRecordSchema.optional(),
  headers: z.record(z.string(), z.string()).optional(),
  sendAsFormUrlEncoded: z.boolean().optional(),
})

const apiKeyAuthMethodSchema = z.object({
  type: z.literal(AuthMethodType.ApiKey),
  apiKey: z.string().min(1),
  placement: z.enum(ApiKeyPlacement).optional(),
  headerName: z.string().optional(),
  headerFormatter: fnSchema<(apiKey: string) => string>().optional(),
  bodyField: z.string().optional(),
  extraBody: jsonRecordSchema.optional(),
  headers: z.record(z.string(), z.string()).optional(),
  exchangeForToken: z.boolean().optional(),
})

const customAuthMethodSchema = z.object({
  type: z.literal(AuthMethodType.Custom),
  authenticate:
    fnSchema<(args: CustomAuthCallbackArgs) => Promise<AuthTokenResponse>>(),
  refresh:
    fnSchema<
      (args: CustomRefreshCallbackArgs) => Promise<AuthTokenResponse>
    >().optional(),
})

/**
 * Composable Zod schema for {@link HttpClientAuthMethod}.
 */
export const httpClientAuthMethodSchema: z.ZodType<HttpClientAuthMethod> =
  z.discriminatedUnion('type', [
    usernamePasswordAuthMethodSchema,
    clientCredentialsAuthMethodSchema,
    clientCertificateAuthMethodSchema,
    apiKeyAuthMethodSchema,
    customAuthMethodSchema,
  ])

const httpClientHttpOptionsSchema = z.object({
  headers: z.record(z.string(), z.string()).optional(),
  timeoutMs: z.number().positive().optional(),
  axiosConfig: z.looseObject({}).optional(),
})

const httpClientLoginConfigSchema = z.object({
  baseUrl: z.string().optional(),
  path: z.string().optional(),
  httpMethod: z.enum(HttpMethod).optional(),
  headers: z.record(z.string(), z.string()).optional(),
  axiosConfig: z.looseObject({}).optional(),
  method: httpClientAuthMethodSchema.optional(),
  parseResponse: fnSchema<ParseTokenResponseFn>().optional(),
  autoAuthenticateOnRequest: z.boolean().optional(),
})

const httpClientAuthorizationConfigSchema = z.object({
  header: z.string().min(1).optional(),
  formatHeader: fnSchema<FormatAuthorizationHeaderFn>().optional(),
  applyToRequest: fnSchema<ApplyAuthToRequestFn>().optional(),
})

const httpClientRefreshConfigSchema = z.object({
  path: z.string().optional(),
  httpMethod: z.enum(HttpMethod).optional(),
  headers: z.record(z.string(), z.string()).optional(),
  tokenField: z.string().min(1).optional(),
  buildRequest:
    fnSchema<
      (args: BuildRefreshRequestArgs) => AxiosRequestConfig
    >().optional(),
  parseResponse: fnSchema<ParseTokenResponseFn>().optional(),
  strategy: z.enum(RefreshStrategy).optional(),
  bufferMs: z.number().nonnegative().optional(),
  retryOn401: z.boolean().optional(),
  reauthenticateWhenNoRefreshToken: z.boolean().optional(),
  fallbackToAuthenticateOnFailure: z.boolean().optional(),
  minBackgroundDelayMs: z.number().nonnegative().optional(),
  onError: fnSchema<(error: any) => void>().optional(),
})

/**
 * Composable Zod schema for {@link HttpClientConfig}.
 * Embed this inside your own domain config schemas (e.g. `systemA: z.object({ auth: httpClientConfigSchema })`).
 */
export const httpClientConfigSchema: z.ZodType<HttpClientConfig> = z.object({
  baseUrl: z.string().optional(),
  http: httpClientHttpOptionsSchema.optional(),
  login: httpClientLoginConfigSchema.optional(),
  authorization: httpClientAuthorizationConfigSchema.optional(),
  refresh: httpClientRefreshConfigSchema.optional(),
})

const createClientLoggingOptionsSchema: z.ZodType<HttpClientCreateClientLoggingOptions> =
  z.object({
    ignore: z.boolean().optional(),
    omitData: z.boolean().optional(),
    omitArgs: z.boolean().optional(),
    omitResponse: z.boolean().optional(),
    includeArgs: z
      .union([z.array(z.string()), fnSchema<(arg: any) => any>()])
      .optional(),
    includeResponse: z
      .union([z.array(z.string()), fnSchema<(res: any) => any>()])
      .optional(),
  })

const httpClientDomainConfigValueSchema = z.object({
  logging: z
    .object({
      createClient: createClientLoggingOptionsSchema.optional(),
    })
    .optional(),
})

/**
 * Domain config schema for {@link AuthNamespace.HttpClient}.
 * The root slice is optional and only needed to customize `sanitizeLogging` options for `createClient`.
 * Compose {@link httpClientConfigSchema} directly into your own domain configs for client instances.
 */
export const schema = z.looseObject({
  [AuthNamespace.HttpClient]: httpClientDomainConfigValueSchema.optional(),
})
