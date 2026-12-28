import { ConfigWith, XOR } from '@node-in-layers/core'
import { z } from 'zod'
import {
  DataDescription,
  PrimaryKeyType,
  PropertyConfig,
  PropertyInstance,
  JsonObj,
} from 'functional-models'
import type { User } from './core/types.js'
import type {
  HttpClientDomainConfig,
  HttpClientDomainConfigValue,
} from './http-client/types.js'

/** Policy rule action: allow or deny access. */
export enum PolicyAction {
  Allow = 'ALLOW',
  Deny = 'DENY',
}

/**
 * Policy entity: name, action (allow/deny), resources, and optional attribute constraints.
 * @interface
 */
export type Policy = Readonly<{
  id: PrimaryKeyType
  name: string
  description?: string
  organizationId?: PrimaryKeyType
  action: PolicyAction
  /**
   * Resource policy strings for stating what resources can be accessed.
   */
  resources: ReadonlyArray<string>
  /**
   * Specific users this policy targets directly.
   */
  userIds?: ReadonlyArray<PrimaryKeyType>
  /**
   * Data attribute level controls. "You must have this key:value attribute in order to access this data"
   * If this is not provided, this policy applies to everyone who is associated with the organization.
   * (This happens by the OrganizationAttribute model with a key "member" and the value being the user's id.)
   */
  attributes?: readonly Record<string, string>[]
  createdAt?: string
  updatedAt?: string
}>

/**
 * Factory for creating a property instance with optional config and metadata.
 * Used when overriding or extending user model properties in auth config.
 */
export type PropertyFactory<
  TValue extends PrimaryKeyType,
  TData extends DataDescription = DataDescription,
  TModelExtensions extends object = object,
  TModelInstanceExtensions extends object = object,
> = (
  config?: PropertyConfig<TValue>,
  additionalMetadata?: Record<string, any>
) => PropertyInstance<TValue, TData, TModelExtensions, TModelInstanceExtensions>

/** Auth package namespace identifiers for core and API layers. */
export enum AuthNamespace {
  Core = '@node-in-layers/auth/core',
  Api = '@node-in-layers/auth/api',
  McpClient = '@node-in-layers/auth/mcp-client',
  RestClient = '@node-in-layers/auth/rest-client',
  Client = '@node-in-layers/auth/client',
  HttpClient = '@node-in-layers/auth/http-client',
}

/** Registered login approach service names for the API layer. */
export enum LoginApproachServiceName {
  ApiKeyAuthLogin = `${AuthNamespace.Api}.apiKeyAuthLogin`,
  OidcAuthLogin = `${AuthNamespace.Api}.oidcAuthLogin`,
  BasicAuthLogin = `${AuthNamespace.Api}.basicAuthLogin`,
  SharedSecretAuthLogin = `${AuthNamespace.Api}.sharedSecretAuthLogin`,
}

/**
 * How OAuth pass-through treats the incoming Bearer token.
 * - **Jwks**: JWT verified against configured JWKS; user resolved or auto-provisioned.
 * - **Opaque**: Any non-empty Bearer is accepted; no user is set (req.user stays unset).
 */
export enum OAuthPassthroughValidateMode {
  Jwks = 'jwks',
  Opaque = 'opaque',
}

/**
 * OAuth 2.0 token endpoint client authentication method.
 * @interface
 */
export enum TokenExchangeClientAuth {
  ClientSecretBasic = 'client_secret_basic',
  ClientSecretPost = 'client_secret_post',
}

/**
 * Shared OAuth client authentication settings.
 */
export type OAuthClientConfig = Readonly<{
  clientId: string
  clientSecret: string
  clientAuth?: TokenExchangeClientAuth
}>

/**
 * OIDC claims used to look up or match a local user (e.g. from an ID token).
 * @interface
 */
export type OidcUserLookupIdentifiers = Readonly<{
  sub?: string
  iss?: string
}>

/**
 * OIDC settings used by oauth login/passthrough jwt validation.
 * `jwksUris` is required whenever this section is provided.
 */
export type OAuthOidcConfig = Readonly<{
  issuer?: string
  jwksUris: readonly string[]
  parsePayloadIdentifiers?: (payload: JsonObj) => OidcUserLookupIdentifiers
}>

const oidcUserLookupIdentifiersSchema: z.ZodType<OidcUserLookupIdentifiers> =
  z.object({
    sub: z.string().optional(),
    iss: z.string().optional(),
  })

export const oauthOidcConfigSchema: z.ZodType<OAuthOidcConfig> = z.object({
  issuer: z.string().optional(),
  jwksUris: z.array(z.string()),
  parsePayloadIdentifiers: z
    .function({
      input: [z.record(z.string(), z.unknown())],
      output: oidcUserLookupIdentifiersSchema,
    })
    .optional(),
})

/**
 * OAuth pass-through configuration.
 */
export type OAuthPassthroughDisabledConfig = Readonly<{
  enabled: false
}>

export type OAuthPassthroughEnabledConfig = Readonly<{
  enabled: true
  validateMode?: OAuthPassthroughValidateMode
  autoProvision?: boolean
  claimMapping?: Readonly<{
    email?: string
    firstName?: string
    lastName?: string
    username?: string
  }>
}>

export type OAuthPassthroughConfig = XOR<
  OAuthPassthroughDisabledConfig,
  OAuthPassthroughEnabledConfig
>

export const oauthPassthroughConfigSchema: z.ZodType<OAuthPassthroughConfig> =
  z.union([
    z.object({
      enabled: z.literal(false),
    }),
    z.object({
      enabled: z.literal(true),
      validateMode: z.enum(OAuthPassthroughValidateMode).optional(),
      autoProvision: z.boolean().optional(),
      claimMapping: z
        .object({
          email: z.string().optional(),
          firstName: z.string().optional(),
          lastName: z.string().optional(),
          username: z.string().optional(),
        })
        .optional(),
    }),
  ])

/**
 * OAuth token exchange per-target override configuration.
 */
export type OAuthTokenExchangeTargetConfig = Readonly<{
  tokenEndpoint?: string
  audience?: string
  resource?: string
  scope?: string
  extraParams?: Readonly<Record<string, string>>
}>

export const oauthTokenExchangeTargetConfigSchema: z.ZodType<OAuthTokenExchangeTargetConfig> =
  z.object({
    tokenEndpoint: z.string().optional(),
    audience: z.string().optional(),
    resource: z.string().optional(),
    scope: z.string().optional(),
    extraParams: z.record(z.string(), z.string()).optional(),
  })

/**
 * OAuth token exchange configuration.
 * When enabled, client credentials are required.
 */
export type OAuthTokenExchangeDisabledConfig = Readonly<{
  enabled: false
  targets?: Readonly<Record<string, OAuthTokenExchangeTargetConfig>>
  extraParams?: Readonly<Record<string, string>>
  defaultAudience?: string
  defaultResource?: string
  defaultScope?: string
  tokenEndpoint?: string
  clientAuth?: TokenExchangeClientAuth
}>

export type OAuthTokenExchangeEnabledConfig = Readonly<{
  enabled: true
  tokenEndpoint?: string
  clientId?: string
  clientSecret?: string
  clientAuth?: TokenExchangeClientAuth
  defaultAudience?: string
  defaultResource?: string
  defaultScope?: string
  targets?: Readonly<Record<string, OAuthTokenExchangeTargetConfig>>
  extraParams?: Readonly<Record<string, string>>
}>

export type OAuthTokenExchangeConfig = XOR<
  OAuthTokenExchangeDisabledConfig,
  OAuthTokenExchangeEnabledConfig
>

export const oauthTokenExchangeConfigSchema: z.ZodType<OAuthTokenExchangeConfig> =
  z.union([
    z.object({
      enabled: z.literal(false),
      targets: z
        .record(z.string(), oauthTokenExchangeTargetConfigSchema)
        .optional(),
      extraParams: z.record(z.string(), z.string()).optional(),
      defaultAudience: z.string().optional(),
      defaultResource: z.string().optional(),
      defaultScope: z.string().optional(),
      tokenEndpoint: z.string().optional(),
      clientAuth: z.enum(TokenExchangeClientAuth).optional(),
    }),
    z.object({
      enabled: z.literal(true),
      tokenEndpoint: z.string().optional(),
      clientId: z.string().optional(),
      clientSecret: z.string().optional(),
      clientAuth: z.enum(TokenExchangeClientAuth).optional(),
      defaultAudience: z.string().optional(),
      defaultResource: z.string().optional(),
      defaultScope: z.string().optional(),
      targets: z
        .record(z.string(), oauthTokenExchangeTargetConfigSchema)
        .optional(),
      extraParams: z.record(z.string(), z.string()).optional(),
    }),
  ])

/**
 * OAuth2 client credentials configuration for auth client token acquisition.
 */
export type OAuthClientCredentialsDisabledConfig = Readonly<{
  enabled: false
}>

export type OAuthClientCredentialsEnabledConfig = Readonly<{
  enabled: true
  tokenEndpoint?: string
  clientId?: string
  clientSecret?: string
  clientAuth?: TokenExchangeClientAuth
  scopes?: readonly string[]
  extraParams?: Readonly<Record<string, string>>
}>

export type OAuthClientCredentialsConfig = XOR<
  OAuthClientCredentialsDisabledConfig,
  OAuthClientCredentialsEnabledConfig
>

export const oauthClientCredentialsConfigSchema: z.ZodType<OAuthClientCredentialsConfig> =
  z.union([
    z.object({
      enabled: z.literal(false),
    }),
    z.object({
      enabled: z.literal(true),
      tokenEndpoint: z.string().optional(),
      clientId: z.string().optional(),
      clientSecret: z.string().optional(),
      clientAuth: z.enum(TokenExchangeClientAuth).optional(),
      scopes: z.array(z.string()).optional(),
      extraParams: z.record(z.string(), z.string()).optional(),
    }),
  ])

/**
 * OAuth/OIDC configuration grouping all oauth-related auth settings.
 */
export type ApiAuthenticationOAuthConfig = Readonly<{
  tokenEndpoint?: string
  scopes?: readonly string[]
  clientId?: string
  clientSecret?: string
  clientAuth?: TokenExchangeClientAuth
  oidc?: OAuthOidcConfig
  passthrough?: OAuthPassthroughConfig
  tokenExchange?: OAuthTokenExchangeConfig
  clientCredentials?: OAuthClientCredentialsConfig
}>

export const apiAuthenticationOAuthConfigSchema: z.ZodType<ApiAuthenticationOAuthConfig> =
  z.object({
    tokenEndpoint: z.string().optional(),
    scopes: z.array(z.string()).optional(),
    clientId: z.string().optional(),
    clientSecret: z.string().optional(),
    clientAuth: z.enum(TokenExchangeClientAuth).optional(),
    oidc: oauthOidcConfigSchema.optional(),
    passthrough: oauthPassthroughConfigSchema.optional(),
    tokenExchange: oauthTokenExchangeConfigSchema.optional(),
    clientCredentials: oauthClientCredentialsConfigSchema.optional(),
  })

export type ServiceSecretDefinition = Readonly<{
  /** Secret or list of active secrets (for zero-downtime rotation) */
  secret: string | readonly string[]
  /** Optional custom user details when auto-provisioning */
  user?: Partial<User>
  /** Optional roles or organization assignment */
  roles?: readonly string[]
}>

const stringOrStringArraySchema = z.union([z.string(), z.array(z.string())])

const partialUserSchema: z.ZodType<Partial<User>> = z.object({
  id: z.union([z.string(), z.number()]).optional(),
  email: z.string().optional(),
  username: z.string().optional(),
  firstName: z.string().optional(),
  lastName: z.string().optional(),
  npeOrganization: z.boolean().optional(),
  passwordHash: z.string().optional(),
  enabled: z.boolean().optional(),
  createdAt: z.string().optional(),
  updatedAt: z.string().optional(),
})

export const serviceSecretDefinitionSchema: z.ZodType<ServiceSecretDefinition> =
  z.object({
    secret: stringOrStringArraySchema,
    user: partialUserSchema.optional(),
    roles: z.array(z.string()).optional(),
  })

type _SingleSharedSecret = Readonly<{
  /** Single pre-shared secret (or list for zero-downtime rotation) */
  secret: string | readonly string[]
  /** Default service name/identifier (default: 'service:caller') */
  defaultServiceName?: string
}>

type _MultiSharedSecret = Readonly<{
  /** Multi-service dictionary keyed by service name */
  services: Record<string, ServiceSecretDefinition | string | readonly string[]>
}>

export type SharedSecretAuthMode = XOR<_SingleSharedSecret, _MultiSharedSecret>

export type SharedSecretAuthConfig = Readonly<{
  enabled?: boolean
  /** Auto-provision a database User record if it doesn't exist yet (default: true) */
  autoProvision?: boolean
}> &
  SharedSecretAuthMode

export const sharedSecretAuthConfigSchema: z.ZodType<SharedSecretAuthConfig> =
  z.union([
    z.object({
      enabled: z.boolean().optional(),
      autoProvision: z.boolean().optional(),
      secret: stringOrStringArraySchema,
      defaultServiceName: z.string().optional(),
    }),
    z.object({
      enabled: z.boolean().optional(),
      autoProvision: z.boolean().optional(),
      services: z.record(
        z.string(),
        z.union([
          serviceSecretDefinitionSchema,
          z.string(),
          z.array(z.string()),
        ])
      ),
    }),
  ])

/**
 * All API-layer authentication settings: login, JWT, refresh tokens, transport paths, OAuth pass-through.
 * @interface
 */
export type ApiAuthenticationConfig = Readonly<{
  /**
   * If true, bypasses auth middleware (use with caution).
   * NOTE: Bypasses authentication checks only where middleware honors this flag.
   */
  skipAllAuthentication?: boolean
  /**
   * The domain.featureName for each login approach, in order.
   * Use [] only when oauth.passthrough.enabled is true (no password/API-key/OIDC login chain).
   */
  loginApproaches: ReadonlyArray<LoginApproachServiceName | string>
  /**
   * Optional override schema for login request payload (`props.request`).
   */
  loginPropsSchema?: z.ZodType<JsonObj>
  loginPath?: string
  loginMethod?: string
  refreshPath?: string
  refreshMethod?: string
  /**
   * Optional client-side base url for @node-in-layers/auth/client HTTP calls.
   * Example: https://api.example.com/auth
   */
  clientBaseUrl?: string
  /**
   * Optional default headers for @node-in-layers/auth/client HTTP calls.
   */
  clientHeaders?: Readonly<Record<string, string>>
  /**
   * Optional refresh buffer in ms used by @node-in-layers/auth/client.
   * If token expiry is within this window, client will refresh automatically.
   */
  clientRefreshBufferMs?: number
  basicAuthIdentifiers?: ReadonlyArray<'email' | 'username'>
  oauth?: ApiAuthenticationOAuthConfig
  /** Required when core allowPasswordAuthentication is true. */
  passwordHashSecretKey?: string
  noSaveLoginAttempts?: boolean
  jwtSecret?: string
  jwtIssuer?: string
  jwtAudience?: string
  jwtExpiresInSeconds?: number
  refreshTokens?: Readonly<{
    ttlDays?: number
    expiresInMinutes?: number
    cleanupBatchSize?: number
    cleanupMaxQueries?: number
  }>
  jwtAlgorithms?: readonly string[]
  sharedSecret?: SharedSecretAuthConfig
}>

/**
 * API-layer config: authorization (policy middleware) and authentication (everything else for authn).
 * @interface
 */
export type ApiConfig = Readonly<{
  authorization?: {
    skipAllAuthorization?: boolean
  }
  authentication: ApiAuthenticationConfig
}>

export type AuthClientCredentials = Readonly<{
  basicAuth?: Readonly<{
    identifier: string
    password: string
  }>
  apiKeyAuth?: Readonly<{
    key: string
  }>
  oidcAuth?: Readonly<{
    token: string
  }>
  sharedSecretAuth?: Readonly<{
    secret: string
    serviceName?: string
  }>
  oauth?: ApiAuthenticationOAuthConfig
}>

export type AuthClientConfig = Readonly<{
  baseUrl: string
  headers?: Readonly<Record<string, string>>
  loginPath?: string
  refreshPath?: string
  refreshBufferMs?: number
  credentials?: AuthClientCredentials
}>

export type AuthCoreConfigValue = Readonly<{
  /**
   * A replacement model for the User model.
   * Should be in the format of
   * domain.PluralModelName
   */
  userModel?: string
  systemLevelPolicies?: readonly Policy[]
  userPropertyOverrides?: Record<string, PropertyConfig<object>>
  /**
   * If this is true, then the system will require a password hash for a user.
   */
  allowPasswordAuthentication?: boolean
}>

export type AuthCoreConfig = Readonly<{
  [AuthNamespace.Core]: AuthCoreConfigValue
}>

export type AuthApiConfig = Readonly<{
  [AuthNamespace.Api]?: ApiConfig
}>

export type AuthClientDomainConfig = Readonly<{
  [AuthNamespace.Client]?: AuthClientConfig
}>

/**
 * Auth configuration keyed by namespace: core (user model, policies) and optional API config.
 * @interface
 */
export type AuthConfigurations = Readonly<{
  [AuthNamespace.Core]: AuthCoreConfigValue
  [AuthNamespace.Client]?: AuthClientConfig
  [AuthNamespace.HttpClient]?: HttpClientDomainConfigValue
  [AuthNamespace.Api]?: ApiConfig
}>

/**
 * Full application config including auth domain slices.
 * Compose with ConfigWith from each domain's config type.
 * @interface
 */
export type AuthConfig = ConfigWith<
  [
    AuthCoreConfig,
    AuthApiConfig,
    AuthClientDomainConfig,
    HttpClientDomainConfig,
  ]
>
