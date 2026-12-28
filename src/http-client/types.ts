import type {
  AxiosInstance,
  AxiosRequestConfig,
  InternalAxiosRequestConfig,
} from 'axios'
import type { JsonObj } from 'functional-models'
import type {
  ErrorObject,
  FunctionLoggingOptions,
  LayerFunction,
} from '@node-in-layers/core'
import { AuthNamespace } from '../types.js'

/**
 * Strategy for refreshing authentication tokens.
 */
export enum RefreshStrategy {
  /** Check token expiry on each outgoing request and refresh before sending (default). */
  OnRequest = 'on_request',
  /** Proactively refresh tokens on a background timer ahead of expiry (plus on-request safety check). */
  Background = 'background',
  /** Disable automatic token refresh; caller manages authenticate()/refresh() manually. */
  Disabled = 'disabled',
}

/**
 * Supported built-in and custom authentication method types.
 */
export enum AuthMethodType {
  UsernamePassword = 'username_password',
  ClientCredentials = 'client_credentials',
  ClientCertificate = 'client_certificate',
  ApiKey = 'api_key',
  Custom = 'custom',
}

/**
 * HTTP methods supported for auth and refresh endpoints.
 */
export enum HttpMethod {
  Get = 'GET',
  Post = 'POST',
  Put = 'PUT',
  Patch = 'PATCH',
  Delete = 'DELETE',
}

/**
 * OAuth2 client credentials client authentication transport mode.
 */
export enum ClientCredentialsAuthMode {
  Basic = 'client_secret_basic',
  Post = 'client_secret_post',
}

/**
 * Where an API key is placed during API-key authentication.
 */
export enum ApiKeyPlacement {
  Header = 'header',
  Body = 'body',
}

/**
 * Runtime credentials passed to `authenticate()`.
 * Pass `{}` when using configured credentials/authMethod without runtime overrides.
 */
export type HttpClientAuthCredentials = Readonly<JsonObj>

/**
 * Node `https.Agent` (or compatible TLS agent object) passed for mTLS authentication.
 */
export type HttpClientHttpsAgent = object

/**
 * Normalized token payload returned by authentication or refresh parsing.
 */
export type AuthTokenResponse = Readonly<{
  accessToken: string
  refreshToken?: string
  tokenType?: string
  /** Absolute expiry as Date, ISO string, Unix seconds, or Unix milliseconds. */
  expiresAt?: Date | string | number
  /** Relative expiry in seconds from now. */
  expiresIn?: number
  /** Relative expiry in milliseconds from now. */
  expiresInMs?: number
  /** Optional arbitrary metadata returned by the auth provider (user, scope, etc.). */
  metadata?: Readonly<JsonObj>
}>

/**
 * Active in-memory token state tracked by an authenticated HTTP client.
 */
export type AuthTokenState = Readonly<{
  accessToken: string
  refreshToken?: string
  tokenType?: string
  expiresAtMs?: number
  metadata?: Readonly<JsonObj>
}>

/**
 * Username/password authentication configuration.
 * Credentials may be statically configured or supplied at runtime to `authenticate()`.
 */
export type UsernamePasswordAuthMethod = Readonly<{
  type: AuthMethodType.UsernamePassword
  username?: string
  password?: string
  usernameField?: string
  passwordField?: string
  sendAsBasicAuthHeader?: boolean
  extraBody?: Readonly<JsonObj>
  headers?: Readonly<Record<string, string>>
}>

/**
 * OAuth2 client credentials authentication configuration.
 */
export type ClientCredentialsAuthMethod = Readonly<{
  type: AuthMethodType.ClientCredentials
  clientId: string
  clientSecret: string
  scopes?: readonly string[]
  clientAuth?: ClientCredentialsAuthMode
  extraParams?: Readonly<Record<string, string>>
  headers?: Readonly<Record<string, string>>
}>

/**
 * Client certificate / key (mTLS) authentication configuration.
 * Pass a Node `https.Agent` (e.g. from `@node-in-layers/auth/http-client/libs/mtls.js`) via `httpsAgent`.
 */
export type ClientCertificateAuthMethod = Readonly<{
  type: AuthMethodType.ClientCertificate
  httpsAgent?: HttpClientHttpsAgent
  /** Whether to also attach `httpsAgent` to target API requests on `http` (default: true). */
  useCertForApiRequests?: boolean
  clientId?: string
  clientIdField?: string
  body?: Readonly<JsonObj>
  headers?: Readonly<Record<string, string>>
  sendAsFormUrlEncoded?: boolean
}>

/**
 * API key authentication configuration (either exchanged at loginPath or used statically).
 */
export type ApiKeyAuthMethod = Readonly<{
  type: AuthMethodType.ApiKey
  apiKey: string
  placement?: ApiKeyPlacement
  headerName?: string
  /**
   * Optional formatter for the API key header value when `placement` is {@link ApiKeyPlacement.Header}.
   * @param apiKey - The configured API key string.
   * @returns The formatted header value (defaults to the raw API key).
   */
  headerFormatter?: (apiKey: string) => string
  bodyField?: string
  extraBody?: Readonly<JsonObj>
  headers?: Readonly<Record<string, string>>
  /** When false, uses `apiKey` directly as the token without calling `loginPath` (default: true). */
  exchangeForToken?: boolean
}>

/**
 * Arguments passed to a custom `authenticate` callback.
 */
export type CustomAuthCallbackArgs = Readonly<{
  authHttpClient: AxiosInstance
  credentials: HttpClientAuthCredentials
  state?: AuthTokenState
}>

/**
 * Arguments passed to a custom `refresh` callback.
 */
export type CustomRefreshCallbackArgs = Readonly<{
  authHttpClient: AxiosInstance
  state: AuthTokenState
}>

/**
 * Custom authentication configuration for any arbitrary auth system.
 */
export type CustomAuthMethod = Readonly<{
  type: AuthMethodType.Custom
  /**
   * Performs initial authentication using the dedicated `authHttpClient` (which has no auth interceptors)
   * and returns the normalized token payload.
   * @param args - Callback context containing `authHttpClient`, runtime `credentials`, and current `state`.
   * @returns Normalized token payload containing at least `accessToken`.
   */
  authenticate: (args: CustomAuthCallbackArgs) => Promise<AuthTokenResponse>
  /**
   * Optional custom token refresh handler invoked when the active token is expiring or after a 401 response.
   * @param args - Callback context containing `authHttpClient` and the current `state`.
   * @returns Updated normalized token payload.
   */
  refresh?: (args: CustomRefreshCallbackArgs) => Promise<AuthTokenResponse>
}>

/**
 * Discriminated union of all supported authentication methods.
 */
export type HttpClientAuthMethod =
  | UsernamePasswordAuthMethod
  | ClientCredentialsAuthMethod
  | ClientCertificateAuthMethod
  | ApiKeyAuthMethod
  | CustomAuthMethod

/**
 * Arguments passed to a custom refresh request builder.
 */
export type BuildRefreshRequestArgs = Readonly<{
  state: AuthTokenState
  refreshUrl: string
  refreshMethod: HttpMethod
  refreshTokenField: string
}>

/**
 * Parser converting raw auth or refresh HTTP response payloads into {@link AuthTokenResponse}.
 * @param data - Raw JSON response body returned by the auth or refresh endpoint.
 * @returns Normalized token response with at least `accessToken`.
 */
export type ParseTokenResponseFn = (data: JsonObj) => AuthTokenResponse

/**
 * Formatter producing the Authorization header value from the active access token and state.
 * @param token - Active access token string.
 * @param state - Current {@link AuthTokenState} (including `tokenType` and `metadata`).
 * @returns Header value to set on outgoing requests (e.g. `Bearer <token>`).
 */
export type FormatAuthorizationHeaderFn = (
  token: string,
  state: AuthTokenState
) => string

/**
 * Advanced hook for injecting auth onto an outgoing Axios request config.
 * Must return a new request config object without mutating the input `config`.
 * @param config - Outgoing Axios request config from the request interceptor.
 * @param state - Current {@link AuthTokenState}.
 * @returns New Axios request config with authentication applied.
 */
export type ApplyAuthToRequestFn = (
  config: InternalAxiosRequestConfig,
  state: AuthTokenState
) => InternalAxiosRequestConfig

/**
 * Target API Axios client options for {@link HttpClientConfig.http}.
 */
export type HttpClientHttpOptions = Readonly<{
  /** Default headers attached to outgoing API requests on `client.http`. */
  headers?: Readonly<Record<string, string>>
  /** Default request timeout in milliseconds (applied to both API and auth Axios instances). */
  timeoutMs?: number
  /** Additional Axios request defaults passed to `axios.create()` for `client.http`. */
  axiosConfig?: Readonly<AxiosRequestConfig>
}>

/**
 * Initial authentication / login options for {@link HttpClientConfig.login}.
 */
export type HttpClientLoginConfig = Readonly<{
  /** Optional base URL for auth/refresh endpoints (defaults to top-level `baseUrl`). */
  baseUrl?: string
  /** Relative path or absolute URL for initial authentication (defaults to `'/login'`). */
  path?: string
  /** HTTP method for the login endpoint (defaults to `HttpMethod.Post`). */
  httpMethod?: HttpMethod
  /** Extra headers merged onto initial login requests (e.g. `Content-Type: application/x-www-form-urlencoded`). */
  headers?: Readonly<Record<string, string>>
  /** Additional Axios request defaults passed to `axios.create()` for the internal `authHttpClient`. */
  axiosConfig?: Readonly<AxiosRequestConfig>
  /** Authentication strategy (`UsernamePassword`, `ClientCredentials`, `ClientCertificate`, `ApiKey`, or `Custom`). */
  method?: HttpClientAuthMethod
  /** Custom parser for the initial authentication response body. */
  parseResponse?: ParseTokenResponseFn
  /** Whether the first outgoing API request automatically authenticates when credentials are configured (default: `true`). */
  autoAuthenticateOnRequest?: boolean
}>

/**
 * Outgoing request authorization attachment options for {@link HttpClientConfig.authorization}.
 */
export type HttpClientAuthorizationConfig = Readonly<{
  /** Header name to attach the formatted token to (defaults to `'Authorization'`). */
  header?: string
  /** Custom formatter for the authorization header value (defaults to `<tokenType || 'Bearer'> <token>`). */
  formatHeader?: FormatAuthorizationHeaderFn
  /** Low-level override to attach auth to outgoing Axios requests (replaces header formatting when set). */
  applyToRequest?: ApplyAuthToRequestFn
}>

/**
 * Token refresh endpoint, strategy, timing, retry, and error options for {@link HttpClientConfig.refresh}.
 */
export type HttpClientRefreshConfig = Readonly<{
  /** Relative path or absolute URL for token refresh (defaults to `'/token/refresh'`; set `''` to disable). */
  path?: string
  /** HTTP method for the refresh endpoint (defaults to `HttpMethod.Post`). */
  httpMethod?: HttpMethod
  /** Extra headers merged onto token refresh requests. */
  headers?: Readonly<Record<string, string>>
  /** Body field name used by the default refresh payload (defaults to `'refreshToken'`). */
  tokenField?: string
  /**
   * Custom builder for the Axios request config used to call the refresh endpoint.
   * @param args - Refresh context including current `state`, `refreshUrl`, `refreshMethod`, and `refreshTokenField`.
   * @returns Axios request config executed on the internal `authHttpClient`.
   */
  buildRequest?: (args: BuildRefreshRequestArgs) => AxiosRequestConfig
  /** Custom parser for the token refresh response body (defaults to the standard token parser). */
  parseResponse?: ParseTokenResponseFn
  /** Refresh strategy: on-request (default), background timer, or disabled. */
  strategy?: RefreshStrategy
  /** Milliseconds ahead of token expiry at which a token is considered expiring (defaults to `60_000`). */
  bufferMs?: number
  /** Whether to refresh and retry an API request once when a `401` response is received (default: `true`). */
  retryOn401?: boolean
  /** Whether to re-authenticate automatically when a token expires and no refresh token exists (default: `true`). */
  reauthenticateWhenNoRefreshToken?: boolean
  /** Whether to fall back to full re-authentication if a refresh request fails (default: `false`). */
  fallbackToAuthenticateOnFailure?: boolean
  /** Minimum delay in milliseconds before a scheduled background refresh fires (defaults to `5_000`). */
  minBackgroundDelayMs?: number
  /**
   * Optional error observer invoked when a background timer refresh fails.
   * @param error - Structured {@link ErrorObject} describing the refresh failure.
   */
  onError?: (error: ErrorObject) => void
}>

/**
 * Configuration for creating an authenticated HTTP client via `services.createClient(config)`.
 * Composable inside any domain's configuration (e.g. `systemA.auth`, `systemB.auth`).
 */
export type HttpClientConfig = Readonly<{
  /** Base URL for target API requests on `client.http`. */
  baseUrl?: string
  /** Target API Axios client options (`headers`, `timeoutMs`, `axiosConfig`). */
  http?: HttpClientHttpOptions
  /** Initial authentication / login endpoint, strategy, headers, and response parsing. */
  login?: HttpClientLoginConfig
  /** How the active token is attached to outgoing API requests. */
  authorization?: HttpClientAuthorizationConfig
  /** Token refresh endpoint, strategy, timing, retry, and error handling. */
  refresh?: HttpClientRefreshConfig
}>

/**
 * Wireup-time `sanitizeLogging` options for `services.createClient`.
 */
export type HttpClientCreateClientLoggingOptions = FunctionLoggingOptions<
  readonly [HttpClientConfig],
  AuthenticatedHttpClient
>

/**
 * Optional domain-level configuration value under `[AuthNamespace.HttpClient]`.
 * Only needed when overriding default `sanitizeLogging` policies.
 */
export type HttpClientDomainConfigValue = Readonly<{
  logging?: Readonly<{
    /**
     * Optional `@node-in-layers/core` {@link FunctionLoggingOptions} controlling what
     * cross-layer wrap logs capture for `services.createClient` (e.g. `includeArgs`, `omitArgs`, `omitData`, `ignore`).
     * Defaults to logging a secret-free summary of non-sensitive config fields and omitting the response.
     */
    createClient?: HttpClientCreateClientLoggingOptions
  }>
}>

/**
 * Optional domain config slice for {@link AuthNamespace.HttpClient}.
 */
export type HttpClientDomainConfig = Readonly<{
  [AuthNamespace.HttpClient]?: HttpClientDomainConfigValue
}>

/**
 * Reusable authenticated Axios client handle with explicit lifecycle controls.
 */
export type AuthenticatedHttpClient = Readonly<{
  /**
   * Standard `AxiosInstance` with request and response auth interceptors attached.
   * Automatically attaches the formatted auth header, refreshes expiring tokens, and optionally retries once on 401.
   */
  http: AxiosInstance
  /**
   * Explicitly authenticates this client and updates its in-memory token state.
   * Pass `{}` to authenticate with the configured `authMethod` (coalesced across concurrent callers),
   * or pass a non-empty credentials object for runtime/interactive login.
   * Throws on authentication failure and clears any existing token state.
   * @param credentials - Runtime credentials object, or `{}` to use configured credentials.
   * @returns Normalized {@link AuthTokenState} after successful authentication.
   */
  authenticate: (
    credentials: HttpClientAuthCredentials
  ) => Promise<AuthTokenState>
  /**
   * Explicitly refreshes the active token using the configured refresh endpoint or custom refresh callback.
   * Concurrent calls are coalesced into a single in-flight refresh request.
   * Throws and clears token state if refresh fails (unless `fallbackToAuthenticateOnRefreshFailure` is enabled).
   * @returns Updated {@link AuthTokenState}.
   */
  refresh: () => Promise<AuthTokenState>
  /**
   * Ensures this client holds a valid, non-expiring token—authenticating or refreshing as needed—before returning state.
   * Throws if unauthenticated and auto-authentication is unavailable or fails.
   * @returns Valid {@link AuthTokenState}.
   */
  ensureAuthenticated: () => Promise<AuthTokenState>
  /**
   * Reads the current in-memory token state synchronously without performing network I/O.
   * @returns Current {@link AuthTokenState}, or `undefined` if not authenticated.
   */
  getState: () => AuthTokenState | undefined
  /**
   * Manually seeds or replaces in-memory token state (e.g. hydrating a restored browser session),
   * or clears state when `null` is passed. Reschedules or cancels any background refresh timer accordingly.
   * @param tokenState - Token state/response to store, or `null` to clear state.
   */
  setState: (tokenState: AuthTokenState | AuthTokenResponse | null) => void
  /**
   * Clears in-memory token state, resets in-flight auth/refresh handles, and cancels any scheduled background refresh timer.
   */
  logout: () => void
  /**
   * Performs full cleanup: marks the client disposed, clears token state and timers, and ejects Axios interceptors.
   * Always call this when discarding a client created via `createClient()`.
   */
  dispose: () => void
}>

/**
 * Services layer contract for {@link AuthNamespace.HttpClient}.
 */
export type HttpClientServices = Readonly<{
  /**
   * Creates an isolated {@link AuthenticatedHttpClient} configured for a target system,
   * with its own Axios instances (`http` and internal `authHttpClient`), token state,
   * single-flight refresh lock, and optional background refresh timer.
   *
   * Pass your composed {@link HttpClientConfig} (e.g. `context.config.systemA.auth`).
   * The caller owns the returned client handle and should call `client.dispose()` on shutdown
   * if background timers or interceptors need to be released.
   *
   * @param config - {@link HttpClientConfig} describing the target system and authentication strategy.
   * @returns A standalone {@link AuthenticatedHttpClient} instance.
   */
  createClient: LayerFunction<
    (config: HttpClientConfig) => AuthenticatedHttpClient
  >
}>

/**
 * Services layer shape for {@link AuthNamespace.HttpClient}.
 */
export type HttpClientServicesLayer = Readonly<{
  [AuthNamespace.HttpClient]: HttpClientServices
}>

/**
 * Options for building a Node mTLS `https.Agent` from in-memory PEM material.
 */
export type MtlsAgentOptions = Readonly<{
  cert: string | Uint8Array
  key: string | Uint8Array
  ca?: string | Uint8Array | readonly (string | Uint8Array)[]
  passphrase?: string
  rejectUnauthorized?: boolean
}>

/**
 * Options for building a Node mTLS `https.Agent` from PEM file paths.
 */
export type MtlsAgentFileOptions = Readonly<{
  certPath: string
  keyPath: string
  caPath?: string
  passphrase?: string
  rejectUnauthorized?: boolean
}>
