import type { AxiosInstance } from 'axios'
import {
  LayerFunction,
  NilAnnotatedFunction,
  annotationFunctionProps,
} from '@node-in-layers/core'
import { JsonObj } from 'functional-models'
import { z } from 'zod'
import { DefaultLoginRequestSchema, User, UserSchema } from '../core/types.js'
import { AuthClientConfig, AuthNamespace } from '../types.js'

export type ClientAuthResult = Readonly<{
  key: string
  header?: string
  formatter?: (key: string) => string
}>

export type ClientAuthState = Readonly<{
  token: string
  refreshToken?: string
  user?: User
  loginApproach?: string
  tokenExpiresAtMs?: number
  header?: string
  formatter?: (key: string) => string
}>

export type ClientLoginRequest = z.infer<typeof DefaultLoginRequestSchema>
export type ClientLoginProps =
  | ClientLoginRequest
  | Readonly<Record<string, never>>

export type ClientRefreshRequest = Readonly<{
  refreshToken?: string
}>

export type ClientRefreshProps = ClientRefreshRequest

export type ClientLoginResult = Readonly<{
  user: User
  token: string
  refreshToken?: string
  loginApproach: string
}>

export const ClientLoginResultSchema = z.object({
  user: UserSchema,
  token: z.string(),
  refreshToken: z.string().optional(),
  loginApproach: z.string(),
})

export type ClientRefreshResult = Readonly<{
  user: User
  token: string
  refreshToken: string
}>

export const ClientLoginPropsSchema = z.union([
  DefaultLoginRequestSchema,
  z.object({}).strict(),
]) as z.ZodType<ClientLoginProps>

export const ClientRefreshPropsSchema = z.object({
  refreshToken: z.string().optional(),
})

export const ClientRefreshResultSchema = z.object({
  user: UserSchema,
  token: z.string(),
  refreshToken: z.string(),
})

export type ClientLogoutResult = Readonly<{
  loggedOut: true
}>

export const ClientLogoutResultSchema = z.object({
  loggedOut: z.literal(true),
})

export const ClientLoginSchema = annotationFunctionProps<
  ClientLoginProps,
  ClientLoginResult
>({
  functionName: 'login',
  domain: AuthNamespace.Core,
  args: ClientLoginPropsSchema,
  returns: ClientLoginResultSchema,
})

export const ClientRefreshSchema = annotationFunctionProps<
  ClientRefreshProps,
  ClientRefreshResult
>({
  functionName: 'refresh',
  domain: AuthNamespace.Core,
  args: ClientRefreshPropsSchema,
  returns: ClientRefreshResultSchema,
})

export const ClientLogoutSchema = annotationFunctionProps<
  JsonObj,
  ClientLogoutResult
>({
  functionName: 'logout',
  domain: AuthNamespace.Core,
  args: z.record(z.string(), z.any()),
  returns: ClientLogoutResultSchema,
})

/**
 * Standalone NIL auth client handle returned by `services.createClient(clientConfig)`.
 * Useful when connecting to a separate NIL backend without modifying the default configured client.
 */
export type AuthClientHandle = Readonly<{
  /** Underlying authenticated AxiosInstance managed by `@node-in-layers/auth/http-client`. */
  http: AxiosInstance
  /** Authenticates against the NIL backend (pass `{}` to use configured credentials). */
  login: (props: ClientLoginProps) => Promise<ClientLoginResult>
  /** Refreshes the active NIL token (optionally passing an explicit `refreshToken`). */
  refresh: (props: ClientRefreshProps) => Promise<ClientRefreshResult>
  /** Resolves current auth credentials for transport adapters, auto-logging in or refreshing as needed. */
  getAuth: () => Promise<ClientAuthResult | undefined>
  /** Reads current in-memory NIL auth state. */
  getState: () => Promise<ClientAuthState | undefined>
  /** Seeds or clears (`null`) in-memory NIL auth state. */
  setState: (state: ClientAuthState | null) => Promise<void>
  /** Clears auth state and cancels any background timers. */
  logout: () => Promise<ClientLogoutResult>
  /** Disposes timers and Axios interceptors for this isolated client handle. */
  dispose: () => void
}>

export type ClientServices = Readonly<{
  /** Creates an isolated NIL auth client handle for a separate connection using the provided config. */
  createClient: LayerFunction<
    (clientConfig: AuthClientConfig) => AuthClientHandle
  >
  /** Authenticates the default configured client (pass `{}` to use configured credentials). */
  login: LayerFunction<(props: ClientLoginProps) => Promise<ClientLoginResult>>
  /** Refreshes the token on the default configured client. */
  refresh: LayerFunction<
    (props: ClientRefreshProps) => Promise<ClientRefreshResult>
  >
  /** Resolves auth header details for transport adapters on the default configured client. */
  getAuth: LayerFunction<() => Promise<ClientAuthResult | undefined>>
  /** Reads current in-memory auth state on the default configured client. */
  getState: LayerFunction<() => Promise<ClientAuthState | undefined>>
  /** Manually seeds or clears (`null`) auth state on the default configured client. */
  setState: LayerFunction<(state: ClientAuthState | null) => Promise<void>>
  /** Clears auth state on the default configured client. */
  logout: LayerFunction<() => Promise<ClientLogoutResult>>
}>

export type ClientServicesLayer = Readonly<{
  [AuthNamespace.Client]: ClientServices
}>

export type ClientFeatures = Readonly<{
  login: NilAnnotatedFunction<ClientLoginProps, ClientLoginResult>
  refresh: NilAnnotatedFunction<ClientRefreshProps, ClientRefreshResult>
  logout: NilAnnotatedFunction<JsonObj, ClientLogoutResult>
  getAuth: LayerFunction<() => Promise<ClientAuthResult | undefined>>
  getState: LayerFunction<() => Promise<ClientAuthState | undefined>>
  setState: LayerFunction<(state: ClientAuthState | null) => Promise<void>>
}>

export type ClientFeaturesLayer = Readonly<{
  [AuthNamespace.Client]: ClientFeatures
}>
