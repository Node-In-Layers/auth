import type {
  Client,
  CreateClientConfig,
} from '@node-in-layers/rest-client/client/types.js'
import { AuthClientConfig, AuthConfig, AuthNamespace } from '../types.js'
import { ClientFeatures } from '../client/types.js'

/**
 * Alias for `@node-in-layers/rest-client`'s `CreateClientConfig`.
 */
export type RestConfig = CreateClientConfig

/**
 * Client-auth slice accepted by `@node-in-layers/auth/rest-client`, where
 * `baseUrl` is optional because it defaults to
 * `config[RestClientNamespace.Client].baseUrl`.
 */
export type AuthRestClientAuthConfig = Readonly<
  Omit<AuthClientConfig, 'baseUrl'> & {
    baseUrl?: string
  }
>

/**
 * Input configuration for `@node-in-layers/auth/rest-client`'s `createClient`.
 */
export type AuthRestClientConfig = RestConfig &
  Partial<Omit<AuthConfig, AuthNamespace.Client>> &
  Readonly<{
    [AuthNamespace.Client]?: AuthRestClientAuthConfig
  }>

/**
 * Returned REST client composed with top-level `@node-in-layers/auth/client`
 * features (`login`, `refresh`, `getAuth`, `getState`, `setState`, `logout`).
 */
export type AuthRestClient<T extends Record<string, any>> = Client<T> &
  ClientFeatures

/**
 * Entries interface for `@node-in-layers/auth/rest-client`.
 */
export type AuthRestClientEntries = Readonly<{
  createClient: <T extends Record<string, any>>(
    config: AuthRestClientConfig
  ) => Promise<AuthRestClient<T>>
}>
