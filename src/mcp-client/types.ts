import type {
  Client,
  CreateClientConfig,
} from '@node-in-layers/mcp-client/client/types.js'
import { AuthClientConfig, AuthConfig, AuthNamespace } from '../types.js'
import { ClientFeatures } from '../client/types.js'

/**
 * Alias for `@node-in-layers/mcp-client`'s `CreateClientConfig`.
 */
export type MCPConfig = CreateClientConfig

/**
 * Client-auth slice accepted by `@node-in-layers/auth/mcp-client`, where
 * `baseUrl` is optional because it defaults to
 * `config[McpClientNamespace.client].mcp.connection.url` when using an HTTP
 * MCP connection.
 */
export type AuthMcpClientAuthConfig = Readonly<
  Omit<AuthClientConfig, 'baseUrl'> & {
    baseUrl?: string
  }
>

/**
 * Input configuration for `@node-in-layers/auth/mcp-client`'s `createClient`.
 */
export type AuthMcpClientConfig = MCPConfig &
  Partial<Omit<AuthConfig, AuthNamespace.Client>> &
  Readonly<{
    [AuthNamespace.Client]?: AuthMcpClientAuthConfig
  }>

/**
 * Returned MCP client composed with top-level `@node-in-layers/auth/client`
 * features (`login`, `refresh`, `getAuth`, `getState`, `setState`, `logout`).
 */
export type AuthClient<T extends Record<string, any>> = Client<T> &
  ClientFeatures

/**
 * Entries interface for `@node-in-layers/auth/mcp-client`.
 */
export type AuthMcpClientEntries = Readonly<{
  createClient: <T extends Record<string, any>>(
    config: AuthMcpClientConfig
  ) => Promise<AuthClient<T>>
}>
