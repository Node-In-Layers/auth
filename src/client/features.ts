import {
  annotatedFunction,
  Config,
  CrossLayerProps,
  FeaturesContext,
  sanitizeLogging,
} from '@node-in-layers/core'
import { AuthNamespace } from '../types.js'
import {
  summarizeClientAuthResultForLog,
  summarizeClientAuthStateForLog,
  summarizeClientLoginResultForLog,
  summarizeClientRefreshResultForLog,
} from './libs.js'
import {
  ClientAuthState,
  ClientFeatures,
  ClientServicesLayer,
  ClientLoginSchema,
  ClientRefreshSchema,
  ClientLogoutSchema,
} from './types.js'

export const create = (
  context: FeaturesContext<Config, ClientServicesLayer>
): ClientFeatures => {
  const login = sanitizeLogging(
    annotatedFunction(ClientLoginSchema, (props, crossLayerProps) =>
      context.services[AuthNamespace.Client].login(props, crossLayerProps)
    ),
    {
      includeResponse: summarizeClientLoginResultForLog,
    }
  )

  const refresh = sanitizeLogging(
    annotatedFunction(ClientRefreshSchema, (props, crossLayerProps) =>
      context.services[AuthNamespace.Client].refresh(props, crossLayerProps)
    ),
    {
      includeResponse: summarizeClientRefreshResultForLog,
    }
  )

  const logout = annotatedFunction(ClientLogoutSchema, (_, crossLayerProps) =>
    context.services[AuthNamespace.Client].logout(crossLayerProps)
  )

  const getAuth = sanitizeLogging(
    async (crossLayerProps?: CrossLayerProps) =>
      context.services[AuthNamespace.Client].getAuth(crossLayerProps),
    {
      includeResponse: summarizeClientAuthResultForLog,
    }
  )

  const getState = sanitizeLogging(
    async (crossLayerProps?: CrossLayerProps) =>
      context.services[AuthNamespace.Client].getState(crossLayerProps),
    {
      includeResponse: summarizeClientAuthStateForLog,
    }
  )

  const setState = sanitizeLogging(
    async (
      authState: ClientAuthState | null,
      crossLayerProps?: CrossLayerProps
    ) => {
      await context.services[AuthNamespace.Client].setState(
        authState,
        crossLayerProps
      )
    },
    {
      includeArgs: summarizeClientAuthStateForLog,
    }
  )

  return {
    login,
    refresh,
    logout,
    getAuth,
    getState,
    setState,
  }
}
