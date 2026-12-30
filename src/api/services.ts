import { v4 as randomUUID } from 'uuid'
import get from 'lodash/get.js'
import axios from 'axios'
import type {
  ModelCrudsFunctions,
  ServicesContext,
  ModelCrudsFactoryOverride,
  CrossLayerProps,
} from '@node-in-layers/core'
import jwt from 'jsonwebtoken'
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose'
import { getModel, sanitizeLogging } from '@node-in-layers/core'
import { asyncMap } from 'modern-async'
import {
  DatastoreValueType,
  EqualitySymbol,
  OrmModelInstance,
  queryBuilder,
  JsonObj,
} from 'functional-models'
import {
  AuthConfig,
  AuthNamespace,
  type ApiAuthenticationConfig,
  type ApiConfig,
  type OidcUserLookupIdentifiers,
} from '../types.js'
import type {
  ApiKey,
  RefreshToken,
  User,
  UserAuthIdentity,
} from '../core/types.js'
import { parseCustomUserModelReference } from './libs.js'
import {
  buildTokenExchangeFormEntries,
  buildTokenExchangeRequestHeaders,
  encodeTokenExchangeFormAsUrlSearchParams,
  getUserFromPayload,
  getOidcJwksUris,
  getOAuthPassthroughConfig,
  getParseOidcPayloadIdentifiers,
  mergeTokenExchangeExtraParams,
  parseTokenExchangeResponseData,
  requireEnabledTokenExchange,
  requirePasswordHashSecretKey,
  requireTokenExchangeClientCredentials,
  resolveTokenExchangeAudienceResourceScope,
  resolveTokenExchangeSubjectToken,
  resolveTokenExchangeTarget,
  resolveTokenExchangeTokenEndpoint,
  verifyPasswordHash,
  resolveSharedSecretService,
  summarizeJwksPayloadForLog,
  summarizeJwtForLog,
  summarizeLoginFeatureArgsForLog,
  summarizeRefreshResultForLog,
  summarizeRefreshTokenResultForLog,
  summarizeTokenExchangeRequestForLog,
  summarizeTokenExchangeResultForLog,
  summarizeUserForLog,
  type _JwtPayload,
  getHeaders,
} from './internal-libs.js'
import type { ApiServices, LoginApproach } from './types.js'

const DEFAULT_REFRESH_TOKEN_TTL_DAYS = 30
const HOURS_PER_DAY = 24
const MINUTES_PER_HOUR = 60
const SECONDS_PER_MINUTE = 60
const MS_PER_SECOND = 1000
const DEFAULT_REFRESH_TOKEN_EXPIRES_IN_MINUTES = 600
const DEFAULT_REFRESH_TOKEN_CLEANUP_BATCH_SIZE = 500
const DEFAULT_REFRESH_TOKEN_CLEANUP_MAX_QUERIES = 20

type _LoginRequest = Readonly<{
  oidcAuth?: Readonly<{ token?: string }>
  apiKeyAuth?: Readonly<Record<string, string | undefined> & { key?: string }>
  basicAuth?: Readonly<{
    identifier?: string
    username?: string
    email?: string
    password?: string
  }>
  sharedSecretAuth?: Readonly<{
    secret?: string
    serviceName?: string
  }>
}>

const _isJwtPayload = (payload: unknown): payload is JWTPayload =>
  Boolean(payload) && typeof payload === 'object'

const _nowMillis = (): number => Date.now()

const _isExpired = (expiresAt?: string): boolean => {
  if (!expiresAt) {
    return false
  }
  return new Date(expiresAt).getTime() <= _nowMillis()
}

const _normalizeIdentifier = (value?: string): string | undefined => {
  if (!value) {
    return undefined
  }
  const normalized = value.trim().toLowerCase()
  return normalized.length ? normalized : undefined
}

const _normalizeOpaqueIdentifier = (value?: string): string | undefined => {
  if (!value) {
    return undefined
  }
  const normalized = value.trim()
  return normalized.length ? normalized : undefined
}

const verifyWithSecret = async (
  token: string,
  authentication: ApiAuthenticationConfig
): Promise<_JwtPayload> => {
  const jwtSecret = authentication.jwtSecret
  /* c8 ignore next 3 -- defensive guard: callers verify jwtSecret is set before calling */
  if (!jwtSecret) {
    throw new Error('jwtSecret is required when verifying with secret')
  }
  const verified = jwt.verify(token, jwtSecret, {
    issuer: authentication.jwtIssuer,
    audience: authentication.jwtAudience,
    algorithms: authentication.jwtAlgorithms as jwt.Algorithm[] | undefined,
  }) as _JwtPayload
  return verified
}

const verifyWithJwks = async (
  token: string,
  authentication: ApiAuthenticationConfig
): Promise<_JwtPayload> => {
  const jwksUris = getOidcJwksUris(authentication)
  if (!jwksUris.length) {
    throw new Error('jwksUris is required when validating jwt via jwks')
  }
  const options = {
    issuer: authentication.jwtIssuer,
    audience: authentication.jwtAudience,
  }
  const jwkSets = jwksUris.map(uri => createRemoteJWKSet(new URL(uri)))
  const failed = new Error('could not validate token with configured jwksUris')
  return jwkSets
    .reduce(
      (accP, jwkSet) =>
        accP.catch(() =>
          jwtVerify(token, jwkSet, options).then(
            result => result.payload as _JwtPayload
          )
        ),
      Promise.reject<_JwtPayload>(failed)
    )
    .catch(() => {
      throw failed
    })
}

const verifyTokenPayload = async (
  token: string,
  authentication: ApiAuthenticationConfig
): Promise<_JwtPayload> => {
  /* c8 ignore next 3 -- defensive guard: validateJwt already handles jwtSecret before calling */
  if (authentication.jwtSecret) {
    return verifyWithSecret(token, authentication)
  }
  return verifyWithJwks(token, authentication)
}

const getRefreshTokenSettings = (authentication: ApiAuthenticationConfig) => {
  const config = authentication.refreshTokens
  const ttlDays =
    config?.ttlDays && config.ttlDays > 0
      ? config.ttlDays
      : DEFAULT_REFRESH_TOKEN_TTL_DAYS
  const expiresInMinutes =
    config?.expiresInMinutes && config.expiresInMinutes > 0
      ? config.expiresInMinutes
      : DEFAULT_REFRESH_TOKEN_EXPIRES_IN_MINUTES
  const cleanupBatchSize =
    config?.cleanupBatchSize && config.cleanupBatchSize > 0
      ? config.cleanupBatchSize
      : DEFAULT_REFRESH_TOKEN_CLEANUP_BATCH_SIZE
  const cleanupMaxQueries =
    config?.cleanupMaxQueries && config.cleanupMaxQueries > 0
      ? config.cleanupMaxQueries
      : DEFAULT_REFRESH_TOKEN_CLEANUP_MAX_QUERIES
  return {
    ttlDays,
    expiresInMinutes,
    cleanupBatchSize,
    cleanupMaxQueries,
  }
}

export const create = (context: ServicesContext<AuthConfig>): ApiServices => {
  const apiConfig = context.config[AuthNamespace.Api] as ApiConfig | undefined
  const coreConfig = context.config[AuthNamespace.Core]
  if (!apiConfig?.authentication) {
    throw new Error(
      `${AuthNamespace.Api}.authentication configuration not found`
    )
  }
  if (!coreConfig) {
    throw new Error(`${AuthNamespace.Core} configuration not found`)
  }
  const authConfig = apiConfig.authentication

  const UserAuthIdentities = getModel<UserAuthIdentity>(
    context,
    AuthNamespace.Core,
    'UserAuthIdentities'
  )
  const ApiKeys = getModel<ApiKey>(context, AuthNamespace.Core, 'ApiKeys')
  const RefreshTokens = getModel<RefreshToken>(
    context,
    AuthNamespace.Core,
    'RefreshTokens'
  )
  const apiKeyPrimaryKeyName = ApiKeys.getModelDefinition().primaryKeyName
  const refreshTokenPrimaryKeyName =
    RefreshTokens.getModelDefinition().primaryKeyName
  const passwordHashSecretKey = coreConfig.allowPasswordAuthentication
    ? requirePasswordHashSecretKey(authConfig)
    : undefined

  const getUserCruds = <
    TUser extends User = User,
  >(): ModelCrudsFunctions<TUser> => {
    const customUserModel = context.config[AuthNamespace.Core]?.userModel
    if (customUserModel) {
      const { domain, modelName } =
        parseCustomUserModelReference(customUserModel)
      const domainObj = context.services.getServices(domain)
      if (!domainObj) {
        throw new Error(`Domain "${domain}" not found`)
      }
      const domainCruds = (domainObj as any).cruds
      if (!domainCruds) {
        throw new Error(`Domain "${domain}" does not expose cruds`)
      }
      const modelCruds = domainCruds[modelName]
      if (!modelCruds) {
        throw new Error(`Model "${modelName}" not found in domain "${domain}"`)
      }
      return modelCruds as ModelCrudsFunctions<TUser>
    }
    const authCoreCruds = context.services.getServices(
      AuthNamespace.Core
    )?.cruds
    if (!authCoreCruds?.Users) {
      throw new Error(`Default auth core Users cruds not found`)
    }
    return authCoreCruds.Users as ModelCrudsFunctions<TUser>
  }

  const _toUser = async (
    instance: OrmModelInstance<User> | undefined
  ): Promise<User | undefined> => {
    if (!instance) {
      return undefined
    }
    const enabled = await instance.get.enabled()
    if (!enabled) {
      return undefined
    }
    return instance.toObj<User>()
  }

  const _retrieveUserById = async (
    id: string | number
  ): Promise<User | undefined> => {
    const Users = getUserCruds<User>()
    const instance = await Users.retrieve(id)
    return _toUser(instance)
  }

  const _searchUserByBasicIdentifier = async (
    identifier: string
  ): Promise<User | undefined> => {
    const Users = getUserCruds<User>()
    const configured = authConfig.basicAuthIdentifiers
    const keys: ReadonlyArray<'email' | 'username'> =
      configured && configured.length ? configured : ['email', 'username']
    /* c8 ignore next 3 -- defensive guard: keys falls back to non-empty default array */
    if (!keys.length) {
      return undefined
    }
    const query = keys
      .slice(1)
      .reduce(
        (acc, key) => acc.or().property(key, identifier),
        queryBuilder().property(keys[0], identifier)
      )
    const result = await Users.search(query.take(1).compile())
    return _toUser(result.instances[0])
  }

  const _resolveOrCreateServiceUser = async (
    serviceName: string,
    definition: Readonly<{ user?: Partial<User> }>
  ): Promise<User | undefined> => {
    const Users = getUserCruds<User>()
    const username = definition.user?.username || `service:${serviceName}`
    const existing = await Users.search(
      queryBuilder().property('username', username).take(1).compile()
    )
    const existingUser = await _toUser(existing.instances[0])
    if (existingUser) {
      return existingUser
    }
    if (authConfig.sharedSecret?.autoProvision === false) {
      return undefined
    }
    const user = await Users.create<'id'>({
      ...definition.user,
      email: definition.user?.email || `${serviceName}@service.local`,
      username,
      firstName: definition.user?.firstName || 'Service',
      lastName: definition.user?.lastName || serviceName,
      enabled: definition.user?.enabled ?? true,
      npeOrganization: definition.user?.npeOrganization ?? true,
    })
    return user.toObj<User>()
  }

  const _parseOidcIdentifiers = (
    payload: _JwtPayload
  ): OidcUserLookupIdentifiers => {
    const parseIdentifiers = getParseOidcPayloadIdentifiers(authConfig)
    const parsed = parseIdentifiers
      ? parseIdentifiers(payload as unknown as JsonObj)
      : {
          sub: typeof payload.sub === 'string' ? payload.sub : undefined,
          iss: typeof payload.iss === 'string' ? payload.iss : undefined,
        }
    return {
      sub: _normalizeOpaqueIdentifier(parsed.sub),
      iss: _normalizeIdentifier(parsed.iss),
    }
  }

  const _claimString = (
    payload: _JwtPayload,
    claimName: string | undefined,
    fallback: string
  ): string => {
    const v = claimName ? get(payload as object, claimName) : undefined
    if (typeof v === 'string' && v.trim()) {
      return v.trim()
    }
    return fallback
  }

  const _provisionUserFromOidcPayload = async (
    payload: _JwtPayload,
    identifiers: OidcUserLookupIdentifiers
  ): Promise<User> => {
    const bySub = identifiers.sub
    const byIss = identifiers.iss
    if (!bySub || !byIss) {
      throw new Error('OAuth passthrough autoProvision requires sub and iss')
    }
    const map = getOAuthPassthroughConfig(authConfig)?.claimMapping ?? {}
    const email = _normalizeIdentifier(
      _claimString(
        payload,
        map.email ?? 'email',
        `${bySub}@oauth-passthrough.local`
      )
    )
    /* c8 ignore next 3 -- defensive guard: _claimString always returns non-empty fallback when bySub is present */
    if (!email) {
      throw new Error('OAuth passthrough could not resolve email')
    }
    const firstName = _claimString(
      payload,
      map.firstName ?? 'given_name',
      'User'
    )
    const lastName = _claimString(
      payload,
      map.lastName ?? 'family_name',
      'Passthrough'
    )
    const usernameRaw = map.username
      ? get(payload as object, map.username)
      : get(payload as object, 'preferred_username')
    const username =
      typeof usernameRaw === 'string' && usernameRaw.trim()
        ? _normalizeIdentifier(usernameRaw.trim())
        : undefined
    const Users = getUserCruds<User>()
    const userInstance = await Users.create<'id'>({
      email,
      username,
      firstName,
      lastName,
      enabled: true,
    })
    const user = await userInstance.toObj<User>()
    await UserAuthIdentities.create<'id'>({
      userId: user.id,
      iss: byIss,
      sub: bySub,
      email,
      username: username ?? undefined,
    }).save()
    return user
  }

  const _resolveEnabledUserFromIdentifiers = async (
    identifiers: OidcUserLookupIdentifiers
  ): Promise<User | undefined> => {
    const bySub = identifiers.sub
    const byIss = identifiers.iss
    if (!byIss || !bySub) {
      return undefined
    }
    const query = queryBuilder()
      .property('sub', bySub)
      .and()
      .property('iss', byIss)
    const result = await UserAuthIdentities.search<UserAuthIdentity>(
      query.take(1).compile()
    )
    const instance = result.instances[0]
    if (!instance) {
      return undefined
    }
    const identity = await instance.toObj<UserAuthIdentity>()
    return _retrieveUserById(identity.userId)
  }

  const _findApiKeyByKey = async (key: string): Promise<ApiKey | undefined> => {
    if (apiKeyPrimaryKeyName === 'key') {
      const instance = await ApiKeys.retrieve(key)
      if (!instance) {
        return undefined
      }
      return instance.toObj<ApiKey>()
    }
    const result = await ApiKeys.search<ApiKey>(
      queryBuilder().property('key', key).take(1).compile()
    )
    const first = result.instances[0]
    if (!first) {
      return undefined
    }
    return first.toObj<ApiKey>()
  }

  const _findRefreshTokenByToken = async (
    token: string
  ): Promise<RefreshToken | undefined> => {
    if (refreshTokenPrimaryKeyName === 'token') {
      const instance = await RefreshTokens.retrieve(token)
      if (!instance) {
        return undefined
      }
      return instance.toObj<RefreshToken>()
    }
    const result = await RefreshTokens.search<RefreshToken>(
      queryBuilder().property('token', token).take(1).compile()
    )
    const first = result.instances[0]
    if (!first) {
      return undefined
    }
    return first.toObj<RefreshToken>()
  }

  const buildJwt: ApiServices['buildJwt'] = (user: User) => {
    const jwtSecret = authConfig.jwtSecret
    if (!jwtSecret) {
      throw new Error('auth api jwtSecret is required to build jwt')
    }
    if (!authConfig.jwtIssuer) {
      throw new Error('auth api jwtIssuer is required to build jwt')
    }
    if (!authConfig.jwtAudience) {
      throw new Error('auth api jwtAudience is required to build jwt')
    }
    if (!authConfig.jwtExpiresInSeconds) {
      throw new Error('auth api jwtExpiresInSeconds is required to build jwt')
    }
    const token = jwt.sign({ user }, jwtSecret, {
      issuer: authConfig.jwtIssuer,
      audience: authConfig.jwtAudience,
      expiresIn: authConfig.jwtExpiresInSeconds,
      algorithm:
        (authConfig.jwtAlgorithms?.[0] as jwt.Algorithm | undefined) ?? 'HS256',
    })
    return { token }
  }

  const buildRefreshToken: ApiServices['buildRefreshToken'] = async (
    user: User
  ) => {
    const token = randomUUID()
    const refreshTokenSettings = getRefreshTokenSettings(authConfig)
    const ttlSeconds =
      refreshTokenSettings.ttlDays *
      HOURS_PER_DAY *
      MINUTES_PER_HOUR *
      SECONDS_PER_MINUTE
    const expiresInMillis =
      refreshTokenSettings.expiresInMinutes * MINUTES_PER_HOUR * MS_PER_SECOND
    const expiresAt = new Date(_nowMillis() + expiresInMillis).toISOString()
    await RefreshTokens.create({
      token,
      userId: user.id,
      expiresAt,
      ttlSeconds,
    }).save()
    return { token, expiresAt, ttlSeconds }
  }

  const cleanupRefreshTokens: ApiServices['cleanupRefreshTokens'] =
    async () => {
      const refreshTokenSettings = getRefreshTokenSettings(authConfig)
      const cleanUpBefore = new Date(
        _nowMillis() -
          refreshTokenSettings.ttlDays *
            HOURS_PER_DAY *
            MINUTES_PER_HOUR *
            SECONDS_PER_MINUTE *
            MS_PER_SECOND
      ).toISOString()
      const querySlots = Array.from(
        { length: refreshTokenSettings.cleanupMaxQueries },
        (_v, idx) => idx
      )
      const deletedCounts = await asyncMap(
        querySlots,
        async () => {
          const result = await RefreshTokens.search(
            queryBuilder()
              .property('expiresAt', cleanUpBefore, {
                type: DatastoreValueType.date,
                equalitySymbol: EqualitySymbol.lte,
              })
              .take(refreshTokenSettings.cleanupBatchSize)
              .compile()
          )
          const primaryKeys = result.instances.map(instance =>
            instance.getPrimaryKey()
          )
          if (!primaryKeys.length) {
            return 0
          }
          await RefreshTokens.bulkDelete(primaryKeys)
          return primaryKeys.length
        },
        1
      )
      const deletedCount = deletedCounts.reduce((acc, count) => acc + count, 0)
      return { deletedCount }
    }

  const refreshToken: ApiServices['refreshToken'] = async (token: string) => {
    const existing = await _findRefreshTokenByToken(token)
    if (!existing) {
      throw new Error('refresh token not found')
    }
    if (_isExpired(existing.expiresAt)) {
      throw new Error('refresh token expired')
    }
    const user = await _retrieveUserById(existing.userId)
    if (!user) {
      throw new Error('user not found for refresh token')
    }
    await RefreshTokens.bulkDelete([existing.id ?? existing.token])
    const nextRefreshToken = await buildRefreshToken(user)
    const nextJwt = buildJwt(user)
    return {
      user,
      token: nextJwt.token,
      refreshToken: nextRefreshToken.token,
    }
  }

  const validateJwt: ApiServices['validateJwt'] = async (token: string) => {
    if (authConfig.jwtSecret) {
      const payload = await verifyWithSecret(token, authConfig)
      return getUserFromPayload(payload)
    }
    const payload = await verifyTokenPayload(token, authConfig)
    return getUserFromPayload(payload)
  }

  const verifyJwtWithJwks: ApiServices['verifyJwtWithJwks'] = async (
    token: string
  ) => {
    const payload = await verifyWithJwks(token, authConfig)
    return payload as unknown as JsonObj
  }

  const getOidcUserLookupIdentifiers: ApiServices['getOidcUserLookupIdentifiers'] =
    (payload: JsonObj) =>
      _parseOidcIdentifiers(payload as unknown as _JwtPayload)

  const findUserByOidcIdentifiers: ApiServices['findUserByOidcIdentifiers'] =
    _resolveEnabledUserFromIdentifiers

  const provisionOidcPassthroughUser: ApiServices['provisionOidcPassthroughUser'] =
    (payload, identifiers) =>
      _provisionUserFromOidcPayload(
        payload as unknown as _JwtPayload,
        identifiers
      )

  const apiKeyAuthLogin: LoginApproach = async ({ request }) => {
    const apiKeyRequest = (request as _LoginRequest).apiKeyAuth
    const key = apiKeyRequest?.key
    if (!key) {
      return undefined
    }
    const apiKey = await _findApiKeyByKey(key)
    if (!apiKey || _isExpired(apiKey.expiresAt)) {
      return undefined
    }
    return _retrieveUserById(apiKey.userId)
  }

  const basicAuthLogin: LoginApproach = async ({ request }) => {
    const basicAuth = (request as _LoginRequest).basicAuth
    const identifier = _normalizeIdentifier(
      basicAuth?.identifier ?? basicAuth?.email ?? basicAuth?.username
    )
    const password = basicAuth?.password
    if (!coreConfig.allowPasswordAuthentication || !identifier || !password) {
      return undefined
    }
    const user = await _searchUserByBasicIdentifier(identifier)
    if (!user || !passwordHashSecretKey) {
      return undefined
    }
    const matches = await verifyPasswordHash(
      password,
      user.passwordHash,
      passwordHashSecretKey
    )
    if (!matches) {
      return undefined
    }
    return user
  }

  const oidcAuthLogin: LoginApproach = async (props, CrossLayerProps) => {
    const log = context.log.getInnerLogger('oidcAuthLogin', CrossLayerProps)

    const token = (props?.request as _LoginRequest)?.oidcAuth?.token
    if (!token) {
      log.warn('No token provided')
      return undefined
    }
    return Promise.resolve()
      .then(async () => {
        const payload = await verifyWithJwks(token, authConfig)
        /* c8 ignore next 6 -- defensive guard: jose jwtVerify always resolves with an object payload */
        if (!_isJwtPayload(payload)) {
          log.warn('Invalid JWT payload', {
            payload: summarizeJwksPayloadForLog(payload),
          })
          return undefined
        }
        log.trace('Valid JWT payload', {
          payload: summarizeJwksPayloadForLog(payload),
        })
        const identifiers = _parseOidcIdentifiers(payload)
        log.trace('Parsed OIDC identifiers', { identifiers })
        const user = await _resolveEnabledUserFromIdentifiers(identifiers)
        log.trace('Resolved enabled user', {
          user: summarizeUserForLog(user),
        })
        return user
      })
      .catch(e => {
        log.warn('Exception thrown while logging in with oidc', e)
        return undefined
      })
  }

  const sharedSecretAuthLogin: LoginApproach = async ({ request }) => {
    const sharedSecretAuth = (request as _LoginRequest).sharedSecretAuth
    const secret = sharedSecretAuth?.secret
    if (!secret) {
      return undefined
    }
    const resolved = resolveSharedSecretService(
      secret,
      sharedSecretAuth?.serviceName,
      authConfig.sharedSecret
    )
    if (!resolved) {
      return undefined
    }
    return _resolveOrCreateServiceUser(
      resolved.serviceName,
      resolved.definition
    )
  }

  const getPassthroughHttpClient: ApiServices['getPassthroughHttpClient'] = (
    crossLayerProps: CrossLayerProps
  ) => {
    const headers = getHeaders(crossLayerProps)
    return axios.create({
      insecureHTTPParser: true,
      headers,
    })
  }

  const exchangeAccessToken: ApiServices['exchangeAccessToken'] = async (
    props,
    crossLayerProps
  ) => {
    const log = context.log.getInnerLogger(
      'exchangeAccessToken',
      crossLayerProps
    )

    const tokenExchange = requireEnabledTokenExchange(authConfig)
    const targetName = props?.target
    const { target } = resolveTokenExchangeTarget(tokenExchange, targetName)
    const tokenEndpoint = resolveTokenExchangeTokenEndpoint(
      props,
      target,
      tokenExchange,
      authConfig.oauth
    )
    const requestHeaders = getHeaders(crossLayerProps)
    const subjectToken = resolveTokenExchangeSubjectToken(
      props,
      requestHeaders.Authorization
    )
    const { audience, resource, scope } =
      resolveTokenExchangeAudienceResourceScope(props, target, tokenExchange)
    const extraParams = mergeTokenExchangeExtraParams(
      tokenExchange,
      target,
      props
    )
    const { clientId, clientSecret, clientAuth } =
      requireTokenExchangeClientCredentials(tokenExchange, authConfig.oauth)
    const formEntries = buildTokenExchangeFormEntries({
      subjectToken,
      audience,
      resource,
      scope,
      extraParams,
      clientAuth,
      clientId,
      clientSecret,
    })
    const headers = buildTokenExchangeRequestHeaders(
      clientAuth,
      clientId,
      clientSecret
    )
    const form = encodeTokenExchangeFormAsUrlSearchParams(formEntries)

    log.debug('Exchanging access token', {
      target: targetName,
      tokenEndpoint,
      hasAudience: Boolean(audience),
      hasResource: Boolean(resource),
      hasScope: Boolean(scope),
    })

    const response = await axios.post(tokenEndpoint, form, {
      headers,
      timeout: 60_000,
    })
    return parseTokenExchangeResponseData(response?.data)
  }

  const getOnBehalfOfHttpClient: ApiServices['getOnBehalfOfHttpClient'] =
    async (props, crossLayerProps) => {
      const exchanged = await exchangeAccessToken(props, crossLayerProps)
      return axios.create({
        insecureHTTPParser: true,
        headers: {
          Authorization: `Bearer ${exchanged.accessToken}`,
        },
      })
    }

  return {
    getPassthroughHttpClient: sanitizeLogging(getPassthroughHttpClient),
    exchangeAccessToken: sanitizeLogging(exchangeAccessToken, {
      includeArgs: summarizeTokenExchangeRequestForLog,
      includeResponse: summarizeTokenExchangeResultForLog,
    }),
    getOnBehalfOfHttpClient: sanitizeLogging(getOnBehalfOfHttpClient, {
      includeArgs: summarizeTokenExchangeRequestForLog,
    }),
    buildJwt: sanitizeLogging(buildJwt, {
      includeArgs: summarizeUserForLog,
      includeResponse: summarizeJwtForLog,
    }),
    buildRefreshToken: sanitizeLogging(buildRefreshToken, {
      includeArgs: summarizeUserForLog,
      includeResponse: summarizeRefreshTokenResultForLog,
    }),
    cleanupRefreshTokens,
    refreshToken: sanitizeLogging(refreshToken, {
      includeResponse: summarizeRefreshResultForLog,
    }),
    validateJwt: sanitizeLogging(validateJwt, {
      includeResponse: summarizeUserForLog,
    }),
    verifyJwtWithJwks: sanitizeLogging(verifyJwtWithJwks, {
      includeResponse: summarizeJwksPayloadForLog,
    }),
    getOidcUserLookupIdentifiers: sanitizeLogging(
      getOidcUserLookupIdentifiers,
      {
        includeArgs: summarizeJwksPayloadForLog,
        omitResponse: false,
      }
    ),
    findUserByOidcIdentifiers: sanitizeLogging(findUserByOidcIdentifiers, {
      omitArgs: false,
      includeResponse: summarizeUserForLog,
    }),
    provisionOidcPassthroughUser: sanitizeLogging(
      provisionOidcPassthroughUser,
      {
        includeArgs: (_payload, identifiers) => ({ identifiers }),
        includeResponse: summarizeUserForLog,
      }
    ),
    apiKeyAuthLogin: sanitizeLogging(apiKeyAuthLogin, {
      includeArgs: summarizeLoginFeatureArgsForLog,
      includeResponse: summarizeUserForLog,
    }),
    oidcAuthLogin: sanitizeLogging(oidcAuthLogin, {
      includeArgs: summarizeLoginFeatureArgsForLog,
      includeResponse: summarizeUserForLog,
    }),
    basicAuthLogin: sanitizeLogging(basicAuthLogin, {
      includeArgs: summarizeLoginFeatureArgsForLog,
      includeResponse: summarizeUserForLog,
    }),
    sharedSecretAuthLogin: sanitizeLogging(sharedSecretAuthLogin, {
      includeArgs: summarizeLoginFeatureArgsForLog,
      includeResponse: summarizeUserForLog,
    }),
    getUserCruds,
  }
}

export const authModelCrudsOverrides = (): ModelCrudsFactoryOverride[] => {
  return []
}
