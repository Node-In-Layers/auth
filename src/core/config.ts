import type { PropertyConfig } from 'functional-models'
import { z } from 'zod'
import {
  AuthNamespace,
  PolicyAction,
  type AuthCoreConfigValue,
  type Policy,
} from '../types.js'

const primaryKeySchema = z.union([z.string(), z.number()])

const policySchema: z.ZodType<Policy> = z.object({
  id: primaryKeySchema,
  name: z.string(),
  description: z.string().optional(),
  organizationId: primaryKeySchema.optional(),
  action: z.enum(PolicyAction),
  resources: z.array(z.string()),
  userIds: z.array(primaryKeySchema).optional(),
  attributes: z.array(z.record(z.string(), z.string())).optional(),
  createdAt: z.string().optional(),
  updatedAt: z.string().optional(),
})

const propertyConfigSchema = z
  .object({
    typeOverride: z.string().optional(),
    defaultValue: z.looseObject({}).optional(),
    isDenormalized: z.boolean().optional(),
    value: z.looseObject({}).optional(),
    choices: z
      .array(z.union([z.string(), z.number(), z.boolean(), z.null()]))
      .optional(),
    lazyLoadMethod: z
      .function({
        input: [z.unknown(), z.unknown()],
        output: z.unknown(),
      })
      .optional(),
    lazyLoadMethodAtomic: z
      .function({
        input: [z.unknown(), z.unknown()],
        output: z.promise(z.unknown()),
      })
      .optional(),
    valueSelector: z
      .function({
        input: [z.unknown()],
        output: z.unknown(),
      })
      .optional(),
    validators: z
      .array(
        z.function({
          input: [z.unknown(), z.unknown(), z.unknown(), z.unknown()],
          output: z.unknown(),
        })
      )
      .optional(),
    zod: z.instanceof(z.ZodType).optional(),
    description: z.string().optional(),
    maxLength: z.number().optional(),
    minLength: z.number().optional(),
    maxValue: z.number().optional(),
    minValue: z.number().optional(),
    autoNow: z.boolean().optional(),
    fetcher: z
      .function({
        input: [z.unknown(), primaryKeySchema],
        output: z.promise(z.unknown()),
      })
      .optional(),
    required: z.boolean().optional(),
    isInteger: z.boolean().optional(),
    isNumber: z.boolean().optional(),
    isString: z.boolean().optional(),
    isArray: z.boolean().optional(),
    isBoolean: z.boolean().optional(),
  })
  .optional() as z.ZodType<PropertyConfig<object>>

const authCoreConfigValueSchema: z.ZodType<AuthCoreConfigValue> = z.object({
  userModel: z.string().optional(),
  systemLevelPolicies: z.array(policySchema).optional(),
  userPropertyOverrides: z.record(z.string(), propertyConfigSchema).optional(),
  allowPasswordAuthentication: z.boolean().optional(),
})

/**
 * Domain config schema for {@link AuthNamespace.Core}.
 * Validates the post-globals system config against {@link AuthCoreConfig}.
 */
export const schema = z.looseObject({
  [AuthNamespace.Core]: authCoreConfigValueSchema,
})
