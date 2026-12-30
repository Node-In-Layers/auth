import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as mcpTypes from '../../../src/mcp-client/types.js'

describe('/src/mcp-client/types.ts', () => {
  it('should load the mcp-client types module', () => {
    assert.isDefined(mcpTypes)
  })
})
