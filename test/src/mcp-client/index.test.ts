import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as mcpClient from '../../../src/mcp-client/index.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/mcp-client/index.ts', () => {
  it('should export the mcp-client domain name and createClient', () => {
    assert.equal(mcpClient.name, AuthNamespace.McpClient)
    assert.isFunction(mcpClient.createClient)
    assert.isFunction(mcpClient.entries.createClient)
  })
})
