import assert from 'node:assert/strict'
import test from 'node:test'
import { splitRemediation, safeNextPath } from '../lib/format.ts'
import { getAuthProviders } from '../lib/api.ts'
import nextConfig from '../next.config.mjs'

test('API proxy runs after local reserved capability routes', async () => {
  const rewrites = await nextConfig.rewrites()
  assert.equal(Array.isArray(rewrites), false)
  assert.equal(rewrites.beforeFiles?.length ?? 0, 0)
  assert.equal(rewrites.afterFiles?.length ?? 0, 0)
  assert.equal(rewrites.fallback.length, 1)
  assert.equal(rewrites.fallback[0].source, '/api/:path*')
})

test('splits literal escaped newlines and removes supplied numbering', () => {
  assert.deepEqual(splitRemediation('1. Set header\\n2. Recheck'), ['Set header', 'Recheck'])
})
test('only accepts local next paths', () => {
  assert.equal(safeNextPath('/scan/abc/report?tab=evidence'), '/scan/abc/report?tab=evidence')
  for (const path of ['https://evil.test', '//evil.test', '/\\evil.test', 'javascript:alert(1)']) assert.equal(safeNextPath(path), '/scans')
})
test('provider discovery outage remains an error', async () => {
  const original = globalThis.fetch
  globalThis.fetch = async () => { throw new Error('offline') }
  try { await assert.rejects(getAuthProviders(), /offline/) } finally { globalThis.fetch = original }
})
