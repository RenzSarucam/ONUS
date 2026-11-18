import assert from 'node:assert/strict'
import test from 'node:test'
import { isValidTarget, normalizeTargetInput } from '../lib/scan-target.ts'

test('rejects private IP literals', () => {
  for (const host of ['127.0.0.1', '169.254.169.254', '192.168.0.1', '100.64.0.1', '224.0.0.1']) {
    assert.equal(isValidTarget(host), false)
  }
})

test('normalizes the lab hostname and rejects unsafe URL forms', () => {
  assert.equal(normalizeTargetInput('http://JUICESHOP.test/path'), 'juiceshop.test')
  for (const target of ['file:///etc/passwd', 'https://user@juiceshop.test', 'redis', 'x.internal']) {
    assert.equal(isValidTarget(target), false)
  }
})
