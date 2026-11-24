import assert from 'node:assert/strict'
import test from 'node:test'
import { isValidTarget, normalizeTargetInput } from '../lib/scan-target.ts'

test('rejects private IP literals', () => {
  for (const host of ['127.0.0.1', '169.254.169.254', '192.168.0.1', '100.64.0.1', '224.0.0.1']) {
    assert.equal(isValidTarget(host), false)
  }
})

test('normalizes the lab hostname and rejects unsafe URL forms', () => {
  assert.equal(normalizeTargetInput('http://JUICESHOP.test/path'), 'http://juiceshop.test/path')
  for (const target of ['file:///etc/passwd', 'https://user@juiceshop.test', 'redis', 'x.internal']) {
    assert.equal(isValidTarget(target), false)
  }
})

test('preserves URL scope and accepts intentional LAN only in local mode', () => {
  assert.equal(normalizeTargetInput('http://192.168.1.20:8080/App/?a=1'), 'http://192.168.1.20:8080/App/?a=1')
  assert.equal(normalizeTargetInput('https://example.com:443/'), 'https://example.com:443/')
  assert.equal(isValidTarget('http://192.168.1.20:8080/App/', true), true)
  for (const target of ['http://127.0.0.1', 'http://169.254.169.254', 'http://0.0.0.0', 'http://224.0.0.1']) {
    assert.equal(isValidTarget(target, true), false)
  }
  for (const target of ['http://example.com:0000/', 'https://example.com/a/../b', 'https://example.com/%252e%252e/x', 'https://example.com/a%2fb', 'https://example.com/#x']) {
    assert.equal(normalizeTargetInput(target), '')
  }
})
