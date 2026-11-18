import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { chromium, request } from 'playwright-core'

const base = 'http://127.0.0.1:23000'
const mail = 'http://127.0.0.1:23025'
const project = process.env.ONUS_ACCEPTANCE_PROJECT
assert.match(project || '', /^onus-acceptance-[a-z0-9][a-z0-9-]{0,42}$/)
assert.deepEqual(process.argv.slice(2), ['--approved-disposable-login'])
const email = process.env.ONUS_ACCEPTANCE_EMAIL || ''
assert.match(email, /^[a-z0-9._+-]+@fixture\.(example|invalid)$/i)
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8' }).trim()
assert.ok(!process.env.DOCKER_HOST, 'Use a local Docker context')
const context = JSON.parse(docker('context', 'inspect', docker('context', 'show')))[0]
assert.match(context.Endpoints.docker.Host, /^(npipe:\/\/\/\/\.\/pipe\/|unix:\/\/\/)/)
for (const [service, port, target] of [['frontend',23000,3000], ['mail',23025,8025]]) {
  const id = docker('ps','-q','--filter','label=com.docker.compose.project=' + project,
    '--filter','label=com.docker.compose.service=' + service)
  assert.match(id, /^[a-f0-9]{12,64}$/)
  const bindings = JSON.parse(docker('inspect','--format','{{json .NetworkSettings.Ports}}',id))
  assert.deepEqual(bindings[target + '/tcp'], [{HostIp:'127.0.0.1', HostPort:String(port)}])
}
const password = randomBytes(24).toString('hex') + 'aA9!'
const browser = await chromium.launch({ channel:'msedge', headless:true })
try {
  const ctx = await browser.newContext({serviceWorkers:'block'})
  await ctx.route('**/*', route => new URL(route.request().url()).origin === base
    ? route.continue() : route.abort())
  const page = await ctx.newPage()
  const mailbox = await request.newContext()
  const inbox = async () => {
    const response = await mailbox.get(mail + '/api/v1/messages', {maxRedirects:0})
    assert.equal(response.status(), 200)
    return (await response.json()).messages
  }
  const old = new Set((await inbox()).map(message => message.ID))
  await page.goto(base + '/sign-up')
  await page.getByLabel('Email', {exact:true}).fill(email)
  await page.getByLabel('Password', {exact:true}).fill(password)
  await page.getByRole('button', {name:'Create account'}).click()
  await page.getByLabel('Verification code').waitFor()
  let code
  for (let attempt = 0; attempt < 30 && !code; ++attempt) {
    const message = (await inbox()).find(m => !old.has(m.ID) && m.Subject === 'Your ONUS verification code'
      && m.To.some(r => r.Address.toLowerCase() === email.toLowerCase()))
    if (message) {
      const response = await mailbox.get(mail + '/api/v1/message/' + encodeURIComponent(message.ID), {maxRedirects:0})
      assert.equal(response.status(), 200)
      code = /verification code is (\d{6})\b/.exec((await response.json()).Text)?.[1]
    }
    if (!code) await delay(500)
  }
  await mailbox.dispose()
  assert.ok(code, 'New OTP delivery missing')
  await page.getByLabel('Verification code').fill(code)
  await page.getByRole('button', {name:'Verify email'}).click()
  await page.waitForURL(base + '/scans')
  const me = () => ctx.request.get(base + '/api/auth/me', {maxRedirects:0})
  assert.equal((await (await me()).json()).email, email)
  const cookie = (await ctx.cookies(base)).find(c => c.name === 'onus_acceptance_session')
  assert.ok(cookie?.httpOnly)
  assert.equal((await ctx.request.post(base + '/api/auth/logout', {maxRedirects:0})).status(), 200)
  await ctx.addCookies([cookie])
  assert.equal((await me()).status(), 401)
  await page.goto(base + '/sign-in')
  await page.getByLabel('Email', {exact:true}).fill(email)
  await page.getByLabel('Password', {exact:true}).fill(password)
  await page.getByRole('button', {name:'Sign in'}).click()
  await page.waitForURL(base + '/scans')
  const next = (await ctx.cookies(base)).find(c => c.name === 'onus_acceptance_session')
  assert.ok(next?.httpOnly && next.value !== cookie.value)
  assert.equal((await ctx.request.post(base + '/api/auth/logout', {maxRedirects:0})).status(), 200)
  console.log('PASS disposable browser signup, mailbox OTP, revoked cookie replay and password reauthentication')
} finally {
  await browser.close()
}
