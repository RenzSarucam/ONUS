import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { chromium, request } from 'playwright-core'

const base = 'http://127.0.0.1:23000'
const mail = 'http://127.0.0.1:23025'
const project = process.env.ONUS_ACCEPTANCE_PROJECT
assert.match(project || '', /^onus-acceptance-[a-z0-9][a-z0-9-]{0,42}$/)
const args = process.argv.slice(2)
assert.ok(JSON.stringify(args) === JSON.stringify(['--approved-disposable-login']) ||
  JSON.stringify(args) === JSON.stringify(['--approved-disposable-login', '--approved-lab-quick']))
const quick = args.includes('--approved-lab-quick')
const email = process.env.ONUS_ACCEPTANCE_EMAIL || ''
assert.match(email, /^[a-z0-9._+-]+@fixture\.(example|invalid)$/i)
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8' }).trim()
assert.ok(!process.env.DOCKER_HOST, 'Use a local Docker context')
const context = JSON.parse(docker('context', 'inspect', docker('context', 'show')))[0]
assert.match(context.Endpoints.docker.Host, /^(npipe:\/\/\/\/\.\/pipe\/|unix:\/\/\/)/)
for (const [service, port, target] of [['ingress',23000,8080], ['ingress',23025,8081]]) {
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
  await page.waitForLoadState('networkidle')
  const me = () => ctx.request.get(base + '/api/auth/me', {maxRedirects:0})
  assert.equal((await (await me()).json()).email, email)
  const cookie = (await ctx.cookies(base)).find(c => c.name === 'onus_acceptance_session')
  assert.ok(cookie?.httpOnly)
  assert.equal((await ctx.request.post(base + '/api/auth/logout', {maxRedirects:0})).status(), 200)
  await ctx.addCookies([cookie])
  assert.equal((await me()).status(), 401)
  await page.goto(base + '/sign-in')
  await page.waitForLoadState('networkidle')
  await page.getByLabel('Email', {exact:true}).fill(email)
  await page.getByLabel('Password', {exact:true}).fill(password)
  await page.getByRole('button', {name:'Sign in'}).click()
  await page.waitForURL(base + '/scans')
  await page.waitForLoadState('networkidle')
  const next = (await ctx.cookies(base)).find(c => c.name === 'onus_acceptance_session')
  assert.ok(next?.httpOnly && next.value !== cookie.value)
  if (quick) {
    const result = await ctx.request.post(base + '/api/scan', {data:{
      domain:'juiceshop.test', authorized:true, mode:'quick'}, maxRedirects:0})
    assert.equal(result.status(), 202)
    const identity = (await result.json()).job_id
    await page.goto(base + '/scan/' + identity + '/status')
    const states = []
    let status
    for (let attempt=0; attempt<90; attempt++) {
      const response = await ctx.request.get(base + '/api/scan/' + identity + '/status', {maxRedirects:0})
      assert.equal(response.status(), 200)
      status = await response.json()
      states.push(status.status)
      if (['complete','failed','cancelled','awaiting_user_decision'].includes(status.status)) break
      await delay(1000)
    }
    assert.equal(status.status, 'complete')
    assert.deepEqual(status.modules, {headers:'complete',ssl_tls:'skipped',
      tech_fingerprint:process.env.ONUS_ACCEPTANCE_EXPECT_TECH === '1' ? 'complete' : 'skipped'})
    const response = await ctx.request.get(base + '/api/scan/' + identity + '/findings', {maxRedirects:0})
    assert.equal(response.status(), 200)
    const findings = await response.json()
    assert.ok(findings.findings.length > 0)
    await page.goto(base + '/scan/' + identity + '/report')
    await page.getByText('Loading findings').waitFor({state:'hidden'})
    const [download] = await Promise.all([
      page.waitForEvent('download'), page.getByRole('link', {name:'Download PDF', exact:true}).click()])
    const folder = process.env.ONUS_ACCEPTANCE_EVIDENCE_DIR
    assert.ok(folder, 'Use a private evidence directory')
    await download.saveAs(folder + '/browser-lab-report.pdf')
    console.log('PASS browser lab Quick', JSON.stringify({identity,states,modules:status.modules,
      findings:findings.findings.length,risk:findings.risk_score,download:download.suggestedFilename()}))
  }
  assert.equal((await ctx.request.post(base + '/api/auth/logout', {maxRedirects:0})).status(), 200)
  console.log('PASS disposable browser signup, mailbox OTP, revoked cookie replay and password reauthentication')
} finally {
  await browser.close()
}
