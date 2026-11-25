import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { setTimeout as delay } from 'node:timers/promises'
import { chromium } from 'playwright-core'

let input = ''
for await (const chunk of process.stdin) input += chunk
const spec = JSON.parse(input)
const base = new URL(spec.base)
assert.equal(base.hostname, '127.0.0.1')
assert.equal(base.protocol, 'http:')
assert.equal(spec.email, 'full-operator@fixture.invalid')
const browser = await chromium.launch({ channel: 'msedge', headless: true })
try {
  const context = await browser.newContext({ serviceWorkers: 'block' })
  await context.route('**/*', route => new URL(route.request().url()).origin === base.origin
    ? route.continue() : route.abort())
  const page = await context.newPage()
  await page.goto(base.origin + '/sign-in')
  await page.getByLabel('Email', { exact: true }).fill(spec.email)
  await page.getByLabel('Password', { exact: true }).fill(spec.password)
  const loginResponse = page.waitForResponse(response =>
    response.url() === base.origin + '/api/auth/login' && response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  assert.equal((await loginResponse).status(), 200)
  await page.waitForURL(base.origin + '/scans')
  await page.goto(base.origin + '/scan/new')
  await page.locator('#domain').fill(spec.target)
  await page.getByRole('button', { name: /Full VAPT Scan/ }).click()
  const submit = page.locator('button[type=submit]')
  assert.equal(await submit.isDisabled(), true)
  await page.getByLabel('I confirm I am authorized to perform security testing on this domain').check({ force: true })
  const responsePromise = page.waitForResponse(response =>
    response.url() === base.origin + '/api/scan' && response.request().method() === 'POST')
  await submit.click()
  const response = await responsePromise
  assert.equal(response.status(), 202)
  const { job_id } = await response.json()
  console.log(JSON.stringify({ job_id }))
  let status
  for (let attempt = 0; attempt < 360; attempt++) {
    const response = await context.request.get(base.origin + '/api/scan/' + job_id + '/status')
    assert.equal(response.status(), 200)
    status = await response.json()
    if (['complete', 'failed', 'awaiting_user_decision', 'cancelled'].includes(status.status)) break
    await delay(1000)
  }
  assert.equal(status.status, 'complete')
  await page.goto(base.origin + '/scan/' + job_id + '/report')
  const link = page.getByRole('link', { name: 'Download PDF', exact: true })
  await link.waitFor({ state: 'visible' })
  const [download] = await Promise.all([page.waitForEvent('download'), link.click()])
  const pdfPath = spec.output + '/browser-full-report.pdf'
  await download.saveAs(pdfPath)
  assert.equal((await readFile(pdfPath)).subarray(0, 5).toString(), '%PDF-')
  await page.screenshot({ path: spec.output + '/browser-full-report.png', fullPage: true })
  assert.equal((await context.request.post(base.origin + '/api/auth/logout')).status(), 200)
  console.log(JSON.stringify({ browser_passed: true, job_id, modules: status.modules }))
} finally {
  await browser.close()
}
