import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chromium } from 'playwright-core'

const project=process.env.ONUS_ACCEPTANCE_PROJECT || ''
const report=process.env.ONUS_ACCEPTANCE_EXISTING_REPORT || ''
const expectedFinding=process.env.ONUS_ACCEPTANCE_EXPECTED_FINDING || 'Verified TLS session observation'
assert.ok(expectedFinding.length > 0 && expectedFinding.length <= 160)
assert.match(project,/^onus-acceptance-[a-z0-9][a-z0-9-]+$/)
assert.match(report,/^[0-9a-f-]{36}$/)
const identity=execFileSync('docker',['ps','-q','--filter','label=com.docker.compose.project='+project,
  '--filter','label=com.docker.compose.service=ingress'],{encoding:'utf8'}).trim()
assert.match(identity,/^[0-9a-f]{12,64}$/)
const bindings=JSON.parse(execFileSync('docker',['inspect','--format','{{json .NetworkSettings.Ports}}',identity],{encoding:'utf8'}))
assert.deepEqual(bindings['8080/tcp'],[{HostIp:'127.0.0.1',HostPort:'23000'}])
const token=process.env.ONUS_ACCEPTANCE_TEST_SESSION
assert.ok(token && process.env.ONUS_ACCEPTANCE_EVIDENCE_DIR)
const browser=await chromium.launch({channel:'msedge',headless:true})
try {
  const context=await browser.newContext({serviceWorkers:'block'})
  await context.route('**/*',r => new URL(r.request().url()).origin==='http://127.0.0.1:23000' ? r.continue() : r.abort())
  await context.addCookies([{name:'onus_acceptance_session',value:token,url:'http://127.0.0.1:23000',httpOnly:true,sameSite:'Lax'}])
  const page=await context.newPage()
  await page.goto('http://127.0.0.1:23000/scan/'+report+'/report')
  await page.getByText(expectedFinding, {exact:true}).waitFor()
  const [download]=await Promise.all([page.waitForEvent('download'),page.getByRole('link',{name:'Download PDF',exact:true}).click()])
  await download.saveAs(process.env.ONUS_ACCEPTANCE_EVIDENCE_DIR+'/browser-report.pdf')
  console.log('PASS authenticated Windows report rendering and PDF download')
  await context.request.post('http://127.0.0.1:23000/api/auth/logout',{maxRedirects:0})
} finally {await browser.close()}
