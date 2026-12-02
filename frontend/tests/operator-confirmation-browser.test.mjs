import assert from 'node:assert/strict'
import { before, after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'
const require = createRequire(new URL('../../scripts/fixtures/package.json', import.meta.url))
const { build } = require('esbuild')
const { chromium } = require('playwright-core')
const frontend = fileURLToPath(new URL('../', import.meta.url))
let browser, bundle
before(async () => {
  const result = await build({absWorkingDir: frontend, bundle: true, write: false, jsx: 'automatic', alias: {'@': frontend}, define: {'process.env.NODE_ENV': '"production"', 'process.env': '{}'}, stdin: {resolveDir: frontend, loader: 'tsx', contents: `import {createRoot} from 'react-dom/client';import {NewScan} from './components/new-scan';createRoot(document.querySelector('main')).render(<NewScan/>);`}, plugins: [{name:'navigation',setup(build){build.onResolve({filter:/^next\/(link|navigation)$/},a=>({path:a.path,namespace:'fixture'}));build.onLoad({filter:/.*/,namespace:'fixture'},a=>({loader:'jsx',resolveDir:frontend,contents:a.path==='next/navigation'?'const router={push:url=>history.pushState(null,"",url)};export const useRouter=()=>router;':'export default function Link(props){return <a {...props}/>;}'}))}}]})
  bundle = result.outputFiles[0].text
  browser = await chromium.launch({channel: 'msedge', headless: true})
})
after(async () => { await browser?.close() })

async function fixture(policy = 'operator_confirmation', failure = false, overrides = {}, stalePolicy = false) {
  const context = await browser.newContext({serviceWorkers: 'block'})
  const page = await context.newPage()
  const submissions = []
  let applications = 0
  page.setDefaultTimeout(10000)
  await context.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url())
    if (url.origin !== 'http://fixture.invalid') return route.abort()
    if (url.pathname === '/scan/new') return route.fulfill({contentType:'text/html',body:'<main></main><script src="/bundle.js"></script>'})
    if (url.pathname === '/bundle.js') return route.fulfill({contentType:'text/javascript',body:bundle})
    if (url.pathname === '/api/auth/providers') return route.fulfill({json:{require_auth:true}})
    if (url.pathname === '/api/applications') { applications++; return route.fulfill({json:{applications:[]}}) }
    if (url.pathname === '/api/scan/modules') return route.fulfill({status:failure?503:200,json:{authorization_policy:policy,requires_developer_approval:policy==='managed',requires_operator_confirmation:true,requires_domain_verification:policy==='managed',allows_lan_targets:policy==='operator_confirmation',modules:[{id:'headers',label:'Headers',description:'Headers',icon_hint:'list',execution_available:true}],...overrides}})
    if (url.pathname === '/api/scan') { submissions.push(req.postDataJSON()); return route.fulfill(stalePolicy?{status:409,json:{detail:{code:typeof stalePolicy==='string'?stalePolicy:'AUTHORIZATION_POLICY_CHANGED'}}}:{status:202,json:{job_id:'synthetic',status:'queued',domain:'192.168.1.20'}}) }
    return route.fulfill({json:{}})
  })
  await page.goto('http://fixture.invalid/scan/new')
  return {context,page,submissions,applications:()=>applications}
}

for (const mode of ['quick','full']) test(`local ${mode} preserves URL and requires fresh checkbox confirmation`, async () => {
  const f = await fixture()
  try {
    await f.page.locator('#domain').fill('http://192.168.1.20:8080/App/')
    if (mode === 'full') await f.page.getByRole('button',{name:/Full VAPT Scan/}).click()
    const submit = f.page.locator('button[type=submit]')
    assert.equal(await submit.isDisabled(),true)
    assert.equal(await f.page.locator('#approval').count(),0)
    await f.page.locator('input[type=checkbox]').first().check()
    await submit.click()
    await f.page.waitForURL('**/scan/synthetic/status')
    assert.equal(f.applications(),0)
    assert.equal(f.submissions.length,1)
    assert.deepEqual(f.submissions[0],{domain:'http://192.168.1.20:8080/App/',authorization_policy:'operator_confirmation',authorized:true,mode})
  } finally { await f.context.close() }
})

test('managed mode retains approval selector and capability failure disables submission', async () => {
  const managed = await fixture('managed')
  try { await managed.page.locator('#approval').waitFor(); assert.equal(managed.applications(),1) } finally { await managed.context.close() }
  const failed = await fixture('operator_confirmation',true)
  try {
    await failed.page.locator('#domain').fill('example.com')
    await failed.page.locator('input[type=checkbox]').first().check()
    assert.equal(await failed.page.locator('button[type=submit]').isDisabled(),true)
    assert.equal(failed.submissions.length,0)
  } finally { await failed.context.close() }
})

test('changing the confirmed target requires another confirmation', async () => {
  const f = await fixture()
  try {
    await f.page.locator('#domain').fill('example.com')
    const checkbox = f.page.locator('input[type=checkbox]').first()
    await checkbox.check()
    await f.page.locator('#domain').fill('other.example')
    await f.page.waitForFunction(() => document.querySelector('input[type=checkbox]')?.checked === false)
    assert.equal(await checkbox.isChecked(),false)
    assert.equal(await f.page.locator('button[type=submit]').isDisabled(),true)
  } finally { await f.context.close() }
})

test('stale policy resets consent and incomplete requirements never enable submission', async () => {
  const stale = await fixture('operator_confirmation', false, {}, true)
  try {
    await stale.page.locator('#domain').fill('example.com')
    const checkbox = stale.page.locator('input[type=checkbox]').first()
    await checkbox.check()
    await stale.page.locator('button[type=submit]').click()
    await stale.page.getByText('Authorization requirements changed. Reload to review them and confirm again.').waitFor()
    assert.equal(await checkbox.isChecked(),false)
    assert.equal(await stale.page.locator('button[type=submit]').isDisabled(),true)
    assert.equal(stale.submissions.length,1)
  } finally { await stale.context.close() }
  const incomplete = await fixture('operator_confirmation', false, {requires_developer_approval:undefined})
  try {
    await incomplete.page.locator('#domain').fill('example.com')
    await incomplete.page.locator('input[type=checkbox]').first().check()
    assert.equal(await incomplete.page.locator('button[type=submit]').isDisabled(),true)
    assert.equal(incomplete.submissions.length,0)
  } finally { await incomplete.context.close() }
})

const originalModules = ['headers','ssl_tls','tech_fingerprint','recon','webscan','owasp','nuclei','enumeration'].map(id => ({id,label:id,description:id,icon_hint:'list',execution_available:true}))

test('original profile discloses active scope and binds the selected implementation', async () => {
  const f = await fixture('operator_confirmation',false,{execution_profile:'original',modules:originalModules})
  try {
    await f.page.locator('#domain').fill('http://192.168.1.20:8080/App/')
    await f.page.getByRole('button',{name:/Full VAPT Scan/}).click()
    await f.page.getByText(/target port scanning and subdomain discovery/).waitFor()
    await f.page.locator('input[type=checkbox]').first().check()
    await f.page.locator('button[type=submit]').click()
    await f.page.waitForURL('**/scan/synthetic/status')
    assert.equal(f.submissions[0].execution_profile,'original')
    assert.equal(f.submissions[0].domain,'http://192.168.1.20:8080/App/')
  } finally { await f.context.close() }
})

test('profile change resets consent and missing original tools prevent submission', async () => {
  const stale = await fixture('operator_confirmation',false,{execution_profile:'original',modules:originalModules},'AUTHORIZATION_PROFILE_CHANGED')
  try {
    await stale.page.locator('#domain').fill('example.com')
    const checkbox=stale.page.locator('input[type=checkbox]').first()
    await checkbox.check()
    await stale.page.locator('button[type=submit]').click()
    await stale.page.getByText('Authorization requirements changed. Reload to review them and confirm again.').waitFor()
    assert.equal(await checkbox.isChecked(),false)
    assert.equal(stale.submissions.length,1)
  } finally { await stale.context.close() }
  const unavailable = await fixture('operator_confirmation',false,{execution_profile:'original',modules:originalModules.map(m=>({...m,execution_available:m.id!=='ssl_tls'}))})
  try {
    await unavailable.page.locator('#domain').fill('example.com')
    await unavailable.page.locator('input[type=checkbox]').first().check()
    assert.equal(await unavailable.page.locator('button[type=submit]').isDisabled(),true)
    assert.equal(unavailable.submissions.length,0)
  } finally { await unavailable.context.close() }
})
