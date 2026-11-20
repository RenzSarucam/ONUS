import assert from 'node:assert/strict'
import { before, after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { build } from 'esbuild'
import { chromium } from 'playwright-core'

const frontend = fileURLToPath(new URL('../../frontend/', import.meta.url))
let browser, bundle
before(async () => {
  const output = await build({
    absWorkingDir: frontend, bundle:true, write:false, jsx:'automatic',
    nodePaths:[process.env.ONUS_UI_FIXTURE_DEPS || path.join(frontend, 'node_modules')],
    alias:{'@': frontend},
    define:{'process.env.NODE_ENV':'"production"'},
    stdin:{resolveDir:frontend, loader:'tsx', contents:`
      import { createRoot } from 'react-dom/client'
      import SignUp from './app/sign-up/page'
      import SignIn from './app/sign-in/page'
      import { EvidenceSupplement } from './components/evidence-supplement'
      createRoot(document.querySelector('main')).render(location.pathname === '/report' ? <EvidenceSupplement scanId="fixture"/> : location.pathname === '/sign-up' ? <SignUp/> : <SignIn/>)
    `},
    plugins:[{name:'fixture-navigation', setup(build) {
      build.onResolve({filter:/^next\/(link|navigation)$/}, args => ({path:args.path, namespace:'fixture'}))
      build.onLoad({filter:/.*/, namespace:'fixture'}, args => ({
        contents:args.path === 'next/navigation'
          ? 'export const useRouter = () => ({replace: url => history.replaceState(null, "", url)})'
          : 'export default function Link(){ return null }'
      }))
    }}]
  })
  bundle = output.outputFiles[0].text
  const channel = process.env.ONUS_BROWSER_CHANNEL ?? (process.platform === 'win32' ? 'msedge' : '')
  browser = await chromium.launch({...(channel ? {channel} : {}),headless:true})
})
after(async () => { await browser?.close() })

for (const register of [true,false]) {
  test(register ? 'signup and OTP correction' : 'password login and retry', async () => {
    const ctx = await browser.newContext({serviceWorkers:'block'})
    try {
      const page = await ctx.newPage()
      const route = register ? '/sign-up' : '/sign-in'
      const calls = []
      await ctx.route('**/*', async r => {
        const url = new URL(r.request().url())
        if (url.origin !== 'http://fixture.invalid') return r.abort()
        if (url.pathname === route) return r.fulfill({contentType:'text/html',body:'<main></main><script src="/bundle.js"></script>'})
        if (url.pathname === '/bundle.js') return r.fulfill({contentType:'text/javascript',body:bundle})
        calls.push(url.pathname)
        const body = r.request().postDataJSON()
        const invalid = body.password === 'incorrect' || body.code === '000000'
        return r.fulfill({status:invalid ? 400 : 200, json:invalid ? {detail:'Fixture rejected'} : {email_verified:true}})
      })
      await page.goto('http://fixture.invalid' + route)
      await page.getByLabel('Email', {exact:true}).fill('operator@fixture.example')
      const pass = page.getByLabel('Password')
      await pass.fill(register ? 'fixture-pass' : 'incorrect')
      await page.getByRole('button', {name:register ? 'Create account' : 'Sign in'}).click()
      if (register) {
        await page.getByLabel('Verification code').fill('000000')
        await page.getByRole('button', {name:'Verify email'}).click()
      }
      await page.getByText('Fixture rejected').waitFor()
      if (register) await page.getByLabel('Verification code').fill('123456')
      else await pass.fill('fixture-pass')
      await page.getByRole('button', {name:register ? 'Verify email' : 'Sign in'}).click()
      await page.waitForURL('http://fixture.invalid/scans')
      assert.deepEqual(calls, register ? ['/api/auth/signup','/api/auth/verify-otp','/api/auth/verify-otp'] :
        ['/api/auth/login','/api/auth/login'])
    } finally {
      await ctx.close()
    }
  })
}

test('report displays imported coverage and its own download after explicit upload', async () => {
  const ctx = await browser.newContext({serviceWorkers:'block'})
  try {
    const page = await ctx.newPage()
    let puts = 0
    await ctx.route('**/*', async route => {
      const url = new URL(route.request().url())
      if (url.origin !== 'http://fixture.invalid') return route.abort()
      if (url.pathname === '/report') return route.fulfill({contentType:'text/html',body:'<main></main><script src="/bundle.js"></script>'})
      if (url.pathname === '/bundle.js') return route.fulfill({contentType:'text/javascript',body:bundle})
      assert.equal(url.pathname, '/api/scan/fixture/evidence')
      if (route.request().method() === 'GET') return route.fulfill({status:404,json:{}})
      assert.equal(route.request().method(), 'PUT')
      assert.deepEqual(route.request().postDataJSON(), {headers:{}})
      puts++
      return route.fulfill({json:{scan_id:'fixture',domain:'fixture.example',observed_at:'2026-01-01T00:00:00Z',
        status:'partial', findings:[]}})
    })
    await page.goto('http://fixture.invalid/report')
    await page.getByText('Imported evidence supplement').click()
    await page.getByLabel(/Authorized JSON capture/).setInputFiles({name:'test.json', mimeType:'application/json',
      buffer:Buffer.from('{"headers":{}}')})
    assert.equal(puts, 0)
    await page.getByRole('button', {name:'Attach capture to this scan'}).click()
    await page.getByText(/partial coverage/).waitFor()
    assert.equal(puts, 1)
    assert.equal(await page.getByRole('link').getAttribute('href'), '/api/scan/fixture/evidence?pdf=true')
  } finally { await ctx.close() }
})
