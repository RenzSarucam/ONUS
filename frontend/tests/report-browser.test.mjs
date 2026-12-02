import assert from 'node:assert/strict'
import { before, after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { createRequire } from 'node:module'
const require = createRequire(new URL('../../scripts/fixtures/package.json', import.meta.url))
const { build } = require('esbuild')
const { chromium } = require('playwright-core')
const frontend = fileURLToPath(new URL('../', import.meta.url))
let browser, bundle
before(async () => {
  const output = await build({absWorkingDir:frontend,bundle:true,write:false,jsx:'automatic',nodePaths:[process.env.ONUS_UI_FIXTURE_DEPS || path.join(frontend, 'node_modules')],alias:{'@':frontend},define:{'process.env.NODE_ENV':'"production"','process.env':'{}'},stdin:{resolveDir:frontend,loader:'tsx',contents:`
    import {useState} from 'react'; import {createRoot} from 'react-dom/client';
    import {CommandPalette} from './components/command-palette'; import {TargetClearance} from './components/target-clearance';
    import {ReportDashboard} from './components/report-dashboard'; import {AuthGate} from './components/auth-gate';
    import {Applications} from './components/applications'; import {NewScan} from './components/new-scan'; import {ScanStatus} from './components/scan-status';
    function Fixture(){const [open,setOpen]=useState(false); return location.pathname==='/status' ? <ScanStatus jobId="fixture"/> : location.pathname==='/report' ? <ReportDashboard jobId="fixture"/> : location.pathname==='/applications' ? <Applications/> : location.pathname==='/scan/new' ? <NewScan/> : location.pathname==='/protected' ? <AuthGate><p>Protected content</p></AuthGate> : <><button onClick={()=>setOpen(true)}>Open clearance</button><a href="#background">Background</a><CommandPalette/>{open&&<TargetClearance target="fixture.example" onClose={()=>setOpen(false)} onVerified={()=>setOpen(false)}/>}</>};
    createRoot(document.querySelector('main')).render(<Fixture/>);
  `},plugins:[{name:'fixture-navigation',setup(build){build.onResolve({filter:/^next\/(link|navigation)$/},args=>({path:args.path,namespace:'fixture'}));build.onLoad({filter:/.*/,namespace:'fixture'},args=>({loader:'jsx',resolveDir:frontend,contents:args.path==='next/navigation' ? 'const router={push:url=>history.pushState(null,"",url),replace:url=>history.replaceState(null,"",url)};export const useRouter=()=>router;export const usePathname=()=>location.pathname' : 'export default function Link(props){return <a {...props}/>;}'}))}}]})
  bundle=output.outputFiles[0].text
  const channel=process.env.ONUS_BROWSER_CHANNEL ?? (process.platform==='win32'?'msedge':'')
  browser=await chromium.launch({...(channel?{channel}:{}),headless:true})
})
after(async()=>{await browser?.close()})

test('partial report labels observed score as a limited assessment',async()=>{
 const {context,page}=await fixture('/report',pathname=>pathname.endsWith('/findings')?{findings:[],risk_score:11,executive_summary:'Limited assessment.',assessment_limited:true,module_execution:[{module:'webscan',status:'partial'}]}:{domain:'fixture.example',status:'complete'})
 try{await page.getByText('LIMITED ASSESSMENT',{exact:true}).waitFor();assert.equal(await page.getByText('Observed findings score',{exact:true}).count(),1);assert.equal(await page.getByText('LOW RISK',{exact:true}).count(),0)}finally{await context.close()}
})

test('historical successful subset retains unknown coverage warning',async()=>{
 const {context,page}=await fixture('/report',pathname=>pathname.endsWith('/findings')?{findings:[],risk_score:0,executive_summary:'Recorded observations.',module_execution:[{module:'headers',status:'success'}]}:{domain:'fixture.example',status:'complete'})
 try{await page.getByText('LIMITED ASSESSMENT',{exact:true}).waitFor();assert.equal(await page.getByText('LOW RISK',{exact:true}).count(),0)}finally{await context.close()}
})

test('completed scan elapsed uses persisted finish time when reopened later',async()=>{
 const {context,page}=await fixture('/status',pathname=>pathname==='/api/scan/modules'?{modules:[]}:{job_id:'fixture',domain:'fixture.example',status:'complete',progress:100,started_at:'2026-11-27T06:37:55Z',completed_at:'2026-11-27T07:01:47Z',modules:{}})
 try{await page.getByText('23:52',{exact:true}).waitFor()}finally{await context.close()}
})

test('historical scan descriptions remain bounded after restoring original tools',async()=>{
 const {context,page}=await fixture('/status',pathname=>pathname==='/api/scan/modules'?{modules:[{id:'headers',label:'Headers',description:'Original expanded scanner coverage.',icon_hint:'list'}]}:{job_id:'fixture',domain:'fixture.example',status:'analysing',progress:80,started_at:new Date().toISOString(),execution_profile:'bounded',module_descriptions:{headers:'Historical bounded header check.'},modules:{headers:'complete'}})
 try{await page.getByText('Headers',{exact:true}).waitFor();assert.equal(await page.getByText('Historical bounded header check.').count(),1);assert.equal(await page.getByText('Original expanded scanner coverage.').count(),0)}finally{await context.close()}
})

test('analysis and verification remain cancellable from the status page',async()=>{
 let state='analysing',decisions=[]
 const {context,page}=await fixture('/status',(pathname,request)=>{
  if(pathname==='/api/scan/modules')return {modules:[{id:'headers',label:'Headers',description:'Header observations.',icon_hint:'list'}]}
  if(pathname.endsWith('/decision')){decisions.push(request.postDataJSON());state='cancelled'}
  return {job_id:'fixture',domain:'fixture.example',status:state,progress:80,started_at:new Date().toISOString(),modules:{headers:'complete'}}
 })
 try{await page.getByText('Headers',{exact:true}).waitFor();assert.equal(await page.getByRole('button',{name:'Cancel scan',exact:true}).count(),1);await page.getByRole('button',{name:'Cancel scan',exact:true}).click();await page.getByText('This scan was cancelled.').waitFor();assert.deepEqual(decisions,[{action:'cancel'}])}finally{await context.close()}
})
async function fixture(route, responder=()=>({})) {
 const context=await browser.newContext({serviceWorkers:'block'});const page=await context.newPage();page.on('pageerror',error=>process.stderr.write('Fixture page error: '+error.message+'\n'));page.setDefaultTimeout(10000)
 await context.route('**/*',async request=>{
  const url=new URL(request.request().url());if(url.origin!=='http://fixture.invalid')return request.abort()
  if(url.pathname===route)return request.fulfill({contentType:'text/html',body:'<main></main><script src="/bundle.js"></script>'})
  if(url.pathname.endsWith('/evidence'))return request.fulfill({status:404,json:{detail:'No supplement'}})
  if(url.pathname==='/bundle.js')return request.fulfill({contentType:'text/javascript',body:bundle})
  const result=await responder(url.pathname,request.request());return request.fulfill({status:typeof result.status==='number'?result.status:200,json:result.body||result})
 }); await page.goto('http://fixture.invalid'+route);return {context,page}
}
test('clearance dialog contains and restores focus and supports Escape',async()=>{
 const {context,page}=await fixture('/modal',()=>({verification_id:'fixture',meta_tag:'<meta>',file_path:'/proof',file_contents:'proof'}))
 try {const opener=page.getByRole('button',{name:'Open clearance'});await opener.click();const dialog=page.getByRole('dialog',{name:'Verify target ownership'});await dialog.waitFor();
  for(let i=0;i<9;i++){await page.keyboard.press('Tab');assert.equal(await dialog.evaluate(el=>el.contains(document.activeElement)),true)}
  await page.keyboard.press('Escape');await dialog.waitFor({state:'detached'});assert.equal(await opener.evaluate(el=>el===document.activeElement),true)
 }finally{await context.close()}
})
test('command palette input is named and Tab stays inside until Escape',async()=>{
 const {context,page}=await fixture('/modal');try{const opener=page.getByRole('button',{name:'Open clearance'});await opener.focus();await page.keyboard.press('Control+k');const input=page.getByRole('combobox',{name:'Search commands or scan ID'});await input.waitFor();await page.keyboard.press('Tab');assert.equal(await input.evaluate(el=>el===document.activeElement),true);await page.keyboard.press('Escape');await input.waitFor({state:'detached'});assert.equal(await opener.evaluate(el=>el===document.activeElement),true)}finally{await context.close()}
})
test('partial zero report displays coverage without invented Recon graph',async()=>{
 const {context,page}=await fixture('/report',pathname=>pathname.endsWith('/findings')?{findings:[],executive_summary:'No findings recorded',risk_score:0,module_execution:[{module:'recon',status:'skipped',not_assessed:['host discovery']},{module:'webscan',status:'partial',request_count:6,request_budget:20,tool_statuses:{zap:'success',nikto:'timeout',katana:'failed'}}]}:{domain:'fixture.example',status:'complete'})
 try{await page.getByRole('heading',{name:'Assessment coverage'}).waitFor();assert.match(await page.locator('main').innerText(),/recon: skipped/);assert.match(await page.locator('main').innerText(),/host discovery/);assert.match(await page.locator('main').innerText(),/nikto: timeout/);assert.match(await page.locator('main').innerText(),/Requests: 6 \/ 20/);assert.equal(await page.getByText('Recon / Topology',{exact:true}).count(),0)}finally{await context.close()}
})

test('severity summary counts recorded findings after a delayed response and avoids an empty chart',async()=>{
 const {context,page}=await fixture('/report',async pathname=>{
  if(pathname.endsWith('/findings')){
   await new Promise(resolve=>setTimeout(resolve,300))
   return {findings:[{title:'Observed header gap',module:'headers',severity:'Medium',evidence:'Synthetic observation'}],executive_summary:'Review recorded evidence',risk_score:18}
  }
  return {domain:'fixture.example',status:'complete'}
 })
 try{const summary=page.getByRole('region',{name:'Finding severity summary'});await summary.getByText('1 recorded finding',{exact:true}).waitFor();assert.match(await summary.innerText(),/1 recorded finding/);assert.match(await summary.innerText(),/Medium\s+1/);assert.equal(await page.getByText('Severity distribution',{exact:true}).count(),0)}finally{await context.close()}
})

test('finding expansion keeps complete evidence, structured sources, and remediation lines',async()=>{
 const evidence=Array.from({length:120},(_,i)=>`EVIDENCE-LINE-${i}`).join('\n')
 const finding={title:'Fixture finding',type:'missing_csp',severity:'Low',cvss_score:3.1,module:'headers',priority:2,description:'Recorded header check',evidence,details:{matched_paths:['/one','/two']},found_by:['headers','retained-response'],target:'fixture.example',remediation:'1. Set header\\n2. Recheck'}
 const {context,page}=await fixture('/report',pathname=>pathname.endsWith('/findings')?{findings:[finding],module_execution:[{module:'headers',status:'success',assessed:['response headers'],not_assessed:['authenticated paths']}]}:{domain:'fixture.example',status:'complete'})
 try{const row=page.getByRole('button',{name:/Fixture finding/});await row.focus();await page.keyboard.press('Enter');const content=await page.locator('pre').last().innerText();assert.ok(content.includes(evidence));assert.match(content,/matched_paths/);assert.match(content,/Sources: headers, retained-response/);assert.match(content,/Target: fixture.example/);await page.getByText('Set header',{exact:true}).waitFor();await page.getByText('Recheck',{exact:true}).waitFor();await page.keyboard.press('Enter');assert.equal(await row.getAttribute('aria-expanded'),'false')}finally{await context.close()}
})

test('missing execution metadata explicitly reports unknown completeness',async()=>{
 const {context,page}=await fixture('/report',pathname=>pathname.endsWith('/findings')?{findings:[],risk_score:0}:{domain:'fixture.example',status:'complete'})
 try{await page.getByText('Execution coverage unavailable. Assessment completeness cannot be established.').waitFor();await page.getByText('No stored findings',{exact:true}).waitFor();assert.equal(await page.getByText('Recon / Topology',{exact:true}).count(),0)}finally{await context.close()}
})
test('auth discovery failure keeps protected content hidden',async()=>{
 const {context,page}=await fixture('/protected',()=>({status:503,body:{detail:'Unavailable'}}));try{await page.getByText('Unable to verify your session.').waitFor();assert.equal(await page.getByText('Protected content',{exact:true}).count(),0);assert.equal(await page.getByRole('button',{name:'Retry'}).count(),1)}finally{await context.close()}
})

const assessmentModules=['headers','ssl_tls','tech_fingerprint','recon'].map(id=>({id,label:id,description:id,icon_hint:'shield'}))
function approval(overrides={}) {return {id:'approval-valid',application_id:'app-1',approved_by:'Developer',evidence_reference:'retained/authorization',evidence_sha256:'a'.repeat(64),modules:assessmentModules.map(m=>m.id),starts_at:new Date(Date.now()-3600000).toISOString(),expires_at:new Date(Date.now()+3600000).toISOString(),revoked_at:null,operator_attested:true,...overrides}}
function application(approvals=[]) {return {id:'app-1',name:'Fixture application',domain:'fixture.example',developer_contact:'developer@fixture.example',approvals}}
function scanResponder(applications, extra=()=>undefined) {return async (pathname,request)=>{
 const result=await extra(pathname,request);if(result!==undefined)return result
 if(pathname==='/api/auth/providers')return {require_auth:true,providers:[]}
 if(pathname==='/api/scan/modules')return {modules:assessmentModules,authorization_policy:'managed',requires_developer_approval:true,requires_operator_confirmation:true,requires_domain_verification:true,allows_lan_targets:false}
 if(pathname==='/api/applications')return {applications}
 return {}
}}
test('local confirmation does not offer application registration',async()=>{
 const {context,page}=await fixture('/applications',scanResponder([],pathname=>pathname==='/api/scan/modules'?{modules:assessmentModules,authorization_policy:'operator_confirmation',requires_developer_approval:false,requires_operator_confirmation:true,requires_domain_verification:false,allows_lan_targets:true}:undefined))
 try {await page.getByRole('link',{name:'Start a new scan'}).waitFor();assert.equal(await page.getByRole('button',{name:'Register application'}).count(),0);assert.equal(await page.getByLabel('Developer contact').count(),0)}finally{await context.close()}
})
async function prepareScan(page) {await page.getByLabel('Target domain or URL').fill('fixture.example');await page.getByRole('checkbox',{name:'I confirm I am authorized to perform security testing on this domain'}).check()}

test('applications register, record retained authorization, and revoke through real API client',async()=>{
 const applications=[];const writes=[]
 const {context,page}=await fixture('/applications',scanResponder(applications,(pathname,request)=>{
  if(request.method()!=='POST')return
  const body=request.postDataJSON();writes.push({pathname,body})
  if(pathname==='/api/applications'){applications.push(application());return {id:'app-1'}}
  if(pathname==='/api/applications/app-1/approvals'){const recorded=approval(body);applications[0].approvals.push(recorded);return recorded}
  if(pathname==='/api/approvals/approval-valid/revoke'){applications[0].approvals[0].revoked_at=new Date().toISOString();return {revoked:true}}
 }))
 try{
  await page.getByText('No applications yet. Register an application first.').waitFor()
  await page.getByLabel('Application name',{exact:true}).fill('Fixture application')
  await page.getByLabel('Exact approved domain').fill('https://Fixture.Example/')
  await page.getByLabel('Developer contact').fill('developer@fixture.example')
  await page.getByRole('button',{name:'Register application',exact:true}).click()
  await page.getByLabel('Approved by',{exact:true}).fill('Developer')
  await page.getByLabel('Retained authorization reference').fill('retained/authorization')
  await page.getByLabel('Authorization document SHA-256').fill('a'.repeat(64))
  await page.getByRole('checkbox',{name:'headers',exact:true}).check()
  await page.getByLabel('Starts at (your local time)').fill('2026-01-01T10:00')
  await page.getByLabel('Expires at (your local time)').fill('2027-01-01T10:00')
  await page.getByRole('checkbox',{name:'I retained developer authorization'}).check()
  await page.getByRole('button',{name:'Record approval attestation',exact:true}).click()
  await page.getByRole('button',{name:'Revoke this approval'}).click()
  await page.getByText('Revoked',{exact:true}).waitFor()
  assert.deepEqual(writes[0],{pathname:'/api/applications',body:{name:'Fixture application',domain:'fixture.example',developer_contact:'developer@fixture.example'}})
  assert.equal(writes[1].body.operator_attested,true);assert.deepEqual(writes[1].body.modules,['headers']);assert.equal(writes[1].body.evidence_sha256,'a'.repeat(64));assert.ok(Number.isFinite(Date.parse(writes[1].body.starts_at)))
  assert.equal(writes[2].pathname,'/api/approvals/approval-valid/revoke')
 }finally{await context.close()}
})

test('hosted assessment offers only current exact target and module approvals and sends approval_id',async()=>{
 const approvals=[approval(),approval({id:'expired',expires_at:new Date(Date.now()-1).toISOString()}),approval({id:'future',starts_at:new Date(Date.now()+3600000).toISOString()}),approval({id:'revoked',revoked_at:new Date().toISOString()}),approval({id:'unattested',operator_attested:false}),approval({id:'narrow',modules:['headers']})]
 let submitted
 const {context,page}=await fixture('/scan/new',scanResponder([application(approvals),{...application([approval({id:'other-domain'})]),id:'other-app',domain:'other.example'}],(pathname,request)=>{if(pathname==='/api/scan'){submitted=request.postDataJSON();return {job_id:'scan-created'}}}))
 try{
  await prepareScan(page);const select=page.getByLabel('Developer approval attestation');await select.locator('option[value="approval-valid"]').waitFor({state:'attached'})
  assert.deepEqual(await select.locator('option').evaluateAll(options=>options.map(o=>o.value)),['','approval-valid'])
  assert.equal(await page.getByRole('button',{name:'Begin Assessment'}).isDisabled(),true)
  await select.selectOption('approval-valid');await page.getByLabel('Target domain or URL').fill('other.example');assert.equal(await page.getByRole('button',{name:'Begin Assessment'}).isDisabled(),true)
  await page.getByLabel('Target domain or URL').fill('fixture.example');await select.selectOption('approval-valid');await page.getByRole('checkbox',{name:'I confirm I am authorized to perform security testing on this domain'}).check();await page.getByRole('button',{name:'Begin Assessment'}).click()
  await page.waitForURL('**/scan/scan-created/status');assert.deepEqual(submitted,{domain:'https://fixture.example/',authorization_policy:'managed',authorized:true,approval_id:'approval-valid',mode:'quick'})
 }finally{await context.close()}
})

test('approval discovery fails closed and refresh recovers to an empty state',async()=>{
 let unavailable=true
 const {context,page}=await fixture('/scan/new',scanResponder([],pathname=>pathname==='/api/applications'&&unavailable?{status:503,body:{detail:'Approvals unavailable'}}:undefined))
 try{await prepareScan(page);await page.getByRole('alert').filter({hasText:'Approvals unavailable'}).waitFor();assert.equal(await page.getByRole('button',{name:'Begin Assessment'}).isDisabled(),true);unavailable=false;await page.getByRole('button',{name:'Refresh approvals'}).click();await page.getByText('No current approval covers this exact target and assessment mode.').waitFor();assert.equal(await page.getByRole('button',{name:'Begin Assessment'}).isDisabled(),true)}finally{await context.close()}
})

test('retrying application discovery also recovers failed approval module discovery',async()=>{
 let unavailable=true
 const {context,page}=await fixture('/applications',scanResponder([application()],pathname=>pathname==='/api/scan/modules'&&unavailable?{status:503,body:{detail:'Modules unavailable'}}:undefined))
 try{await page.getByRole('alert').filter({hasText:'Unable to load assessment modules'}).waitFor();unavailable=false;await page.getByRole('button',{name:'Retry loading applications'}).click();await page.getByRole('checkbox',{name:'headers',exact:true}).waitFor()}finally{await context.close()}
})

test('full assessment preserves developer approval after target ownership clearance',async()=>{
 const submissions=[]
 const {context,page}=await fixture('/scan/new',scanResponder([application([approval()])],(pathname,request)=>{
  if(pathname==='/api/scan'){submissions.push(request.postDataJSON());return submissions.length===1?{status:403,body:{detail:{code:'TARGET_AUTHORIZATION_REQUIRED',target:'fixture.example'}}}:{job_id:'cleared-scan'}}
  if(pathname==='/api/verify/domain')return {verification_id:'challenge',meta_tag:'<meta>',file_path:'/proof',file_contents:'proof'}
  if(pathname==='/api/verify/domain/challenge/check')return {verified:true}
 }))
 try{await prepareScan(page);await page.getByRole('button',{name:'Full VAPT Scan'}).click();await page.getByLabel('Developer approval attestation').selectOption('approval-valid');await page.getByRole('checkbox',{name:'I confirm I am authorized to perform security testing on this domain'}).check();await page.getByRole('button',{name:'Begin Assessment'}).click();await page.getByRole('button',{name:'Verify Target',exact:true}).click();await page.waitForURL('**/scan/cleared-scan/status');assert.equal(submissions.length,2);assert.equal(submissions[1].approval_id,'approval-valid');assert.equal(submissions[1].mode,'full')}finally{await context.close()}
})
