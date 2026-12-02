// Typed client for the VAPT backend. Every field name, endpoint, status code
// and query-param below is the exact wire contract from FRONTEND_INTEGRATION_SPEC
// Sections 3–4. All requests are same-origin (/api/*) and proxied server-side
// by next.config.mjs — the browser never calls the backend cross-origin.

// ── Enums ───────────────────────────────────────────────────────────────────
export type ScanStatus =
  | 'queued'
  | 'running'
  | 'analysing'
  | 'awaiting_user_decision'
  | 'complete'
  | 'failed'
  | 'cancelled'

export type ModuleStatus = 'queued' | 'running' | 'complete' | 'partial' | 'failed' | 'timeout' | 'skipped' | 'cancelled'

export type ScanDecisionAction = 'retry' | 'continue' | 'cancel'

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational'

// ── Module metadata ─────────────────────────────────────────────────────────
export interface ScanModuleInfo {
  execution_available?: boolean
  id: string
  label: string
  icon_hint: string
  description: string
}

// ── Scan creation ───────────────────────────────────────────────────────────
export interface AuthConfigWire {
  login_url: string
  username: string
  password: string
  username_field?: string
  password_field?: string
  logged_in_indicator?: string | null
  login_type?: 'auto' | 'form' | 'json'
  token_json_path?: string | null
  token_header?: string
  token_header_prefix?: string
}

export type ScanMode = 'quick' | 'full'

export interface ScanRequestBody {
  execution_profile?: 'bounded' | 'original'
  authorization_policy?: 'managed' | 'operator_confirmation'
  approval_id?: string
  domain: string
  authorized: boolean
  // 'quick' = passive-only assessment (no ownership needed); 'full' = active
  // VAPT (requires verified ownership in hosted mode). Omitted => backend
  // defaults to 'full' (open-source/local unchanged).
  mode?: ScanMode
  notes?: string
  auth?: AuthConfigWire
}

// Backend's structured 403 when a FULL scan targets an unverified domain.
export interface TargetAuthorizationRequired {
  code: 'TARGET_AUTHORIZATION_REQUIRED'
  target: string
  methods: ('meta_tag' | 'http_file')[]
  message: string
}

export function targetAuthorizationRequired(
  e: unknown,
): TargetAuthorizationRequired | null {
  if (e instanceof ApiError && e.status === 403) {
    const d = (e.body as { detail?: unknown })?.detail
    if (d && typeof d === 'object' && (d as { code?: string }).code === 'TARGET_AUTHORIZATION_REQUIRED') {
      return d as TargetAuthorizationRequired
    }
  }
  return null
}

export interface ScanResponse {
  job_id: string
  status: ScanStatus
  domain: string
  // Hosted queue only: 1-based place in line when accepted but waiting for
  // capacity. Absent/null for an immediately-started scan and for self-hosted.
  queue_position?: number | null
}

// ── Status ──────────────────────────────────────────────────────────────────
export interface ScanStatusResponse {
  execution_profile?: 'bounded' | 'original'
  module_descriptions?: Record<string, string>
  job_id: string
  domain: string
  status: ScanStatus
  progress: number
  started_at: string | null
  completed_at?: string | null
  modules: Record<string, ModuleStatus>
  module_errors?: Record<string, string> | null
  can_retry?: boolean | null
  // Hosted queue only (additive, safe to ignore): queue_position is the 1-based
  // place in line while waiting; waiting_for_capacity is true iff parked for a
  // slot. Both take the not-queued shape everywhere else.
  queue_position?: number | null
  waiting_for_capacity?: boolean
}

// ── Findings ────────────────────────────────────────────────────────────────
export interface ApiFinding {
  type?: string
  target?: string
  tool?: string
  found_by?: string[]
  details?: Record<string, unknown>
  provenance?: Record<string, unknown>
  title: string
  description?: string
  severity: Severity
  cvss_score: number
  cvss_vector?: string
  owasp_category?: string | null
  cve_reference?: string | null
  evidence: string
  remediation?: string
  priority?: number
  module: string
  // Optional confidence-verification fields — genuinely optional, may be absent.
  confidence?: 'confirmed' | 'probable' | 'unverified'
  verification_note?: string
}

export interface ModuleExecution {
  module: string
  status: string
  assessed?: string[]
  not_assessed?: string[]
  error?: string | null
  provenance?: Record<string, unknown> | null
  coverage?: unknown
  source?: unknown
  request_count?: number | null
  request_budget?: number | null
  tool_statuses?: Record<string, string>
  tool_images?: Record<string, string>
}

export interface FindingsResponse {
  module_execution?: ModuleExecution[]
  scan_metadata?: Record<string, unknown>
  incomplete_modules_warning?: string | null
  ai_unavailable?: boolean | null
  assessment_limited?: boolean | null
  executive_summary: string
  risk_score: number
  total_critical: number
  total_high: number
  total_medium: number
  total_low: number
  total_informational: number
  findings: ApiFinding[]
}

// ── Scans discovery list ────────────────────────────────────────────────────
export interface ScanListItem {
  job_id: string
  target: string
  status: ScanStatus
  created_at: string
  updated_at: string | null
  progress: number
  current_module: string | null
  overall_score: number | null
  awaiting_user_decision: boolean
  module_errors?: string[] | null
  modules_completed: number
  modules_total: number
}

export interface ScanListCounts {
  running: number
  awaiting_user_decision: number
  completed: number
  failed: number
  total: number
}

export interface ScanListResponse {
  scans: ScanListItem[]
  counts: ScanListCounts
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface ScanListParams {
  status?: string
  search?: string
  sort?: 'created_at' | 'updated_at' | 'status' | 'target'
  order?: 'asc' | 'desc'
  page?: number
  page_size?: number
}

// ── Error type ──────────────────────────────────────────────────────────────
export class ApiError extends Error {
  status: number
  body: unknown
  constructor(status: number, message: string, body?: unknown) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.body = body
  }
}

async function handle<T>(res: Response): Promise<T> {
  if (res.ok) {
    // 202 bodies (findings/report "still processing") are treated as errors by
    // callers that need a completed resource; here we only reach handle() for
    // endpoints where 2xx means a usable JSON body.
    if (res.status === 202) {
      const body = await res.json().catch(() => ({}))
      throw new ApiError(202, (body as { detail?: string }).detail || 'Not ready', body)
    }
    return (await res.json()) as T
  }
  let body: unknown = {}
  try {
    body = await res.json()
  } catch {
    body = {}
  }
  const detail =
    (body as { detail?: unknown }).detail ??
    (body as { message?: unknown }).message
  const message =
    typeof detail === 'string' && detail.length > 0 ? detail : `HTTP ${res.status}`
  throw new ApiError(res.status, message, body)
}

const jsonHeaders = { 'Content-Type': 'application/json' }

// ── Endpoints ───────────────────────────────────────────────────────────────
export async function submitScan(body: ScanRequestBody): Promise<ScanResponse> {
  const res = await fetch('/api/scan', {
    method: 'POST',
    headers: jsonHeaders,
    body: JSON.stringify(body),
  })
  // POST /api/scan returns 202 Accepted on success (the scan was created and
  // enqueued, or an existing duplicate is returned) — 202 here is NOT the
  // "resource not ready yet" meaning it has on /findings and /report, so it must
  // NOT go through handle()'s 202-throws path. Any 2xx carries a usable
  // ScanResponse body; only a non-2xx is a real error.
  if (res.ok) return (await res.json()) as ScanResponse
  let errBody: unknown = {}
  try {
    errBody = await res.json()
  } catch {
    errBody = {}
  }
  const detail =
    (errBody as { detail?: unknown }).detail ?? (errBody as { message?: unknown }).message
  const message =
    typeof detail === 'string' && detail.length > 0 ? detail : `HTTP ${res.status}`
  throw new ApiError(res.status, message, errBody)
}

export interface ScanCapabilities {
  execution_profile?: 'bounded' | 'original'
  modules: ScanModuleInfo[]
  credentialed_scans_available?: boolean
  authorization_policy: 'managed' | 'operator_confirmation'
  requires_operator_confirmation: boolean
  requires_developer_approval: boolean
  requires_domain_verification: boolean
  allows_lan_targets: boolean
}

export async function getScanCapabilities() {
  const res = await fetch('/api/scan/modules', { cache: 'no-store' })
  return handle<ScanCapabilities>(res)
}

export async function getScanModules(): Promise<ScanModuleInfo[]> {
  return (await getScanCapabilities()).modules ?? []
}

export async function getScans(params: ScanListParams = {}): Promise<ScanListResponse> {
  const qs = new URLSearchParams()
  if (params.status) qs.set('status', params.status)
  if (params.search) qs.set('search', params.search)
  if (params.sort) qs.set('sort', params.sort)
  if (params.order) qs.set('order', params.order)
  if (params.page) qs.set('page', String(params.page))
  if (params.page_size) qs.set('page_size', String(params.page_size))
  const res = await fetch(`/api/scans?${qs.toString()}`, { cache: 'no-store' })
  return handle<ScanListResponse>(res)
}

export async function getScanStatus(id: string): Promise<ScanStatusResponse> {
  const res = await fetch(`/api/scan/${id}/status`, { cache: 'no-store' })
  return handle<ScanStatusResponse>(res)
}

export async function postScanDecision(
  id: string,
  action: ScanDecisionAction,
): Promise<ScanStatusResponse> {
  const res = await fetch(`/api/scan/${id}/decision`, {
    method: 'POST',
    headers: jsonHeaders,
    body: JSON.stringify({ action }),
  })
  return handle<ScanStatusResponse>(res)
}

export async function getFindings(id: string): Promise<FindingsResponse> {
  const res = await fetch(`/api/scan/${id}/findings`, { cache: 'no-store' })
  return handle<FindingsResponse>(res)
}

export function reportPdfUrl(id: string): string {
  return `/api/scan/${id}/report`
}

// ── Hosted auth (only used by the private hosted frontend; backend gates it
//    behind REQUIRE_AUTH) ──────────────────────────────────────────────────
export interface OTPChallenge {
  email: string
  expires_in: number
  resend_in: number
}

export type AuthNextStep = 'verify_email' | 'verify_domain' | 'ready'

export interface AuthUser {
  id: string
  email: string
  email_verified: boolean
  has_verified_domain: boolean
  next_step: AuthNextStep
  scans_this_month: number
  scan_limit: number
}

export interface DomainChallenge {
  verification_id: string
  domain: string
  method: 'meta_tag' | 'http_file'
  token: string
  meta_tag: string
  file_path: string
  file_contents: string
  instructions: string
}

export interface DomainCheckResult {
  renewal_required?: boolean
  verified: boolean
  domain: string
  claim_key?: string | null
  expires_at?: string | null
  detail?: string | null
}

// Cookies are same-origin (Next proxies /api/* to the backend), so credentials
// ride along; 'include' is belt-and-suspenders for any direct-origin setup.
const authInit: RequestInit = { credentials: 'include', cache: 'no-store' }

async function postJson<T>(url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    ...authInit,
    method: 'POST',
    headers: jsonHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  return handle<T>(res)
}

export const signup = (email: string, password: string) =>
  postJson<OTPChallenge>('/api/auth/signup', { email, password })

export const verifyOtp = (email: string, code: string) =>
  postJson<AuthUser>('/api/auth/verify-otp', { email, code })

export const resendOtp = (email: string) =>
  postJson<OTPChallenge>('/api/auth/resend-otp', { email })

export const login = (email: string, password: string) =>
  postJson<AuthUser>('/api/auth/login', { email, password })

export const logout = () => postJson<{ ok: boolean }>('/api/auth/logout')

export interface AuthProviders {
  password: boolean
  google: boolean
  github: boolean
  /**
   * True on the hosted tier (REQUIRE_AUTH=true), false self-hosted. The only
   * reliable discriminator: google/github being false is ambiguous, because a
   * hosted instance with no OAuth app configured reports the same. Drives both
   * route guarding and whether the scan-mode toggle is offered.
   */
  require_auth: boolean
}

export async function getAuthProviders(): Promise<AuthProviders> {
  const res = await fetch('/api/auth/providers', authInit)
  return handle<AuthProviders>(res)
}

export async function getMe(): Promise<AuthUser | null> {
  const res = await fetch('/api/auth/me', authInit)
  if (res.status === 401) return null
  return handle<AuthUser>(res)
}

export const issueDomainChallenge = (domain: string, method: 'meta_tag' | 'http_file') =>
  postJson<DomainChallenge>('/api/verify/domain', { domain, method })

export const checkDomainChallenge = (verificationId: string) =>
  postJson<DomainCheckResult>(`/api/verify/domain/${verificationId}/check`)
export interface AssessmentApproval {
  id: string
  application_id: string
  approved_by: string
  evidence_reference: string
  evidence_sha256: string
  modules: string[]
  starts_at: string
  expires_at: string
  revoked_at: string | null
  operator_attested: boolean
}
export interface ApplicationRecord {
  id: string
  name: string
  domain: string
  developer_contact: string
  approvals: AssessmentApproval[]
}
export async function getApplications(): Promise<ApplicationRecord[]> {
  const response = await fetch('/api/applications', authInit)
  return (await handle<{applications: ApplicationRecord[]}>(response)).applications
}
export function createApplication(body: {name: string; domain: string; developer_contact: string}) {
  return postJson<{id: string}>('/api/applications', body)
}
export function recordApproval(applicationId: string, body: Omit<AssessmentApproval, 'id' | 'application_id' | 'revoked_at'>) {
  return postJson<AssessmentApproval>(`/api/applications/${applicationId}/approvals`, body)
}
export function revokeApproval(id: string) {
  return postJson(`/api/approvals/${id}/revoke`)
}
