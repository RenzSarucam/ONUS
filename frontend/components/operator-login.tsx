'use client'

import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { FormEvent, useState } from 'react'
import { login, signup, verifyOtp, resendOtp } from '@/lib/api'
import { safeNextPath } from '@/lib/format'
import { OnusMark } from './ui'
import { ShieldCheck } from 'lucide-react'

export function OperatorLogin({ register = false }: { register?: boolean }) {
  const router = useRouter()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [verify, setVerify] = useState(false)
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState('')
  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setFeedback('')
    try {
      if (verify) await verifyOtp(email, code)
      else if (register) {
        await signup(email, password)
        setPassword('')
        setVerify(true)
        return
      } else if (!(await login(email, password)).email_verified) {
        setPassword('')
        setVerify(true)
        return
      }
      router.replace(safeNextPath(new URLSearchParams(window.location.search).get('next')))
    } catch (error) {
      setFeedback(error instanceof Error ? error.message : 'Authentication failed')
    } finally {
      setBusy(false)
    }
  }
  async function resend() {
    setBusy(true)
    try {
      await resendOtp(email)
      setFeedback('Check your mailbox for the new code.')
    } catch {
      setFeedback('Unable to send a new code. Try again after the cooldown.')
    } finally {
      setBusy(false)
    }
  }
  const label = verify ? 'Verify email' : register ? 'Create account' : 'Sign in'
  return <main className="operator-auth">
    <section className="operator-auth-card" aria-labelledby="operator-login-title">
      <Link href="/" aria-label="ONUS home" className="mb-8 inline-flex items-center gap-3">
        <OnusMark className="h-10 w-10 text-accent" />
        <span className="text-lg font-semibold tracking-[0.16em]">ONUS</span>
      </Link>
      <p className="signage mb-2 text-[10px] text-accent">Operator access</p>
      <h1 id="operator-login-title" className="mb-2 text-[28px] font-semibold tracking-tight">{label}</h1>
      <p className="mb-7 text-[13px] leading-relaxed text-ink-dim">{verify ? 'Enter the six-digit code sent to your email.' : register ? 'Create your operator account to access approved assessments.' : 'Access your applications, assessment history and security reports.'}</p>
      <form onSubmit={submit} className="grid gap-4">
        <label>Email<input className="block w-full" type="email" required readOnly={verify}
          autoComplete="email" value={email} onChange={e => setEmail(e.target.value)} /></label>
        {verify ? <label>Verification code<input className="block w-full font-mono" required pattern="[0-9]{6}"
          autoComplete="one-time-code" inputMode="numeric" value={code} onChange={e => setCode(e.target.value)} /></label>
          : <label>Password<input className="block w-full" required type="password" value={password}
            autoComplete={register ? 'new-password' : 'current-password'} onChange={e => setPassword(e.target.value)} /></label>}
        <button type="submit" disabled={busy} className="mt-2 min-h-11 rounded-md bg-accent px-4 py-3 text-sm font-semibold text-on-accent transition-colors hover:bg-accent-soft disabled:cursor-not-allowed disabled:opacity-50">{busy ? 'Please wait?' : label}</button>
        {verify && <button type="button" disabled={busy} onClick={resend} className="min-h-11 rounded-md border border-line-strong text-sm text-ink-dim hover:text-ink">Resend code</button>}
        <p role="status" className="break-words text-[13px] leading-relaxed text-high">{feedback}</p>
      </form>
      <Link className="mt-4 inline-block text-sm text-accent underline underline-offset-4" href={register ? '/sign-in' : '/sign-up'}>{register ? 'Sign in' : 'Create account'}</Link>
      <div className="mt-8 flex items-center gap-2 border-t border-line pt-5 text-[11px] text-ink-faint"><ShieldCheck aria-hidden className="h-4 w-4 shrink-0" />Authorized security assessments</div>
    </section>
  </main>
}
