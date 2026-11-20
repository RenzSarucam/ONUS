'use client'

import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { FormEvent, useState } from 'react'
import { login, signup, verifyOtp, resendOtp } from '@/lib/api'
import { safeNextPath } from '@/lib/format'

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
  return <main className="mx-auto max-w-md p-6">
    <h1 className="mb-4 text-2xl">{label}</h1>
    <form onSubmit={submit} className="grid gap-4">
      <label>Email<input className="block w-full" type="email" required readOnly={verify}
        autoComplete="email" value={email} onChange={e => setEmail(e.target.value)} /></label>
      {verify ? <label>Verification code<input className="block w-full" required pattern="[0-9]{6}"
        autoComplete="one-time-code" inputMode="numeric" value={code} onChange={e => setCode(e.target.value)} /></label>
        : <label>Password<input className="block w-full" required type="password" value={password}
          autoComplete={register ? 'new-password' : 'current-password'} onChange={e => setPassword(e.target.value)} /></label>}
      <button type="submit" disabled={busy}>{label}</button>
      {verify && <button type="button" disabled={busy} onClick={resend}>Resend code</button>}
      <p role="status">{feedback}</p>
    </form>
    <Link href={register ? '/sign-in' : '/sign-up'}>{register ? 'Sign in' : 'Create account'}</Link>
  </main>
}
