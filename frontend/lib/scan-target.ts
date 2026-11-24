const DOMAIN_RE =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/

// Parity with the live backend: public IPv4 literals are accepted; private /
// loopback / link-local ranges are rejected client-side.
function isPublicIpv4(v: string): boolean {
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (!m) return false
  const o = m.slice(1).map(Number)
  if (o.some((n) => n > 255)) return false
  const [a, b] = o
  if (a === 10 || a === 127 || a === 0) return false
  if (a === 192 && b === 168) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 169 && b === 254) return false
  if (a >= 224 || (a === 100 && b >= 64 && b <= 127)) return false
  if (a === 198 && (b === 18 || b === 19)) return false
  return true
}

// Hostnames that resolve to the local machine or a private network. DOMAIN_RE
// alone accepted these (`foo.localhost` matched: labels + an alphabetic TLD), so
// the request was dispatched and only the backend refused it. The product claims
// private ranges are refused BEFORE a job is queued, so the client must hold the
// same line rather than leaving it to the server.
const BLOCKED_HOSTNAMES = ['localhost']
const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa']

function isBlockedHostname(v: string): boolean {
  const h = v.toLowerCase().replace(/\.$/, '') // tolerate a trailing FQDN dot
  return BLOCKED_HOSTNAMES.includes(h) || BLOCKED_SUFFIXES.some((sfx) => h.endsWith(sfx))
}

// IPv6 loopback (::1), unspecified (::), link-local (fe80::/10) and unique-local
// (fc00::/7). Bare IPv6 is not an accepted target today; this is a guard against
// it ever becoming one silently.
function isBlockedIpv6(v: string): boolean {
  const h = v.toLowerCase().replace(/^\[|\]$/g, '')
  if (!h.includes(':')) return false
  return h === '::1' || h === '::' || h.startsWith('fe80:') || /^f[cd][0-9a-f]{2}:/.test(h)
}

export function normalizeTargetInput(v: string): string {
  const input = v.trim()
  if (!input || /[\x00-\x1f\x7f\\#]/.test(v) || input.length > 4096) return ''

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(input) &&
      !/^https?:\/\//i.test(input)) return ''

  try {
    const raw = /^https?:\/\//i.test(input) ? input : `https://${input}`
    const parts = raw.match(/^https?:\/\/([^/?#]+)([^?#]*)(\?[^#]*)?$/i)
    if (!parts) return ''
    let path = parts[2] || '/'
    for (let i = 0; i < 8; i++) {
      if (/%(?![0-9a-f]{2})|%2f|%5c/i.test(path) || path.split('/').some(p => p === '.' || p === '..') || /[\\\x00-\x1f]/.test(path) || path.includes('//')) return ''
      const decoded = decodeURIComponent(path)
      if (decoded === path) break
      if (i === 7) return ''
      path = decoded
    }
    const url = new URL(raw)

    if (url.username || url.password) return ''

    const host = url.hostname.toLowerCase().replace(/\.$/, '')
    const explicitPort = parts[1].match(/:(\d+)$/)?.[1]
    if ((explicitPort !== undefined && Number(explicitPort) === 0) || parts[1].endsWith(':')) return ''
    const wireEncoding = (part: string) => part.replace(/%[0-9a-f]{2}/gi, escaped => {
      const character = String.fromCharCode(parseInt(escaped.slice(1), 16))
      return /[A-Za-z0-9\-._~]/.test(character) ? character : escaped.toUpperCase()
    })
    return `${url.protocol}//${host}${explicitPort ? `:${Number(explicitPort)}` : ''}${wireEncoding(url.pathname || '/')}${wireEncoding(url.search)}`
  } catch {
    return ''
  }
}

export function targetHost(v: string): string {
  const url = normalizeTargetInput(v)
  return url ? new URL(url).hostname : ''
}

export function isValidTarget(v: string, allowsLan = false): boolean {
  const t = targetHost(v)
  if (allowsLan && t && t !== 'localhost' && !t.endsWith('.localhost') && !isBlockedIpv6(t)) {
    if (DOMAIN_RE.test(t)) return true
    const octets = t.split('.').map(Number)
    if (octets.length === 4 && octets.every(n => Number.isInteger(n) && n >= 0 && n <= 255) &&
      (octets[0] === 10 || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) || (octets[0] === 192 && octets[1] === 168))) return true
  }
  if (!t || isBlockedHostname(t) || isBlockedIpv6(t)) return false
  return DOMAIN_RE.test(t) || isPublicIpv4(t)
}
