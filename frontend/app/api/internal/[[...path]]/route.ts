/** Reserve the capability API for direct trusted-proxy access to FastAPI. */
function deny() {
  return Response.json({ detail: 'Not found' }, { status: 404 })
}

export const GET = deny
export const POST = deny
export const PUT = deny
export const PATCH = deny
export const DELETE = deny
export const HEAD = deny
export const OPTIONS = deny
