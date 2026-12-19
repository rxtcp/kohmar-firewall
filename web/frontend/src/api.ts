export type Session = {
  user: string
  operator: boolean
  devices: string[]
  csrf: string
  csrf_header: string
}

export class HttpError extends Error {
  constructor(readonly status: number, message: string) { super(message) }
}

let authorization = ''
let session: Session | undefined

let refreshing: Promise<Session> | undefined

async function request(url: string, init?: RequestInit, retry = true): Promise<Response> {
  const headers = new Headers(init?.headers)
  if (authorization) headers.set('Authorization', authorization)
  if (session && init?.method && init.method !== 'GET') headers.set(session.csrf_header, session.csrf)
  const response = await fetch(url, { ...init, headers })
  if (retry && session && init?.method && init.method !== 'GET' &&
      response.status === 403 && response.headers.get('X-Kohmar-CSRF') === 'refresh') {
    // The CSRF filter stopped this request before it reached the controller.
    refreshing ??= api<Session>('/api/session').finally(() => { refreshing = undefined })
    session = await refreshing
    return request(url, init, false)
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    throw new HttpError(response.status, body?.message || `HTTP ${response.status}`)
  }
  return response
}

export async function api<T>(url: string, init?: RequestInit): Promise<T> {
  return (await request(url, init)).json()
}

export async function download(url: string, filename: string) {
  const blob = await (await request(url)).blob()
  const object = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = object
  anchor.download = filename
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(object), 1000)
}

export async function login(user: string, password: string): Promise<Session> {
  const bytes = new TextEncoder().encode(`${user}:${password}`)
  authorization = `Basic ${btoa(String.fromCharCode(...bytes))}`
  session = await api<Session>('/api/session')
  return session
}

export function json(body: unknown): RequestInit {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
