export type Session = {
  user: string
  operator: boolean
  administrator?: boolean
  devices: string[]
  csrf: string
  csrf_header: string
}

export class HttpError extends Error {
  constructor(readonly status: number, message: string, readonly reason?: string, readonly field?: string) { super(message) }
}

let session: Session | undefined
let refreshing: Promise<Session> | undefined

async function request(url: string, init?: RequestInit, retry = true): Promise<Response> {
  const headers = new Headers(init?.headers)
  if (session && init?.method && init.method !== 'GET') headers.set(session.csrf_header, session.csrf)
  const response = await fetch(url, { ...init, headers })
  if (retry && session && init?.method && init.method !== 'GET' &&
      response.status === 403 && response.headers.get('X-Kohmar-CSRF') === 'refresh') {
    // The CSRF filter stopped this request before it reached the controller.
    await loadSession()
    return request(url, init, false)
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    throw new HttpError(response.status, body?.message || body?.detail || `HTTP ${response.status}`, body?.reason, body?.field)
  }
  return response
}

export async function api<T>(url: string, init?: RequestInit): Promise<T> {
  return (await request(url, init)).json()
}

export async function apiBytes(url: string, init?: RequestInit): Promise<ArrayBuffer> {
  return (await request(url, init)).arrayBuffer()
}

export function subscribe(device:string) {
  return new EventSource('/api/devices/' + encodeURIComponent(device) + '/stream')
}

export async function download(url: string, filename: string) {
  const blob = await (await request(url)).blob()
  saveBlob(blob,filename)
}

export function saveBlob(blob:Blob,filename:string) {
  const object = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = object
  anchor.download = filename
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(object), 1000)
}

export async function loadSession(): Promise<Session> {
  refreshing ??= api<Session>('/api/session').finally(() => { refreshing = undefined })
  session = await refreshing
  return session
}

export function json(body: unknown): RequestInit {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}


export function studyStream(id: string) {
  return new EventSource('/api/experiments/interaction/studies/' + encodeURIComponent(id) + '/stream')
}
