/**
 * Stored-XSS hardening — GET /api/projects/[id]/reports/[reportId].
 *
 * Report HTML embeds target-influenced strings and is served inline, so the
 * response must block MIME sniffing and neutralize script execution with a
 * restrictive CSP.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

const mockRequireEffectiveUser = vi.fn()
const mockRequireProjectAccess = vi.fn()
const mockReportFindFirst = vi.fn()
const mockReadFile = vi.fn()
const mockUnlink = vi.fn()
const mockPrismaDelete = vi.fn()
const mockReportCount = vi.fn()

vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overEffectiveUser()))
vi.mock('@/lib/access', () => ({
  requireEffectiveUser: (...a: unknown[]) => mockRequireEffectiveUser(...a),
  requireProjectAccess: (...a: unknown[]) => mockRequireProjectAccess(...a),
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    report: {
      findFirst: (...a: unknown[]) => mockReportFindFirst(...a),
      count: (...a: unknown[]) => mockReportCount(...a),
      delete: (...a: unknown[]) => mockPrismaDelete(...a),
    },
  },
}))
// Only the async API is doubled: a synchronous read or unlink would reach the real fs, where
// /data/reports/r.html does not exist, and every answer below would change.
vi.mock('fs/promises', () => ({
  readFile: (...a: unknown[]) => mockReadFile(...a),
  unlink: (...a: unknown[]) => mockUnlink(...a),
}))

import { GET, DELETE } from './route'

const params = (id: string, reportId: string) => ({ params: Promise.resolve({ id, reportId }) })

beforeEach(() => {
  vi.clearAllMocks()
  mockRequireEffectiveUser.mockResolvedValue({ userId: 'u1', role: 'user' })
  mockRequireProjectAccess.mockResolvedValue(null) // allowed
  mockReportFindFirst.mockResolvedValue({
    id: 'r1', projectId: 'p1', filePath: '/data/reports/r.html', filename: 'r.html',
  })
  mockReadFile.mockResolvedValue(Buffer.from('<html><body>report</body></html>'))
  mockUnlink.mockResolvedValue(undefined)
  mockPrismaDelete.mockResolvedValue({})
  mockReportCount.mockResolvedValue(0)
})

describe('GET report — security headers', () => {
  test('serves the report with nosniff and a script-blocking CSP', async () => {
    const res = await GET(new NextRequest('http://x'), params('p1', 'r1'))
    expect(res.status).toBe(200)
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff')
    const csp = res.headers.get('Content-Security-Policy') || ''
    expect(csp).toContain("default-src 'none'")
    expect(csp).toContain("frame-ancestors 'none'")
    // no 'script-src' allowance -> scripts fall back to default-src 'none'
    expect(csp).not.toMatch(/script-src\s+[^;]*'unsafe-inline'/)
  })

  test('still enforces project ownership before serving', async () => {
    mockRequireProjectAccess.mockResolvedValue(NextResponse.json({ error: 'not found' }, { status: 404 }))
    const res = await GET(new NextRequest('http://x'), params('p1', 'r1'))
    expect(res.status).toBe(404)
    expect(mockReadFile).not.toHaveBeenCalled()
  })
})

describe('a failure says why, never with the server path (G-22, P-33)', () => {
  test('a file read error answers its errno, not the message naming the path', async () => {
    mockReadFile.mockRejectedValue(Object.assign(new Error("EACCES: permission denied, open '/data/reports/r.html'"), { code: 'EACCES' }))
    const res = await GET(new NextRequest('http://x'), params('p1', 'r1'))
    expect(res.status).toBe(500)
    expect(await res.json()).toEqual({ error: 'Download failed', code: 'EACCES' })
  })

  test.each(['ENOENT', 'ENOTDIR'])('a missing file (%s) keeps its specific 404 text', async (code) => {
    mockReadFile.mockRejectedValue(Object.assign(new Error(`${code}: /data/reports/r.html`), { code }))
    const res = await GET(new NextRequest('http://x'), params('p1', 'r1'))
    expect(res.status).toBe(404)
    expect(await res.json()).toEqual({ error: 'Report file not found on disk' })
  })

  test('a failed delete answers its code', async () => {
    mockReportFindFirst.mockRejectedValue(Object.assign(new Error('db'), { code: 'P1001' }))
    const res = await DELETE(new NextRequest('http://x', { method: 'DELETE' }), params('p1', 'r1'))
    expect(res.status).toBe(500)
    expect(await res.json()).toEqual({ error: 'Delete failed', code: 'P1001' })
  })
})

describe('the file is read and removed off the event loop (REP-2)', () => {
  test('the download answers the bytes the async read gave, with their length', async () => {
    const body = Buffer.from('<html><body>a report of example.com</body></html>')
    mockReadFile.mockResolvedValue(body)
    const res = await GET(new NextRequest('http://x'), params('p1', 'r1'))
    expect(mockReadFile).toHaveBeenCalledWith('/data/reports/r.html')
    expect(res.headers.get('Content-Length')).toBe(String(body.length))
    expect(Buffer.from(await res.arrayBuffer()).equals(body)).toBe(true)
  })

  test('a delete removes the file, then the row', async () => {
    const order: string[] = []
    mockUnlink.mockImplementation(async () => { order.push('file') })
    mockPrismaDelete.mockImplementation(async () => { order.push('row'); return {} })
    const res = await DELETE(new NextRequest('http://x', { method: 'DELETE' }), params('p1', 'r1'))
    expect(res.status).toBe(204)
    expect(mockUnlink).toHaveBeenCalledWith('/data/reports/r.html')
    expect(order).toEqual(['file', 'row'])
  })

  test('a file another report row still names is kept; only this row goes', async () => {
    mockReportCount.mockResolvedValue(1)
    const res = await DELETE(new NextRequest('http://x', { method: 'DELETE' }), params('p1', 'r1'))
    expect(res.status).toBe(204)
    expect(mockReportCount).toHaveBeenCalledWith({ where: { filePath: '/data/reports/r.html', NOT: { id: 'r1' } } })
    expect(mockUnlink).not.toHaveBeenCalled()
    expect(mockPrismaDelete).toHaveBeenCalledWith({ where: { id: 'r1' } })
  })

  test('a delete whose file is already gone still removes the row', async () => {
    mockUnlink.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))
    const res = await DELETE(new NextRequest('http://x', { method: 'DELETE' }), params('p1', 'r1'))
    expect(res.status).toBe(204)
    expect(mockPrismaDelete).toHaveBeenCalledWith({ where: { id: 'r1' } })
  })

  test('a delete the file system refuses keeps the row and answers its errno', async () => {
    mockUnlink.mockRejectedValue(Object.assign(new Error("EACCES: permission denied, unlink '/data/reports/r.html'"), { code: 'EACCES' }))
    const res = await DELETE(new NextRequest('http://x', { method: 'DELETE' }), params('p1', 'r1'))
    expect(res.status).toBe(500)
    expect(await res.json()).toEqual({ error: 'Delete failed', code: 'EACCES' })
    expect(mockPrismaDelete).not.toHaveBeenCalled()
  })
})
