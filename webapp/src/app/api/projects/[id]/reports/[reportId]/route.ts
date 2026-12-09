import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { readFile, unlink } from 'fs/promises'
import { requireLevel, requirePermission } from '@/lib/authz/guards'
import { reportMayHoldStepContent } from '@/lib/report/stepContent'
import { internalError } from '@/lib/routeErrors'

interface RouteParams {
  params: Promise<{ id: string; reportId: string }>
}

/** The report's file is gone (a cleared volume, a removed directory) while its row stayed. */
function isMissing(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code
  return code === 'ENOENT' || code === 'ENOTDIR'
}

/** GET /api/projects/{id}/reports/{reportId} - Download report HTML */
export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { id, reportId } = await params

    const auth = await requirePermission(request, 'reports:read', { projectId: id })
    if (auth instanceof NextResponse) return auth

    const report = await prisma.report.findFirst({
      where: { id: reportId, projectId: id },
    })
    if (!report) {
      return NextResponse.json({ error: 'Report not found' }, { status: 404 })
    }
    // A report that holds fireteam step content, or predates the record of it, is raw data.
    if (reportMayHoldStepContent(report.metrics)) {
      const raw = requireLevel(auth, 'R*')
      if (raw) return raw
    }

    // Off the event loop: a report is a whole HTML document, and one thread serves every request.
    const fileBuffer = await readFile(report.filePath).catch((err: unknown) => {
      if (isMissing(err)) return null
      throw err
    })
    if (!fileBuffer) return NextResponse.json({ error: 'Report file not found on disk' }, { status: 404 })

    // Report HTML is template-generated but embeds target-influenced strings,
    // so serve it defensively: block MIME sniffing and neutralize any stored
    // XSS with a restrictive CSP (no scripts, no framing, no external loads).
    // Reports are static HTML + inline styles, so this does not affect
    // legitimate rendering.
    return new Response(fileBuffer, {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Disposition': `inline; filename="${report.filename}"`,
        'Content-Length': String(fileBuffer.length),
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy':
          "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      },
    })
  } catch (error) {
    // An fs message names the report's path on the server; its errno (EACCES,
    // EISDIR) says the same thing without it.
    return internalError(error, 'Download failed', { log: 'Download report failed' })
  }
}

/** DELETE /api/projects/{id}/reports/{reportId} - Delete report (file + DB) */
export async function DELETE(request: NextRequest, { params }: RouteParams) {
  try {
    const { id, reportId } = await params

    const auth = await requirePermission(request, 'reports:delete', { projectId: id })
    if (auth instanceof NextResponse) return auth

    const report = await prisma.report.findFirst({
      where: { id: reportId, projectId: id },
    })
    if (!report) {
      return NextResponse.json({ error: 'Report not found' }, { status: 404 })
    }

    // A report imported before each one got its own file can share it with
    // another project's report: the file goes only with the last row naming it.
    const sharers = await prisma.report.count({
      where: { filePath: report.filePath, NOT: { id: report.id } },
    })
    if (sharers === 0) {
      try {
        await unlink(report.filePath)
      } catch (err) {
        if (!isMissing(err)) throw err
      }
    }

    // Delete DB row
    await prisma.report.delete({ where: { id: reportId } })

    return new Response(null, { status: 204 })
  } catch (error) {
    return internalError(error, 'Delete failed', { log: 'Delete report failed' })
  }
}
