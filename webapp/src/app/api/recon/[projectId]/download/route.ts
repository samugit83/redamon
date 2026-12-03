import { NextRequest, NextResponse } from 'next/server'
import { requireLevel, requirePermission } from '@/lib/authz/guards'
import { internalError } from '@/lib/routeErrors'
import { readFile } from 'fs/promises'
import { existsSync } from 'fs'
import path from 'path'

// Path to recon output directory (mounted volume or local path)
const RECON_OUTPUT_PATH = process.env.RECON_OUTPUT_PATH || '/data/recon-output'

interface RouteParams {
  params: Promise<{ projectId: string }>
}

export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { projectId } = await params
    const auth = await requirePermission(request, 'recon:read', { projectId })
    if (auth instanceof NextResponse) return auth
    // A raw output (the recon output): a read share needs Raw data & files (step 4.7).
    const raw = requireLevel(auth, 'R*')
    if (raw) return raw

    // projectId names a project the access check found, so it is an id, never a path.
    const jsonFileName = `recon_${projectId}.json`
    const jsonFilePath = path.join(RECON_OUTPUT_PATH, jsonFileName)

    // Check if file exists
    if (!existsSync(jsonFilePath)) {
      return NextResponse.json(
        { error: 'Recon data not found. Run a reconnaissance first.' },
        { status: 404 }
      )
    }

    // Read the file
    const fileContent = await readFile(jsonFilePath, 'utf-8')

    // Return as downloadable JSON
    return new NextResponse(fileContent, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Content-Disposition': `attachment; filename="${jsonFileName}"`,
        'Cache-Control': 'no-cache',
      },
    })

  } catch (error) {
    return internalError(error, 'Failed to read the recon data', { log: 'Error downloading recon data' })
  }
}

// Also support HEAD request to check if data exists
export async function HEAD(request: NextRequest, { params }: RouteParams) {
  try {
    const { projectId } = await params
    const auth = await requirePermission(request, 'recon:read', { projectId })
    if (auth instanceof NextResponse) return auth
    const raw = requireLevel(auth, 'R*')
    if (raw) return raw

    const jsonFilePath = path.join(RECON_OUTPUT_PATH, `recon_${projectId}.json`)

    if (!existsSync(jsonFilePath)) {
      return new NextResponse(null, { status: 404 })
    }

    return new NextResponse(null, { status: 200 })

  } catch {
    return new NextResponse(null, { status: 500 })
  }
}
