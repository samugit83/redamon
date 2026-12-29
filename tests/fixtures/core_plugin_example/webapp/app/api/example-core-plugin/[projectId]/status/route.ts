import { NextResponse, type NextRequest } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'

export async function GET(request: NextRequest, { params }: { params: Promise<{ projectId: string }> }) {
  const { projectId } = await params
  const auth = await requirePermission(request, 'recon:read', { projectId })
  if (auth instanceof NextResponse) return auth
  return NextResponse.json({ installed: true, projectId })
}
