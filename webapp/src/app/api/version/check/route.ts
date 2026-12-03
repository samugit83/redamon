import { versionCheck } from './versionCheck'

export async function GET() {
  return Response.json(await versionCheck(), {
    headers: { 'Cache-Control': 'no-store' },
  })
}
