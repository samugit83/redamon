/**
 * The example Core plugin's webapp part, which vitest.config.ts finds in the repository's
 * tests/ folder. Declared here because the image build type-checks this folder without it.
 */
declare module '@core-plugin-example/index' {
  export default function register(hooks: import('@/lib/coreHooks/webapp').WebappHooks): void
}
declare module '@core-plugin-example/server' {
  export default function register(hooks: import('@/lib/coreHooks/server').ServerHooks): void
}
declare module '@core-plugin-example/app/api/example-core-plugin/[projectId]/job/route' {
  type Route = (request: import('next/server').NextRequest, context: { params: Promise<{ projectId: string }> }) => Promise<Response>
  export const GET: Route
  export const POST: Route
}
declare module '@core-plugin-example/app/api/example-core-plugin/[projectId]/job/stop/route' {
  export const POST: (request: import('next/server').NextRequest, context: { params: Promise<{ projectId: string }> }) => Promise<Response>
}
