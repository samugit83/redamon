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
