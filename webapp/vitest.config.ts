import { defineConfig } from 'vitest/config'
import path from 'path'

export default defineConfig({
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
      // The example Core plugin's webapp part, outside this folder like every plugin's.
      '@core-plugin-example': path.resolve(__dirname, '../tests/fixtures/core_plugin_example/webapp'),
    },
    // For a file outside this folder, whose own path leads to no node_modules.
    dedupe: ['react', 'react-dom'],
  },
  test: {
    environment: 'jsdom',
    // Vitest's default exclude does not cover Next.js build output, so a stale
    // `next build` leaves duplicate *.test.* copies under .next/standalone that
    // get collected and run (against build artifacts). Never scan build output.
    // Nor a Core plugin's copy (core-plugin dev-link): its tests are vitest.private.config.ts's.
    exclude: ['**/node_modules/**', '**/dist/**', '**/.next/**', 'src/core-plugins/**'],
    css: { modules: { classNameStrategy: 'non-scoped' } },
    setupFiles: ['./vitest.setup.ts'],
    // React 19 strips `act` from the production build. The webapp container
    // bakes in NODE_ENV=production, so without this override every
    // render()-based test would fail with "React.act is not a function".
    env: { NODE_ENV: 'test' },
    // Coverage (memory-safe): keep --no-file-parallelism at the CLI (see the
    // `test` scripts in package.json); the box OOMs at default parallelism.
    // Needs @vitest/coverage-v8 (in devDependencies).
    coverage: {
      provider: 'v8',
      reporter: ['text-summary', 'text'],
      reportsDirectory: './coverage',
      include: ['src/**/*.{ts,tsx}'],
      exclude: [
        '**/node_modules/**', '**/.next/**', '**/*.config.*',
        '**/*.test.*', '**/*.d.ts', 'vitest.setup.ts',
        'src/**/*.stories.*',
      ],
    },
  },
})
