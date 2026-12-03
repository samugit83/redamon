// `npm run lint`. Next 16 removed `next lint`, so ESLint runs directly on Next's own flat
// configs (core web vitals + TypeScript), the ones `next lint` applied.
import { defineConfig, globalIgnores } from 'eslint/config'
import nextVitals from 'eslint-config-next/core-web-vitals'
import nextTs from 'eslint-config-next/typescript'

// Streams and uploads are not reads a cache can hold: their fetch lives as long as the answer
// streams or the body uploads, and an effect is where they start and stop. A module whose only job
// is one of them is listed here, or named after it.
const STREAMS_AND_UPLOADS = [
  '**/*{Stream,Upload}*.{ts,tsx}',
  // The Navigator's answer is read as a stream and stopped when the panel unmounts.
  'src/components/navigator/useNavigatorChat.ts',
  'src/components/roe/roeClient.ts',
  'src/components/plugins/OfflineInstallDialog.tsx',
  'src/app/projects/ImportModal.tsx',
]

export default defineConfig([
  ...nextVitals,
  ...nextTs,
  {
    // Test doubles: mocks are typed loosely on purpose, and the small components a test
    // renders inline need no display name.
    files: ['**/*.test.ts', '**/*.test.tsx', '**/__testing__/**'],
    rules: {
      '@typescript-eslint/no-explicit-any': 'off',
      'react/display-name': 'off',
    },
  },
  {
    // CommonJS has no import statement: require() is how these files load modules.
    files: ['**/*.cjs'],
    rules: { '@typescript-eslint/no-require-imports': 'off' },
  },
  {
    // A read started by an effect has no cache, no shared request and no abort on a fast switch;
    // reads go through useQuery with a key from src/lib/queryKeys.ts. A warning, so the reads not
    // moved yet do not fail the build, and a new one shows up in review.
    files: ['src/app/**/*.{ts,tsx}', 'src/components/**/*.{ts,tsx}'],
    ignores: ['**/*.test.ts', '**/*.test.tsx', '**/__testing__/**', ...STREAMS_AND_UPLOADS],
    rules: {
      'no-restricted-syntax': ['warn', {
        selector:
          "CallExpression:matches([callee.name=/^use(Layout)?Effect$/], [callee.property.name=/^use(Layout)?Effect$/]) " +
          "CallExpression:matches([callee.name='fetch'], [callee.object.name='window'][callee.property.name='fetch'])",
        message:
          'fetch inside an effect: read with useQuery and a key from src/lib/queryKeys.ts. ' +
          'A stream or an upload is allowlisted in eslint.config.mjs (STREAMS_AND_UPLOADS).',
      }],
    },
  },
  globalIgnores(['.next/**', 'out/**', 'build/**', 'coverage/**', 'next-env.d.ts']),
])
