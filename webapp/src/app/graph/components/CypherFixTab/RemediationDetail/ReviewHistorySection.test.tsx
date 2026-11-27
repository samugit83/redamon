/**
 * The fix item shows the last CodeFix run's review history (CypherFix bug 8).
 *
 * The run stored a flat list of snake_case DiffBlock dumps, only when a PR
 * opened, and no component read `fileChanges`, so after a reload nobody could
 * see what had been proposed, accepted or rejected. The agent now writes files
 * that hold blocks on every ending (agentic/cypherfix_codefix/file_changes.py,
 * pinned by agentic/tests/test_codefix_review_history.py); a row an older run
 * stored is grouped as it is read.
 *
 * Run: npx vitest run src/app/graph/components/CypherFixTab/RemediationDetail/ReviewHistorySection.test.tsx
 */
import { describe, test, expect, afterEach, vi } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'
import { fileChangesOf, type Remediation } from '@/lib/cypherfix-types'
import { ReviewHistorySection } from './ReviewHistorySection'

function remediation(fileChanges: unknown): Remediation {
  return {
    id: 'r1', projectId: 'p1', title: 'Fix', description: '', severity: 'high', priority: 1,
    category: 'vulnerability', remediationType: 'code_fix', affectedAssets: [], affectedAssetCount: 0,
    cvssScore: null, cveIds: [], cweIds: [], capecIds: [], evidence: '', attackChainPath: '',
    exploitAvailable: false, cisaKev: false, solution: '', fixComplexity: 'medium',
    estimatedFiles: 0, targetRepo: '', targetBranch: 'main', fixBranch: '', prUrl: '',
    prStatus: 'none', status: 'pending', agentSessionId: '', agentNotes: '',
    fileChanges: fileChanges as Remediation['fileChanges'], createdAt: '', updatedAt: '',
  }
}

/** Exactly what serialize_file_changes writes for an accepted, a pending and a rejected block. */
const GROUPED = [
  {
    filePath: 'app/handlers/login.py', language: 'python', blocks: [
      { id: 'block-1', oldCode: "q = f\"SELECT * FROM users WHERE name='{name}'\"", newCode: 'q = "SELECT * FROM users WHERE name=%s"',
        status: 'accepted', description: 'parameterise the query', startLine: 10, endLine: 10 },
      { id: 'block-3', oldCode: 'return q', newCode: 'return q, (name,)', status: 'pending', description: '',
        startLine: 12, endLine: 12 },
    ],
  },
  {
    filePath: 'lib/db.py', language: 'python', blocks: [
      { id: 'block-2', oldCode: 'cursor.execute(q)', newCode: 'cursor.execute(q % name)', status: 'rejected',
        description: '', startLine: 7, endLine: 7 },
    ],
  },
]

/** What a run stored before the history was grouped: `[b.model_dump() for b in diff_blocks]`. */
const FLAT = [
  { block_id: 'block-1', file_path: 'app/handlers/login.py', language: 'python', old_code: 'q = a + name',
    new_code: 'q = a', context_before: '', context_after: '', start_line: 4, end_line: 4,
    description: '', status: 'accepted' },
  { block_id: 'block-2', file_path: 'lib/db.py', language: 'python', old_code: 'run(q)',
    new_code: 'run(q, args)', context_before: '', context_after: '', start_line: 9, end_line: 9,
    description: 'pass the arguments', status: 'rejected' },
  { block_id: 'block-3', file_path: 'app/handlers/login.py', language: 'python', old_code: '',
    new_code: '# checked', context_before: '', context_after: '', start_line: 1, end_line: 1,
    description: '', status: 'pending' },
]

afterEach(cleanup)

describe('the review history section', () => {
  test('the grouped shape shows each file, each block, its diff and its decision', () => {
    render(<ReviewHistorySection remediation={remediation(GROUPED)} />)
    expect(screen.getByText('Review history')).toBeInTheDocument()
    expect(screen.getByText('3 blocks proposed in 2 files: 1 accepted, 1 rejected, 1 not reviewed')).toBeInTheDocument()
    expect(screen.getByText('app/handlers/login.py')).toBeInTheDocument()
    expect(screen.getByText('lib/db.py')).toBeInTheDocument()
    expect(screen.getByText('Accepted')).toBeInTheDocument()
    expect(screen.getByText('Rejected')).toBeInTheDocument()
    expect(screen.getByText('Not reviewed')).toBeInTheDocument()
    expect(screen.getByText("q = f\"SELECT * FROM users WHERE name='{name}'\"")).toBeInTheDocument()
    expect(screen.getByText('q = "SELECT * FROM users WHERE name=%s"')).toBeInTheDocument()
    expect(screen.getByText('cursor.execute(q % name)')).toBeInTheDocument()
    expect(screen.getByText('Lines 10-10')).toBeInTheDocument()
    expect(screen.getByText('parameterise the query')).toBeInTheDocument()
  })

  test('an old flat row still renders, grouped by file', () => {
    render(<ReviewHistorySection remediation={remediation(FLAT)} />)
    expect(screen.getByText('3 blocks proposed in 2 files: 1 accepted, 1 rejected, 1 not reviewed')).toBeInTheDocument()
    expect(screen.getAllByText('app/handlers/login.py')).toHaveLength(1)
    expect(screen.getAllByText('lib/db.py')).toHaveLength(1)
    expect(screen.getByText('q = a + name')).toBeInTheDocument()
    expect(screen.getByText('run(q, args)')).toBeInTheDocument()
    expect(screen.getByText('# checked')).toBeInTheDocument()
    expect(screen.getByText('pass the arguments')).toBeInTheDocument()
    expect(screen.getByText('Lines 9-9')).toBeInTheDocument()
  })

  test('a cut block shows where it was cut', () => {
    const cut = 'x'.repeat(40) + '\n… [2,500 more characters not kept]'
    render(<ReviewHistorySection remediation={remediation([
      { filePath: 'big.py', language: 'python', blocks: [{ id: 'b', oldCode: cut, newCode: 'y', status: 'accepted' }] },
    ])} />)
    expect(screen.getByText('… [2,500 more characters not kept]')).toBeInTheDocument()
    expect(screen.getByText('1 block proposed in 1 file: 1 accepted, 0 rejected, 0 not reviewed')).toBeInTheDocument()
  })

  test('two blocks with one id both render, with no key clash', () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      render(<ReviewHistorySection remediation={remediation([{ filePath: 'a.py', language: 'python', blocks: [
        { id: 'dup', oldCode: 'first old', newCode: 'first new', status: 'accepted' },
        { id: 'dup', oldCode: 'second old', newCode: 'second new', status: 'rejected' },
      ] }])} />)
      expect(screen.getByText('first new')).toBeInTheDocument()
      expect(screen.getByText('second new')).toBeInTheDocument()
      expect(errors.mock.calls.flat().join(' ')).not.toMatch(/same key/)
    } finally {
      errors.mockRestore()
    }
  })

  test('blocks the history did not keep are counted, per file and in the summary', () => {
    render(<ReviewHistorySection remediation={remediation([
      { filePath: 'old.py', language: 'python', blocks: [], omittedBlocks: 5 },
      { ...GROUPED[0], omittedBlocks: 1 },
    ])} />)
    expect(screen.getByText(
      '8 blocks proposed in 2 files: 1 accepted, 0 rejected, 1 not reviewed, 6 not kept (the history keeps accepted and newer blocks first)',
    )).toBeInTheDocument()
    expect(screen.getByText('old.py')).toBeInTheDocument()
    expect(screen.getByText('5 more blocks in this file were not kept.')).toBeInTheDocument()
    expect(screen.getByText('1 more block in this file was not kept.')).toBeInTheDocument()
  })

  test.each([
    ['no history', []],
    ['a null column', null],
    ['entries of neither shape', [{ foo: 1 }, 'text', 3, { filePath: 'a.py', blocks: [] }]],
  ])('%s renders nothing', (_name, value) => {
    const { container } = render(<ReviewHistorySection remediation={remediation(value)} />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('fileChangesOf', () => {
  test('reads the grouped shape as written', () => {
    expect(fileChangesOf(GROUPED)).toEqual(GROUPED.map((file) => ({
      ...file,
      blocks: file.blocks.map(({ description, ...block }) => (description ? { ...block, description } : block)),
    })))
  })

  test('groups an old flat row by file, in the order the run touched each file', () => {
    expect(fileChangesOf(FLAT)).toEqual([
      { filePath: 'app/handlers/login.py', language: 'python', blocks: [
        { id: 'block-1', oldCode: 'q = a + name', newCode: 'q = a', status: 'accepted', startLine: 4, endLine: 4 },
        { id: 'block-3', oldCode: '', newCode: '# checked', status: 'pending', startLine: 1, endLine: 1 },
      ] },
      { filePath: 'lib/db.py', language: 'python', blocks: [
        { id: 'block-2', oldCode: 'run(q)', newCode: 'run(q, args)', status: 'rejected',
          description: 'pass the arguments', startLine: 9, endLine: 9 },
      ] },
    ])
  })

  test('an unknown status reads as not reviewed, and bad fields as empty', () => {
    expect(fileChangesOf([{ filePath: 'a.py', language: 'python', blocks: [
      { id: 7, oldCode: null, newCode: 'n', status: 'approved', startLine: -3, endLine: 2.5 },
    ] }])).toEqual([
      { filePath: 'a.py', language: 'python', blocks: [{ id: '', oldCode: '', newCode: 'n', status: 'pending' }] },
    ])
  })

  test('reads the count of blocks not kept, and ignores one that is not a positive integer', () => {
    expect(fileChangesOf([
      { filePath: 'gone.py', language: 'python', blocks: [], omittedBlocks: 4 },
      { filePath: 'bad.py', language: 'python', blocks: [], omittedBlocks: -2 },
      { filePath: 'odd.py', language: 'python', blocks: [], omittedBlocks: '3' },
      { filePath: 'half.py', language: 'python', blocks: [], omittedBlocks: 1.5 },
    ])).toEqual([{ filePath: 'gone.py', language: 'python', blocks: [], omittedBlocks: 4 }])
  })

  test('anything that is not a list is no history', () => {
    for (const raw of [undefined, null, {}, 'x', 1]) expect(fileChangesOf(raw)).toEqual([])
  })
})
