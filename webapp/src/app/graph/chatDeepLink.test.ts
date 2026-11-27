/**
 * "Open chat" on an agent finding, wired through the graph page (source-level,
 * like the page's other deep-link wiring tests: mounting /graph needs
 * providers and live data):
 *   - ?chat=<session id> is read inside the deep-link effect, after the
 *     wrong-project early return, hands the session to the drawer and drops
 *     the parameter;
 *   - the drawer gets the pending open and its consumer;
 *   - the Node Inspector and the Priority Board get the same opener, gated on
 *     the viewer's own sessions; the Node Inspector gets none on a past version.
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const page = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')

describe('?chat=', () => {
  test('is read inside the deep-link effect, after the wrong-project early return', () => {
    const effect = page.slice(page.indexOf("const urlProjectId = searchParams.get('project')"))
    const guard = effect.indexOf('if (urlProjectId && urlProjectId !== projectId) return')
    const chat = effect.indexOf('const chatLink = parseChatDeepLink(searchParams)')
    expect(guard).toBeGreaterThanOrEqual(0)
    expect(chat).toBeGreaterThan(guard)
    const branch = effect.slice(chat, chat + 240)
    expect(branch).toContain('handleOpenChatRef.current(chatLink)')
    expect(branch).toContain('router.replace(`/graph?project=${projectId}`)')
  })

  test('opening a chat hands the session to the drawer and opens it; a refused agent only opens the drawer', () => {
    const fn = page.slice(page.indexOf('const handleOpenChat = useCallback'))
    expect(fn.slice(0, 220)).toContain('if (!agentRefused) setPendingChatOpen({ token: Date.now(), sessionId })')
    expect(fn.slice(0, 220)).toContain('setIsAIOpen(true)')
    expect(page).toContain('pendingChatOpen={pendingChatOpen}')
    expect(page).toContain('onPendingChatOpenConsumed={handlePendingChatOpenConsumed}')
  })

  test('the panels get the opener, gated on the viewer\'s own sessions', () => {
    expect(page).toContain('const isOwnChat = useOwnChatSessions(agentRefused ? null : projectId, isAIOpen)')
    expect(page).toContain('({ isOwn: isOwnChat, onOpen: handleOpenChat })')
    expect(page).toContain('openChat={isViewingPastVersion ? undefined : openChat}')
    const board = page.slice(page.indexOf('<TriageTable'), page.indexOf('/>', page.indexOf('<TriageTable')))
    expect(board).toContain('openChat={openChat}')
  })
})
