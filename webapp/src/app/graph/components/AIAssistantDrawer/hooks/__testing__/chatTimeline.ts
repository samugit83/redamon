/**
 * Test support for the socket handler without rendering the drawer: the timeline's real writes
 * (chatTimelineWrites) over a StreamRing, read back synchronously.
 */
import { StreamRing } from '@/lib/streamBuffer'
import type { ChatItem } from '../../types'
import { chatTimelineWrites } from '../useChatState'

export function ringTimeline(initial: readonly ChatItem[] = []) {
  const ring = new StreamRing<ChatItem>()
  ring.pushMany(initial)
  return { ...chatTimelineWrites(ring), items: () => ring.items() }
}
