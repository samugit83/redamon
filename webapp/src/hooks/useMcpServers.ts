'use client'

import { useQuery, type QueryClient } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, userKeys } from '@/lib/queryKeys'

/**
 * The person's saved MCP servers, GET /api/users/[id]/mcp (the database, not the agent's runtime
 * manifest, which may lag until a chat reloads its settings). The project form's tool matrix and
 * the AI drawer's tool tooltip read one query per person; the MCP Servers tab reads it again after
 * each of its writes (`readMcpServersFresh`), which updates every reader.
 */
export interface McpServersAnswer {
  servers?: unknown
  stdioAllowed?: unknown
}

export const MCP_SERVERS_READ_FAILED = 'Could not read your MCP servers'

function mcpServersQuery(userId: string) {
  return {
    queryKey: userKeys.mcpServers(userId),
    queryFn: ({ signal }: { signal: AbortSignal }) =>
      fetchJson<McpServersAnswer>(`/api/users/${userId}/mcp`, { signal }, MCP_SERVERS_READ_FAILED),
    ...queryClass.slow,
  }
}

export function useMcpServers<T = McpServersAnswer>(
  userId: string | null | undefined,
  { enabled = true, select }: { enabled?: boolean; select?: (answer: McpServersAnswer) => T } = {},
) {
  return useQuery({ ...mcpServersQuery(userId ?? ''), select, enabled: enabled && !!userId })
}

/**
 * The list as the MCP Servers tab reads it, on opening and after each of its writes: always from
 * the server, and into the cache, so the other readers see the change too.
 */
export function readMcpServersFresh(client: QueryClient, userId: string): Promise<McpServersAnswer> {
  return client.fetchQuery({ ...mcpServersQuery(userId), staleTime: 0 })
}

/** The saved servers, or none when the answer holds no list. */
export function serversOf<T>(answer: McpServersAnswer): T[] {
  return Array.isArray(answer.servers) ? answer.servers as T[] : []
}
