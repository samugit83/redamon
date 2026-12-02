'use client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useState } from 'react'
import { useProjectWriteSync } from '@/hooks/useProjectWriteSync'

/**
 * Whether a failed read is tried again. A 4xx is the server's answer (signed out, refused, gone)
 * and the same request gets it again, so it is never retried; React Query's default retried it 3
 * times. A 5xx, no answer, or an error with no status (a fetch TypeError, a bare Error) gets one
 * more try. A query that sets its own `retry` keeps it.
 */
export function retryRead(failureCount: number, error: unknown): boolean {
  const status = (error as { status?: unknown } | null)?.status
  if (typeof status === 'number' && status >= 400 && status < 500) return false
  return failureCount < 1
}

function ProjectWriteSync() {
  useProjectWriteSync()
  return null
}

export function QueryProvider({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 60 * 1000,
            gcTime: 5 * 60 * 1000,
            refetchOnWindowFocus: false,
            retry: retryRead,
          },
        },
      })
  )

  return (
    <QueryClientProvider client={queryClient}>
      <ProjectWriteSync />
      {children}
    </QueryClientProvider>
  )
}
