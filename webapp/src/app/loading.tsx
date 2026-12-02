import { PageSkeleton } from '@/components/layout/AppLayout/RouteSkeleton'

/**
 * The fallback of every route without a loading.tsx of its own. Header and footer stay; only
 * <main> shows the skeleton while the server answers, so a click paints at once.
 */
export default function Loading() {
  return <PageSkeleton />
}
