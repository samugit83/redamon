'use client'

import { useQuery, type QueryClient } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, staticKeys } from '@/lib/queryKeys'
import { INSTANCE_SETTINGS_URL } from './instanceSettingsClient'
import type { InstanceSettingsView } from './instanceView'

/**
 * The instance settings, GET /api/admin/instance-settings, as the admin console reads them: the
 * Instance page and the audit viewer's retention line read one query (X-2). The Slow class, not
 * Static: they change only by an administrator's save, but any administrator's, and the Instance
 * page edits them. A save on the page answers the settings as the GET does, so it replaces the
 * cached answer (`instanceSettingsSaved`). A 403 stays an error, so whoever reads it decides what a
 * refusal means there.
 */
export const INSTANCE_SETTINGS_READ_FAILED = 'Could not load the instance settings'

export function useInstanceSettings<T = InstanceSettingsView>(
  { enabled = true, select }: { enabled?: boolean; select?: (settings: InstanceSettingsView) => T } = {},
) {
  return useQuery({
    queryKey: staticKeys.instanceSettings(),
    queryFn: ({ signal }) => fetchJson<InstanceSettingsView>(INSTANCE_SETTINGS_URL, { signal, cache: 'no-store' }, INSTANCE_SETTINGS_READ_FAILED),
    select,
    enabled,
    ...queryClass.slow,
  })
}

/**
 * After a save on the Instance page: the answer is the settings as the GET answers them. The
 * password policy is part of what the security panel saves, so its own cached read goes too.
 */
export function instanceSettingsSaved(client: QueryClient, next: InstanceSettingsView): void {
  client.setQueryData(staticKeys.instanceSettings(), next)
  void client.invalidateQueries({ queryKey: staticKeys.passwordPolicy() })
}
