'use client'

import { useParams, useRouter } from 'next/navigation'
import { ProjectForm } from '@/components/projects'
import { useUpdateProject } from '@/hooks/useProjects'
import { useProjectRow } from '@/hooks/useProjectRow'
import { useProject } from '@/providers/ProjectProvider'
import { useOptionalAuth } from '@/providers/AuthProvider'
import { toProjectSummary } from '@/lib/projectSummary'
import { errorMessage } from '@/lib/apiError'
import styles from './page.module.css'

export default function ProjectSettingsPage() {
  const params = useParams()
  const router = useRouter()
  const projectId = params.id as string
  const { setCurrentProject } = useProject()

  // The row the header already holds, shown at once; read again on mount all the same, so the form
  // opens on what the server holds now (MCP, another tab) and rebases onto it when newer. The
  // header, this page and the form share this one request.
  const { data: project, isLoading, error } = useProjectRow(projectId, { recheck: true })
  const updateProjectMutation = useUpdateProject()
  const sharingInForce = useOptionalAuth()?.user?.sharing?.enabled === true

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const saveProject = async (data: any) => {
    const updated = await updateProjectMutation.mutateAsync({
      projectId,
      data
    })

    // Selects the project in the header and brings its cached row to the save.
    setCurrentProject(toProjectSummary(updated))

    return updated
  }

  // A failed save must reach the form, which alerts it and keeps the edits
  // marked unsaved. Swallowing it here made the form read "No unsaved changes"
  // after a refusal (a 409 from a stale form included) that saved nothing.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const handleSubmit = async (data: any) => {
    const updated = await saveProject(data)
    router.push(`/graph?project=${projectId}`)
    return updated
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const handleSaveAndStay = async (data: any) => {
    return saveProject(data)
  }

  const handleCancel = () => {
    router.back()
  }

  // A re-check that failed keeps the form on the row already held: only a page with no row at all is
  // loading or failed.
  if (!project && (isLoading || !error)) {
    return (
      <div className={styles.container}>
        <div className={styles.loading}>Loading project settings...</div>
      </div>
    )
  }

  if (!project) {
    return (
      <div className={styles.container}>
        <div className={styles.error}>
          <p>Failed to load project settings.</p>
          {error && <p>{errorMessage(error, 'Failed to fetch project')}</p>}
          <button className="primaryButton" onClick={() => router.push('/projects')}>
            Go to Projects
          </button>
        </div>
      </div>
    )
  }

  // The feed answers the owner and an admin reading by oversight or break-glass, not a read
  // collaborator (step 4.13); it exists only while sharing is in force.
  const via = (project as { myAccess?: { via?: string } }).myAccess?.via
  const showActivity = sharingInForce && via !== undefined && via !== 'share'

  return (
    <div className={styles.container}>
      <ProjectForm
        mode="edit"
        initialData={project}
        projectIdFromRoute={projectId}
        activityHref={showActivity ? `/projects/${encodeURIComponent(projectId)}/activity` : undefined}
        onSubmit={handleSubmit}
        onSaveAndStay={handleSaveAndStay}
        onCancel={handleCancel}
        isSubmitting={updateProjectMutation.isPending}
      />
    </div>
  )
}
