/**
 * The session delete's wire shapes, shared by the routes and the browser. Kept apart from sessionDelete.ts, which reads Prisma and Neo4j and must stay server-side.
 */

/** What "Delete" does to the agent vulnerabilities the session found: `keep` is the default. */
export type AgentVulnerabilityMode = 'keep' | 'delete'

/** A row the modal lists; all four are readable at Read and none is a chain step's content. */
export interface DeletableAgentVulnerability {
  id: string
  name: string | null
  severity: string | null
  host: string | null
}

export interface AgentVulnerabilityPreview {
  chain: { steps: number; findings: number }
  agentVulnerabilities: {
    /** Every agent vulnerability this session evidences. */
    total: number
    /** Evidenced by this session only (protected ones included). */
    exclusive: number
    shared: number
    protected: number
    deletable: number
    /** Up to 50 deletable rows, most severe first. */
    rows: DeletableAgentVulnerability[]
  }
}

/** GET /api/conversations/[id]/agent-vulnerabilities. */
export interface AgentVulnerabilityPreviewResponse extends AgentVulnerabilityPreview {
  /** The caller holds graph:edit, which "Also delete" needs; the DELETE checks it again. */
  canDeleteFindings: boolean
}

/** The DELETE's `agentVulnerabilities` in `delete` mode: how many went and how many were kept, and why. */
export interface AgentVulnerabilitiesDeleteResult {
  mode: AgentVulnerabilityMode
  deleted: number
  keptShared: number
  keptProtected: number
}
