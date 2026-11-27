/**
 * Give every existing project the Tool Matrix row of the white-box code tools.
 *
 * The agent reads a project's stored phase map as it is, never merged with the defaults, and a tool
 * no row names is allowed in no phase (agentic/project_settings.py is_tool_allowed_in_phase). A
 * Prisma @default reaches new projects only, so without this every project created before the
 * `code_analyst` row existed would keep the code tools off, even in a white-box conversation.
 *
 * Only a map that has NO `code_analyst` key gets the default (all three phases): a row a person set,
 * even to no phase at all, is a key and is kept. Idempotent, so it runs on every boot: the form never
 * deletes a key, so a project it moved is never moved again. One SQL statement, each row judged under
 * its own row lock; it sets `updated_at` itself, so a form opened before the upgrade gets a stale-save
 * refusal instead of writing the old map back.
 *
 * Runs from the webapp entrypoint AFTER `db push`, and from the dev container's command. Never fatal:
 * a failure is logged with its error code only and the next boot tries again.
 */
import { PrismaClient } from '@prisma/client'
import { pathToFileURL } from 'node:url'

export const ROW = 'code_analyst'
export const PHASES = ['informational', 'exploitation', 'post_exploitation']

export async function backfillCodeAnalystPhases(prisma) {
  const moved = await prisma.$queryRaw`
    UPDATE projects
       SET agent_tool_phase_map = agent_tool_phase_map || jsonb_build_object(${ROW}::text, ${JSON.stringify(PHASES)}::jsonb),
           updated_at = now()
     WHERE jsonb_typeof(agent_tool_phase_map) = 'object'
       AND NOT (agent_tool_phase_map ? ${ROW})
    RETURNING id`
  return { projects: moved.length }
}

export async function main(prisma = new PrismaClient()) {
  try {
    const { projects } = await backfillCodeAnalystPhases(prisma)
    if (projects > 0) console.log(`[white-box] code_analyst_row_added projects=${projects} (code tools follow it in white-box conversations)`)
  } catch (err) {
    // The code only: a database message can quote row values.
    console.error(`[white-box] code_analyst_row_failed code=${err?.code || err?.name || 'unknown'} (retried next boot)`)
  } finally {
    await prisma.$disconnect().catch(() => {})
  }
}

// Imported by the tests without running; executed by the entrypoint.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
}
