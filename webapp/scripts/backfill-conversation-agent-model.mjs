/**
 * Give every chat from before `conversations.agent_model` the model it ran on until now: its project's.
 *
 * A chat keeps its own agent model, copied from the project's when it is created. A row the column
 * did not exist for is null, and the agent runs a null chat on the project's model; without this,
 * changing the project's model later would still move every old chat, which is what the column
 * exists to stop.
 *
 * Only a null row is filled, so it runs on every boot and never moves a chat someone picked a model
 * for. One SQL statement; `updated_at` is left alone so the chat list keeps its order.
 *
 * Runs from the webapp entrypoint AFTER `db push`, and from the dev container's command. Never fatal:
 * a failure is logged with its error code only and the next boot tries again.
 */
import { PrismaClient } from '@prisma/client'
import { pathToFileURL } from 'node:url'

export async function backfillConversationAgentModel(prisma) {
  const filled = await prisma.$executeRaw`
    UPDATE conversations AS c
       SET agent_model = p.agent_openai_model
      FROM projects AS p
     WHERE c.project_id = p.id
       AND c.agent_model IS NULL`
  return { conversations: Number(filled) }
}

export async function main(prisma = new PrismaClient()) {
  try {
    const { conversations } = await backfillConversationAgentModel(prisma)
    if (conversations > 0) console.log(`[agent] conversation_model_filled conversations=${conversations} (each keeps its project's model)`)
  } catch (err) {
    // The code only: a database message can quote row values.
    console.error(`[agent] conversation_model_fill_failed code=${err?.code || err?.name || 'unknown'} (retried next boot)`)
  } finally {
    await prisma.$disconnect().catch(() => {})
  }
}

// Imported by the tests without running; executed by the entrypoint.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
}
