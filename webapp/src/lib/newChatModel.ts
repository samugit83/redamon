import prisma from '@/lib/prisma'

/**
 * The agent model a new chat of `projectId` starts on: the project's, as it is now, or null for a
 * project that is gone. Every path that creates a Conversation row stores it (lib/conversationModel.ts
 * says why), so a later change of the project's model reaches only the chats created after it.
 */
export async function newChatModel(projectId: string): Promise<string | null> {
  const project = await prisma.project.findUnique({ where: { id: projectId }, select: { agentOpenaiModel: true } })
  return project?.agentOpenaiModel ?? null
}
