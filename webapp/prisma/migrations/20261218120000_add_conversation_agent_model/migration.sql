-- Each chat keeps its own agent model, copied from its project's when the chat is created.
ALTER TABLE "conversations"
  ADD COLUMN "agent_model" TEXT;

-- The chats from before the column keep the model they ran on until now.
UPDATE "conversations" AS c
   SET "agent_model" = p."agent_openai_model"
  FROM "projects" AS p
 WHERE c."project_id" = p."id"
   AND c."agent_model" IS NULL;
