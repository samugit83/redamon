"""Pure ReAct loop orchestrator — Claude Code pattern."""

import asyncio
import hashlib
import json
import logging
import os
import re
from typing import Optional

import httpx

from cypherfix_errors import safe_error
from decision_check import UNAVAILABLE as DECISION_CHECK_UNAVAILABLE, authorize_decision
from llm_builder import provider_error_details
from logging_config import bind_route, debug_logging, finish_route, run_log_policy, update_route_meta
from . import sandbox_client
from .state import CodeFixState, CodeFixSettings
from .tools import CODEFIX_TOOLS
from .tools.github_repo import GitCommandError, GitHubRepoManager
from .tools.glob_tool import github_glob
from .tools.grep_tool import github_grep
from .tools.read_tool import github_read
from .tools.edit_tool import github_edit
from .tools.write_tool import github_write
from .tools.bash_tool import github_bash
from .tools.list_dir_tool import github_list_dir
from .tools.symbols_tool import github_symbols
from .tools.find_definition_tool import github_find_definition
from .tools.find_references_tool import github_find_references
from .tools.repo_map_tool import github_repo_map
from .tools.review_gate import accept_change, prepare_commit, reject_change
from .prompts.system import build_codefix_system_prompt
from .project_settings import load_cypherfix_settings
from .compaction import budget_tokens, compact_messages, context_window_of, overhead_chars, reply_tokens_of
from .file_changes import serialize_file_changes

logger = logging.getLogger(__name__)

WEBAPP_API_URL = os.environ.get("WEBAPP_API_URL", "http://webapp:3000")
INTERNAL_HEADERS = {"X-Internal-Key": os.environ.get("INTERNAL_API_KEY", "")}

TOOL_HANDLERS = {
    "github_glob": github_glob,
    "github_grep": github_grep,
    "github_read": github_read,
    "github_edit": github_edit,
    "github_write": github_write,
    "github_bash": github_bash,
    "github_list_dir": github_list_dir,
    "github_symbols": github_symbols,
    "github_find_definition": github_find_definition,
    "github_find_references": github_find_references,
    "github_repo_map": github_repo_map,
}

SEQUENTIAL_TOOLS = {"github_edit", "github_write", "github_bash"}

# The webapp treats a claim as abandoned two minutes after its last heartbeat
# (CLAIM_STALE_MS in the codefix-claim route), so four beats can be missed.
CLAIM_HEARTBEAT_SECONDS = 30

# A tab that is open but never answers a block gets it rejected, never accepted:
# an unattended tab must not land a change nobody looked at.
APPROVAL_TIMEOUT_SECONDS = 300
# With no tab open the block waits instead (the person may come back to it), up to
# this long; then the run ends unfinished, pushing nothing.
IDLE_DEADLINE_SECONDS = 30 * 60
# Pauses before each resend of an ending that got no answer. All within the claim's
# two minutes, after which the item is free and a late resend would change nothing.
ENDING_RETRY_DELAYS = (2, 5, 10)

#: Why a run that did not finish pushed nothing, written to the item's notes.
UNFINISHED_NOTES = {
    "llm_error": "Nothing was pushed: the CodeFix model kept failing, so the run ended before it finished.",
    "max_iterations": "Nothing was pushed: the run reached its limit of {limit} iterations before it finished.",
    "claim_lost": "Nothing was pushed: this session no longer held the item (another session took it over "
                  "after this one stopped checking in, or the item was deleted).",
    "stopped": "Nothing was pushed: the run was stopped before it finished.",
    "idle": "Nothing was pushed: a proposed change waited {idle_minutes} minutes for a review with nobody "
            "connected, so the run stopped before it finished.",
    "internal_error": "Nothing was pushed: the run ended on an internal error before it finished. "
                      "The details are in the agent log.",
}

_JOB_ID_UNSAFE = re.compile(r"[^a-zA-Z0-9_-]")


def codefix_job_id(remediation_id: str, session_id: str) -> str:
    """The name of a run's worktree and build sandbox: one per CodeFix session.

    Per session, not per item, so a stale session's teardown can never remove a
    newer session's worktree or sandbox. No dots, so it can never become a `..`
    path segment downstream. The readable part is the session id made safe and
    cut short; a hash of the raw id always follows it, so two ids that read the
    same once made safe (`x.y`, `x_y`) or once cut never share a worktree.
    """
    digest = hashlib.sha256((session_id or "").encode("utf-8")).hexdigest()[:12]
    session = _JOB_ID_UNSAFE.sub("_", session_id or "")[:48]
    remediation = _JOB_ID_UNSAFE.sub("_", remediation_id or "") or "codefix"
    return "_".join(part for part in (remediation, session, digest) if part)


def _answer_code(resp: httpx.Response) -> str:
    """The `code` of a refusal, or nothing when the body has none."""
    try:
        return str(resp.json().get("code") or "")
    except (ValueError, AttributeError):
        return ""


class RemediationLoadFailed(Exception):
    """The webapp could not hand over the remediation. `details` are safe fields."""

    def __init__(self, details: dict):
        super().__init__(details)
        self.details = details


class RunIdle(Exception):
    """A block waited past IDLE_DEADLINE_SECONDS with no tab open to review it."""


class _AlwaysAttended:
    """The presence of a run nothing tracks (a test, a direct call): a tab is open,
    so an unanswered block is rejected after APPROVAL_TIMEOUT_SECONDS, as always."""

    def attended(self) -> bool:
        return True

    def next_change(self) -> asyncio.Event:
        # Never set. A new one each time: an Event binds to the loop that first waits on it.
        return asyncio.Event()


#: GitHub's own short error titles ("Validation Failed", "Bad credentials").
_GITHUB_MESSAGE = re.compile(r"^[A-Za-z][A-Za-z ,.'-]{0,79}$")


def _git_details(exc: BaseException) -> dict:
    """What a person may see of a failed git or GitHub step.

    git's exit code and a fixed cause; GitHub's HTTP status and its short error
    title. Never the stderr or the response body: they name the remote URL, the
    branch and, in a 422, the head owner.
    """
    if isinstance(exc, GitCommandError):
        return {"git_exit_code": exc.returncode, **({"cause": exc.cause} if exc.cause else {})}
    status = getattr(exc, "status", None)
    if isinstance(status, int) and not isinstance(status, bool):
        data = getattr(exc, "data", None)
        message = data.get("message") if isinstance(data, dict) else None
        out = {"github_status": status}
        if isinstance(message, str) and _GITHUB_MESSAGE.match(message.strip()):
            out["github_message"] = message.strip()
        return out
    return {"error_class": type(exc).__name__}

class CodeFixOrchestrator:
    """Pure ReAct loop — the LLM is the sole controller."""

    #: Whether a tab follows the run (runs.CodeFixRun sets its own), which decides
    #: what an unanswered block does. A class default: some callers skip __init__.
    presence = _AlwaysAttended()

    def __init__(self, state: CodeFixState, callback):
        self.state = state
        self.callback = callback
        self.repo_manager: Optional[GitHubRepoManager] = None
        self.llm_client = None
        self.approval_future: Optional[asyncio.Future] = None
        self.guidance_messages: list[str] = []
        # This session holds the item's claim; only then may it write the item's
        # ending, and only once (the run's own ending, or cleanup's for a stop).
        self._claimed = False
        self._ended = False
        # The ending decided (remediation id, body) and its write in flight, which
        # cleanup() sees through.
        self._ending: Optional[tuple[str, dict]] = None
        self._ending_task: Optional[asyncio.Task] = None
        # The clone's thread outlives a stop; cleanup() waits for it before removing the worktree.
        self._clone_task: Optional[asyncio.Task] = None
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._heartbeat_stop: Optional[asyncio.Event] = None
        #: The webapp answered a heartbeat with "another session holds this item".
        self.claim_lost = False
        # What already reached GitHub, so an ending written after a stop says so.
        self._pushed_branch = ""
        self._pr_ending: Optional[dict] = None
        # Set as the ReAct loop starts. An ending before that (a refused setup)
        # proposed nothing, so it leaves the last run's review history on the item.
        self._reached_loop = False
        # The share of the model's window past which old turns are compacted.
        self.context_compact_threshold = 0.80
        self.last_llm_text: str = ""

    async def run(self, remediation_id: str):
        """Main entry point. The fix logs to its CodeFix session's own file,
        projects/<pid>/codefix/<ts>_<session>.log, whose meta names the remediation."""
        project_id, session_id = self.state.project_id, self.state.session_id
        # The project's CodeFix switch and level, never the policy of a chat whose task
        # started this one; loaded before the route binds, so a fix whose log is off
        # writes nothing at all.
        self._settings_dict = await load_cypherfix_settings(project_id)
        bind_route(project_id, "codefix", session_id, policy=run_log_policy(self._settings_dict))
        update_route_meta(project_id, "codefix", session_id, remediation_id=remediation_id,
                          status="running", finished_at=None)
        try:
            await self._run(remediation_id)
        finally:
            finish_route(project_id, "codefix", session_id,
                         "completed" if self.state.status == "completed" else "failed")

    async def _run(self, remediation_id: str):
        SEP = "=" * 80
        logger.info(f"\n{SEP}\n  CODEFIX SESSION START — {remediation_id}\n{SEP}")

        # Loaded by run(); the raw dict is kept for LLM key resolution.
        settings_dict = self._settings_dict
        if settings_dict:
            self.state.settings = CodeFixSettings(**{
                k: v for k, v in settings_dict.items()
                if k in CodeFixSettings.model_fields
            })
        logger.info(f"[SETTINGS] repo={self.state.settings.github_repo}, "
                     f"branch={self.state.settings.default_branch}, "
                     f"model={self.state.settings.model}, "
                     f"max_iterations={self.state.settings.max_iterations}, "
                     f"require_approval={self.state.settings.require_approval}")

        # Checked before anything is loaded, cloned or built: a fix with no
        # chosen model has nothing to run on, and no default stands in for it.
        # Settings that could not be read are not a missing model: saying
        # `model_required` would send the owner to pick one they already have.
        if not settings_dict or settings_dict.get("settings_unavailable"):
            logger.warning("CodeFix refused: the project or its owner's settings could not be loaded")
            await self.callback.on_error(
                safe_error("settings_unavailable", codefix=True),
                recoverable=True, code="settings_unavailable")
            return
        if not (self.state.settings.model or "").strip():
            logger.warning("CodeFix refused: no CodeFix model is set for the project owner")
            await self.callback.on_error(
                safe_error("model_required", codefix=True),
                recoverable=False, code="model_required")
            return

        # Load remediation
        await self.callback.on_phase("cloning_repo", "Loading remediation details...")
        try:
            remediation = await self._load_remediation(remediation_id)
        except RemediationLoadFailed as failed:
            await self.callback.on_error(
                safe_error("remediation_load_failed", codefix=True),
                recoverable=True, code="remediation_load_failed", **failed.details)
            return
        if not remediation:
            logger.error(f"Remediation {remediation_id} not found")
            await self.callback.on_error(
                safe_error("remediation_not_found", codefix=True), recoverable=False,
                code="remediation_not_found")
            return
        # The internal API key bypasses the route's ownership guard, so the
        # remediation id arriving over the socket is only as trustworthy as the
        # ticket. Bind it to the ticket's project here, or any authenticated user
        # could drive a fix against another tenant's remediation.
        if str(remediation.get("projectId") or "") != str(self.state.project_id):
            logger.error(
                f"Remediation {remediation_id} belongs to another project - refused"
            )
            # The same answer as a missing one: another tenant's ids stay unconfirmed.
            await self.callback.on_error(
                safe_error("remediation_not_found", codefix=True), recoverable=False,
                code="remediation_not_found")
            return

        self.state.remediation_title = remediation.get("title", "")
        logger.info(f"[REMEDIATION] title: {self.state.remediation_title or 'N/A'}")
        logger.info(f"[REMEDIATION] type: {remediation.get('remediationType', 'N/A')}, "
                     f"severity: {remediation.get('severity', 'N/A')}")
        logger.debug(f"[REMEDIATION FULL]\n{json.dumps(remediation, indent=2, default=str)}")

        # Taken before the clone: a second session on the same item stops here
        # instead of deleting this one's worktree and force-pushing its branch.
        claim, details = await self._claim(remediation_id)
        if claim != "claimed":
            code = {"held": "claim_held", "installing": "core_plugin_operation"}.get(claim, "claim_unavailable")
            logger.warning(f"CodeFix refused: claim {claim} for remediation {remediation_id}")
            await self.callback.on_error(
                safe_error(code, codefix=True), recoverable=True, code=code, **details)
            return
        self._claimed = True
        self._start_heartbeat(remediation_id)
        try:
            await self._fix(remediation_id, remediation)
        except asyncio.CancelledError:
            await self._release_unfinished(remediation_id, "stopped")
            raise
        except Exception:
            await self._release_unfinished(remediation_id, "internal_error")
            raise
        finally:
            self._stop_heartbeat()
        if not self._ended:
            # A setup step refused (no repository, a failed clone) and told the tab why.
            await self._write_ending(remediation_id, {"status": "pending"})

    async def _fix(self, remediation_id: str, remediation: dict):
        """Clone, run the ReAct loop and write the run's ending, under this session's claim."""
        self.state.job_id = codefix_job_id(remediation_id, self.state.session_id)

        # Clone repo. The repository comes ONLY from project settings: the
        # remediation's `targetRepo` is LLM output derived from scanner text, so
        # honouring it would let an injected finding point the fix agent, its
        # GitHub token and its push at a repository the operator never chose.
        repo = (self.state.settings.github_repo or "").strip()
        if not repo:
            await self.callback.on_error(
                "Set a default repository in the project's CypherFix settings "
                "before starting a fix.",
                recoverable=False,
            )
            return

        await self.callback.on_phase("cloning_repo", "Cloning repository...")
        step = "clone"
        try:
            self.repo_manager = GitHubRepoManager(
                token=self.state.settings.github_token,
                repo=repo,
                default_branch=self.state.settings.default_branch,
                job_id=self.state.job_id,
                branch_prefix=self.state.settings.branch_prefix,
            )
            logger.info(f"Cloning {self.repo_manager.repo} (branch: {self.state.settings.default_branch})...")
            # Off the event loop: a clone may take three minutes (git's 120 s timeout,
            # then the permission fix's 60 s), and the claim's heartbeat must keep
            # beating meanwhile or the claim goes stale.
            # Shielded and kept: a stop cannot end git's thread, so cleanup() waits
            # for it rather than delete the worktree under a clone still writing it.
            self._clone_task = asyncio.ensure_future(asyncio.to_thread(self.repo_manager.clone))
            repo_path = await asyncio.shield(self._clone_task)
            self.state.repo_path = repo_path
            self.state.base_branch = self.state.settings.default_branch
            logger.info(f"Clone successful — path: {repo_path}")

            # Create fix branch
            step = "create_branch"
            branch_name = f"{self.state.settings.branch_prefix}{remediation_id}"
            self.repo_manager.create_branch(branch_name)
            self.state.branch_name = branch_name
            logger.info(f"Fix branch created: {branch_name}")
        except Exception as e:
            logger.exception("Clone failed")
            await self.callback.on_error(
                safe_error("clone_failed", codefix=True),
                recoverable=False, code="clone_failed", step=step, **_git_details(e))
            return

        # Spawn the isolated build sandbox now that the worktree exists. Build
        # commands (github_bash) run THERE, not in the secret-holding agent
        # container. Non-fatal: if it fails, file edits still work; only builds do not.
        try:
            await sandbox_client.spawn(self.state.job_id)
            logger.info(f"Build sandbox ready for job {self.state.job_id}")
        except Exception as e:
            logger.warning(f"Build sandbox unavailable ({e}); github_bash will be disabled")
            self.state.job_id = ""
        # The prompt lists the tools this sandbox says it has, never a list of our own.
        runtimes = await sandbox_client.read_runtimes(self.state.job_id) if self.state.job_id else None
        logger.info(f"[SANDBOX] runtimes: {[name for name, _v in runtimes] if runtimes else 'not reported'}")

        # Get repo structure
        await self.callback.on_phase("exploring_codebase", "Starting analysis...")
        repo_structure = await github_list_dir(self.state)
        logger.debug(f"[REPO STRUCTURE]\n{repo_structure[:5000]}")

        # Init LLM
        self.llm_client = await self._init_llm()
        logger.info(f"[LLM] Initialized: {self.state.settings.model}")

        # Build system prompt
        system_prompt = build_codefix_system_prompt(
            remediation, repo_structure, self.state.settings,
            sandbox_ready=bool(self.state.job_id), runtimes=runtimes,
        )
        logger.debug(f"[SYSTEM PROMPT] ({len(system_prompt)} chars)\n{system_prompt[:3000]}")

        window = context_window_of(self.llm_client, self.state.settings.model_context_window)
        context_budget = budget_tokens(window, self.context_compact_threshold, reply_tokens_of(self.llm_client))
        context_overhead = overhead_chars(system_prompt, CODEFIX_TOOLS)
        logger.info(f"[CONTEXT] window {window} tokens, compaction past {context_budget}")

        # Build initial messages
        messages = [{
            "role": "user",
            "content": (
                "Fix the vulnerability described in the system prompt. "
                "Start by exploring the codebase to understand the architecture, "
                "then implement the fix."
            ),
        }]
        logger.info(f"[START] Entering ReAct loop (max {self.state.settings.max_iterations} iterations)")

        # ReAct loop
        iteration = 0
        max_iterations = self.state.settings.max_iterations
        SEP = "=" * 80
        # Why the loop ended; only `finished` (the model stopped calling tools) may open a PR.
        end_reason = ""
        self._reached_loop = True

        while iteration < max_iterations and self.state.status != "error":
            if self.claim_lost:
                end_reason = "claim_lost"
                break
            iteration += 1
            self.state.iteration = iteration
            logger.info(f"\n{SEP}\n  REACT ITERATION {iteration}/{max_iterations}\n{SEP}")

            # Inject guidance if any
            if self.guidance_messages:
                guidance = "\n".join(self.guidance_messages)
                messages.append({"role": "user", "content": f"[User guidance]: {guidance}"})
                logger.info(f"[GUIDANCE] User guidance injected:\n{guidance}")
                self.guidance_messages.clear()

            compaction = compact_messages(messages, overhead=context_overhead, budget=context_budget)
            if compaction.shortened:
                logger.info(f"[CONTEXT] compacted {compaction.shortened} old part(s): "
                            f"~{compaction.tokens_before} -> ~{compaction.tokens_after} tokens")
            if not compaction.under_budget:
                logger.warning(f"[CONTEXT] still ~{compaction.tokens_after} tokens after compaction "
                               f"(budget {context_budget}): the brief, guidance, edits and last turn stay")

            # Call LLM
            try:
                response = await self._call_llm(system_prompt, messages)
            except Exception as e:
                logger.error(f"[LLM ERROR] Call failed (iteration {iteration}): {e}")
                if iteration < 3:
                    await asyncio.sleep(min(2 ** iteration, 30))
                    continue
                await self.callback.on_error(
                    safe_error("llm_error", codefix=True),
                    recoverable=False, code="llm_error", **provider_error_details(e))
                end_reason = "llm_error"
                break

            # Append assistant message (include tool_uses so _call_llm can reconstruct properly)
            messages.append({
                "role": "assistant",
                "content": response["content"],
                "tool_uses": response.get("tool_uses", []),
            })

            # Extract and log full LLM reasoning
            llm_text_parts = []
            if isinstance(response["content"], list):
                for block in response["content"]:
                    if isinstance(block, dict) and block.get("type") == "text" and block["text"].strip():
                        llm_text_parts.append(block["text"].strip())
                        await self.callback.on_thinking(block["text"][:20000])
            elif isinstance(response["content"], str) and response["content"].strip():
                llm_text_parts.append(response["content"].strip())
                await self.callback.on_thinking(response["content"][:20000])

            llm_text = "\n".join(llm_text_parts)
            if llm_text:
                self.last_llm_text = llm_text
                logger.debug(f"[LLM REASONING]\n{llm_text}")
                logger.info(f"[LLM REASONING] ({len(llm_text)} chars): {llm_text[:300]}{'...' if len(llm_text) > 300 else ''}")

            # Check stop condition — LLM decided to stop
            if response.get("stop_reason") == "end_turn" and not response.get("tool_uses"):
                logger.info(f"[LLM STOP] end_turn — no tool calls")
                if llm_text:
                    logger.info(f"[LLM FINAL CONCLUSION]\n{llm_text}")
                else:
                    logger.info("[LLM FINAL CONCLUSION] (empty — no text response)")
                end_reason = "finished"
                break

            # Execute tool calls
            tool_uses = response.get("tool_uses", [])
            if not tool_uses:
                logger.info(f"[LLM STOP] No tool calls returned")
                if llm_text:
                    logger.info(f"[LLM FINAL CONCLUSION]\n{llm_text}")
                else:
                    logger.info("[LLM FINAL CONCLUSION] (empty — no text response)")
                end_reason = "finished"
                break

            tool_names = [tu["name"] for tu in tool_uses]
            logger.info(f"[TOOL CALLS] {len(tool_uses)} tool(s): {', '.join(tool_names)}")

            # Log full input for each tool call
            for i, tu in enumerate(tool_uses, 1):
                input_json = json.dumps(tu["input"], indent=2, default=str)
                logger.debug(f"[TOOL INPUT {i}/{len(tool_uses)}] {tu['name']} (id={tu['id']})\n{input_json}")

            tool_results = []
            parallel_tasks = []
            sequential_tasks = []

            for tu in tool_uses:
                if tu["name"] in SEQUENTIAL_TOOLS:
                    sequential_tasks.append(tu)
                else:
                    parallel_tasks.append(tu)

            # Execute parallel tools
            if parallel_tasks:
                results = await asyncio.gather(*[
                    self._execute_tool(tu) for tu in parallel_tasks
                ], return_exceptions=True)
                for tu, result in zip(parallel_tasks, results):
                    tool_results.append(self._format_tool_result(tu, result))

            # Execute sequential tools
            for tu in sequential_tasks:
                result = await self._execute_tool(tu)
                tool_results.append(self._format_tool_result(tu, result))

                # Handle approval
                if self.state.pending_approval and self.state.settings.require_approval:
                    await self.callback.on_phase("awaiting_approval", "Waiting for review...")
                    logger.info(f"[APPROVAL] Waiting for user decision on block {self.state.pending_block_id}...")
                    try:
                        decision = await self._await_block_approval()
                    except RunIdle:
                        logger.warning(f"[APPROVAL] Block {self.state.pending_block_id} waited "
                                       f"{IDLE_DEADLINE_SECONDS}s with nobody connected - ending the run")
                        end_reason = "idle"
                        break

                    block_id = self.state.pending_block_id
                    if decision and decision.get("decision") == "reject":
                        reason = decision.get("reason", "No reason given")
                        logger.info(f"[APPROVAL] Block {block_id} REJECTED — reason: {reason}")
                        self._revert_block(block_id)
                        tool_results[-1] = {
                            "type": "tool_result",
                            "tool_use_id": tu["id"],
                            "content": (
                                f"Edit REJECTED by user. Reason: {reason}\n"
                                "Please revise your approach based on this feedback."
                            ),
                            "is_error": True,
                        }
                        if block_id:
                            await self.callback.on_block_status(block_id, "rejected")
                    else:
                        logger.info(f"[APPROVAL] Block {block_id} ACCEPTED")
                        accept_change(self.state, block_id)
                        if block_id:
                            await self.callback.on_block_status(block_id, "accepted")
                    self.state.pending_approval = False
                    self.state.pending_block_id = None
                    await self.callback.on_phase("implementing_fix", "Continuing...")

            if end_reason:
                break
            messages.append({"role": "user", "content": tool_results})

        if not end_reason:
            end_reason = "max_iterations" if iteration >= max_iterations else "stopped"
        logger.info(f"[END] {end_reason} after {iteration} iteration(s)")
        await self._finalize(remediation_id, end_reason)

    async def _execute_tool(self, tool_use: dict) -> str:
        """Execute a single tool. Errors returned as strings, never raised."""
        tool_name = tool_use["name"]
        tool_input = tool_use["input"]

        await self.callback.on_tool_start(tool_name, tool_input)

        # Log full tool input
        input_json = json.dumps(tool_input, indent=2, default=str)
        logger.info(f"[TOOL START] {tool_name}")
        logger.debug(f"[TOOL INPUT] {tool_name}\n{input_json}")
        # Short summary at INFO for quick reading
        if tool_name in ("github_read", "github_edit", "github_write"):
            logger.info(f"  file: {tool_input.get('file_path', 'N/A')}")
        elif tool_name == "github_grep":
            logger.info(f"  pattern: {tool_input.get('pattern', 'N/A')}, include: {tool_input.get('include', '*')}")
        elif tool_name == "github_glob":
            logger.info(f"  pattern: {tool_input.get('pattern', 'N/A')}")
        elif tool_name == "github_bash":
            logger.info(f"  cmd: {str(tool_input.get('command', ''))[:200]}")

        try:
            handler = TOOL_HANDLERS.get(tool_name)
            if not handler:
                logger.warning(f"[TOOL ERROR] Unknown tool: {tool_name}")
                return f"Error: Unknown tool: {tool_name}"

            result = await handler(state=self.state, **tool_input)

            cap = self.state.settings.tool_output_max_chars
            if len(result) > cap:
                result = result[:cap] + f"\n\n[OUTPUT TRUNCATED — {cap} of {len(result)} chars]"

            logger.info(f"[TOOL DONE] {tool_name} — ok ({len(result)} chars)")
            logger.debug(f"[TOOL OUTPUT] {tool_name}\n{result}")
            await self.callback.on_tool_complete(tool_name, True, result[:500])
            return result

        except Exception as e:
            error_msg = f"Error: {type(e).__name__}: {str(e)}"
            logger.error(f"[TOOL FAILED] {tool_name} — {error_msg}")
            await self.callback.on_tool_complete(tool_name, False, error_msg)
            return error_msg

    def _format_tool_result(self, tool_use: dict, result) -> dict:
        if isinstance(result, Exception):
            return {
                "type": "tool_result",
                "tool_use_id": tool_use["id"],
                "content": f"Error: {result}",
                "is_error": True,
            }
        return {
            "type": "tool_result",
            "tool_use_id": tool_use["id"],
            "content": str(result),
        }

    def _revert_block(self, block_id: Optional[str]) -> None:
        """Undo a rejected change on disk; it never becomes committable."""
        reject_change(self.state, block_id)

    async def _await_block_approval(self, timeout: Optional[float] = None) -> Optional[dict]:
        """Wait for a person to accept or reject the block awaiting review.

        While a tab follows the run, an unanswered block is rejected after
        `timeout` (APPROVAL_TIMEOUT_SECONDS). With none, the run pauses instead,
        and raises RunIdle once nobody has come back for IDLE_DEADLINE_SECONDS.
        Each tab that comes or goes restarts the clock that applies, so a person
        who comes back gets the whole review time.
        """
        if timeout is None:
            timeout = APPROVAL_TIMEOUT_SECONDS
        self.approval_future = asyncio.get_running_loop().create_future()
        try:
            while True:
                attended = self.presence.attended()
                change = asyncio.ensure_future(self.presence.next_change().wait())
                try:
                    await asyncio.wait({self.approval_future, change},
                                       timeout=timeout if attended else IDLE_DEADLINE_SECONDS,
                                       return_when=asyncio.FIRST_COMPLETED)
                finally:
                    change.cancel()
                if self.approval_future.done():
                    return self.approval_future.result()
                if change.done() and not change.cancelled():
                    continue
                if not attended:
                    raise RunIdle()
                # Reject, never accept; the operator can rerun the fix.
                logger.warning(f"Diff block approval timed out after {timeout}s - rejecting")
                return {"decision": "reject", "reason": "approval timed out"}
        finally:
            self.approval_future = None

    async def _finalize(self, remediation_id: str, end_reason: str):
        """Commit, push and open a PR, only for a run whose end reason is `finished`.

        A run that reached its iteration limit, gave up on the model or lost its
        claim pushes nothing: its changes are half a fix, and a `fix: ...` PR
        would read as a finished one. Its blocks stay on the remediation.
        """
        SEP = "=" * 80
        logger.info(f"\n{SEP}\n  FINALIZE\n{SEP}")
        logger.info(f"End reason: {end_reason}")
        logger.info(f"Iterations completed: {self.state.iteration}")
        logger.info(f"Files modified: {list(self.state.files_modified) if self.state.files_modified else 'NONE'}")
        logger.info(f"Diff blocks: {len(self.state.diff_blocks)}")

        # A claim lost at any point ends the run here, even when the heartbeat
        # heard it during the last model call: the loop only looks at the next
        # iteration, and a last check that gets no answer proves nothing. Then one
        # more check right before the push. Either way the branch is the new
        # holder's to push now, not this run's.
        if self.claim_lost or (end_reason == "finished" and self.state.committable and self.repo_manager
                               and self._claimed and await self._heartbeat(remediation_id) is False):
            self.claim_lost = True
            end_reason = "claim_lost"
        if end_reason != "finished":
            await self._end_unfinished(remediation_id, end_reason)
            return
        if self.state.committable and self.repo_manager and not await self._push_allowed(remediation_id):
            return
        if self.state.committable and self.repo_manager:
            step = "commit"
            try:
                rem_title = self.state.remediation_title or "security remediation"
                title = f"fix: {rem_title}"
                logger.info(f"Committing {len(self.state.diff_blocks)} change(s)...")
                for i, block in enumerate(self.state.diff_blocks, 1):
                    logger.info(f"  Change {i}: {block.file_path} ({block.status})")
                # The reviewed content of the reviewed files only, never `git add -A`
                # and never the worktree as a build left it (T6/E10, GHSA-vhjw-gfmx-j3fx).
                staged, restored = prepare_commit(self.state)
                if restored:
                    logger.warning(f"Changes made outside the edit tools left out of the PR: {restored}")
                self.repo_manager.commit(title, staged)
                logger.info(f"Pushing branch {self.state.branch_name}...")
                step = "push"
                self.repo_manager.push(self.state.branch_name)
                self._pushed_branch = self.state.branch_name
                logger.info("Creating pull request...")
                step = "create_pr"

                pr_data = self.repo_manager.create_pr(
                    title=title,
                    body=(
                        "Automated security fix by CypherFix.\n\n"
                        f"Remediation ID: {remediation_id}"
                    ),
                    branch=self.state.branch_name,
                )
                self._pr_ending = {
                    "status": "pr_created",
                    "prUrl": pr_data["pr_url"],
                    "prStatus": "open",
                    "fixBranch": self.state.branch_name,
                    **({"agentNotes": "Left out of the PR because nobody reviewed them: changes a "
                                      "command made to " + ", ".join(restored) + "."} if restored else {}),
                }

                logger.info(f"PR created: {pr_data.get('pr_url', 'N/A')}")
                await self.callback.on_pr_created(pr_data)
                await self._write_ending(remediation_id, self._pr_ending)
                self.state.status = "completed"
                await self.callback.on_complete(remediation_id, "pr_created", pr_data["pr_url"])
            except Exception as e:
                logger.exception("PR creation failed")
                await self._write_ending(remediation_id, {
                    "status": "pending",
                    "agentNotes": f"Push/PR failed: {e}",
                })
                await self.callback.on_error(
                    safe_error("pr_failed", codefix=True),
                    recoverable=False, code="pr_failed", step=step, **_git_details(e))
                self.state.status = "error"
                await self.callback.on_complete(remediation_id, "error")
        else:
            logger.info("No files were modified — completing without PR")
            logger.info("The LLM explored the repo but decided no code changes were needed/possible.")
            logger.info("Check [LLM FINAL CONCLUSION] above for the LLM's reasoning.")

            # Truncate to 2000 chars for DB storage
            agent_notes = self.last_llm_text[:20000] if self.last_llm_text else "Agent completed without making changes (no reasoning captured)."
            await self._write_ending(remediation_id, {
                "status": "no_fix",
                "agentNotes": agent_notes,
            })
            self.state.status = "completed"
            await self.callback.on_complete(remediation_id, "no_fix")

    async def _push_allowed(self, remediation_id: str) -> bool:
        """Whether the person running the fix may push with the project's token now (step 5.4).

        Opening a branch and a PR with the owner's GitHub token is Manage's (phase file 5.2),
        asked of the webapp when it happens, for the ticket's person (a state from before the
        actor was recorded asks for the tenant). Refused or unanswered: nothing is committed or
        pushed, and the approved changes stay on the remediation for the owner.
        """
        check = await authorize_decision(
            kind="codefix_push", user_id=self.state.actor_user_id or self.state.user_id,
            project_id=self.state.project_id, session_id=self.state.session_id,
            actor_id=self.state.real_actor_user_id, permissions=("codefix:run",))
        if check.allowed:
            return True
        logger.warning("[rbac] codefix push refused code=%s reason=%s session=%s",
                       check.code, check.reason, self.state.session_id)
        await self._write_ending(remediation_id, {
            "status": "pending",
            "agentNotes": ("The fix was not pushed: RedAmon could not check that the person who ran it may push."
                           if check.code == DECISION_CHECK_UNAVAILABLE else
                           "The fix was not pushed: the person who ran it may not push with the project's token."),
        })
        await self.callback.on_error(
            safe_error(check.code, codefix=True), recoverable=False, code=check.code,
            **({"permission": check.permission} if check.permission else {}))
        self.state.status = "error"
        await self.callback.on_complete(remediation_id, "error")
        return False

    async def _load_remediation(self, remediation_id: str) -> Optional[dict]:
        """The remediation, or None when the webapp has none with this id.

        Any other failure raises `RemediationLoadFailed`: a refused key, a 500 or
        a timeout is not a missing remediation, and reporting it as one sent the
        operator looking for a remediation that exists.
        """
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(f"{WEBAPP_API_URL}/api/remediations/{remediation_id}", headers=INTERNAL_HEADERS)
        except Exception as e:
            logger.error(f"Failed to load remediation: {e}")
            raise RemediationLoadFailed({"error_class": type(e).__name__}) from e
        if resp.status_code == 404:
            return None
        if not resp.is_success:
            logger.error(f"Failed to load remediation: HTTP {resp.status_code}")
            raise RemediationLoadFailed({"upstream_status": resp.status_code})
        try:
            return resp.json()
        except Exception as e:
            logger.error(f"Failed to load remediation: unreadable body ({type(e).__name__})")
            raise RemediationLoadFailed({"upstream_status": resp.status_code,
                                         "error_class": type(e).__name__}) from e

    async def _end_unfinished(self, remediation_id: str, reason: str):
        """The ending of a run that did not finish: nothing pushed, the item back to pending."""
        await self._release_unfinished(remediation_id, reason)
        # An llm_error was told to the tab when the loop gave up.
        code = {"max_iterations": "iteration_limit", "claim_lost": "claim_lost", "idle": "idle_timeout"}.get(reason)
        if code:
            await self.callback.on_error(safe_error(code, codefix=True), recoverable=False, code=code)
        await self.callback.on_complete(remediation_id, "incomplete")

    async def _release_unfinished(self, remediation_id: str, reason: str):
        """Give the item back after an unfinished run, keeping every block for a person.

        Written once: the run's own ending, a stop's (cancelled run) or cleanup's,
        whichever comes first. On an item another session took, the webapp
        applies none of it. A stop that lands after the push says what reached
        GitHub: the PR the run opened, or the branch it pushed.
        """
        if self._ended or not self._claimed:
            return
        if self._pr_ending:
            # The PR exists: the item records it, as the run's own ending would have.
            self.state.status = "completed"
            await self._write_ending(remediation_id, self._pr_ending)
            return
        self.state.status = "incomplete"
        if self._pushed_branch:
            await self._write_ending(remediation_id, {
                "status": "pending",
                "fixBranch": self._pushed_branch,
                "agentNotes": (f"The run ended after it pushed branch {self._pushed_branch}, before it "
                               "opened a pull request. Open one from the branch in GitHub; every "
                               "proposed block is kept on this item."),
            })
            return
        note = UNFINISHED_NOTES.get(reason, UNFINISHED_NOTES["stopped"]).format(
            limit=self.state.settings.max_iterations, idle_minutes=IDLE_DEADLINE_SECONDS // 60)
        if self.state.committable:
            note += (f" Changes to {len(self.state.committable)} file(s) were left out of any pull "
                     "request; every proposed block is kept on this item.")
        await self._write_ending(remediation_id, {
            "status": "pending",
            "agentNotes": note,
        })

    def _claim_url(self, remediation_id: str) -> str:
        return f"{WEBAPP_API_URL}/api/remediations/{remediation_id}/codefix-claim"

    def _claim_body(self) -> dict:
        # The internal key passes every project's items: the route checks the item
        # is in the ticket's project on every call.
        return {"sessionId": self.state.session_id, "projectId": self.state.project_id}

    async def _claim(self, remediation_id: str) -> tuple[str, dict]:
        """Take the item for this session: `claimed`, `held`, `installing` or `unavailable`.

        `unavailable` refuses the run too: without the webapp's answer nothing
        says another session is not already fixing the item. The second item of
        the pair is safe detail for the tab.
        """
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(self._claim_url(remediation_id), headers=INTERNAL_HEADERS,
                                         json=self._claim_body())
        except (Exception, asyncio.CancelledError) as e:
            # The claim may have landed before its answer was lost (a timeout, a
            # stop), which would hold the item for two minutes: give it back. The
            # release applies only to this session's claim, so it changes nothing
            # when the claim never landed.
            await self._release(remediation_id, {"status": "pending"})
            if isinstance(e, asyncio.CancelledError):
                raise
            logger.error(f"CodeFix claim failed: {type(e).__name__}: {e}")
            return "unavailable", {"error_class": type(e).__name__}
        if resp.is_success:
            return "claimed", {}
        if resp.status_code == 409 and _answer_code(resp) == "core_plugin_operation":
            return "installing", {}
        if resp.status_code == 409:
            logger.info(f"CodeFix claim refused: another session holds remediation {remediation_id}")
            return "held", {}
        logger.error(f"CodeFix claim failed: HTTP {resp.status_code}")
        return "unavailable", {"upstream_status": resp.status_code}

    async def _heartbeat(self, remediation_id: str) -> Optional[bool]:
        """Refresh this session's claim. False: the claim is gone; None: no answer."""
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.patch(self._claim_url(remediation_id), headers=INTERNAL_HEADERS,
                                          json=self._claim_body())
        except Exception as e:
            logger.warning(f"CodeFix heartbeat failed: {type(e).__name__}: {e}")
            return None
        # 409: another session holds the item now. 404: the item is gone (deleted
        # mid-run). Either way nothing this run pushes belongs on it.
        if resp.status_code in (404, 409):
            return False
        if not resp.is_success:
            logger.warning(f"CodeFix heartbeat failed: HTTP {resp.status_code}")
            return None
        return True

    def _start_heartbeat(self, remediation_id: str):
        stop = self._heartbeat_stop = asyncio.Event()

        async def beat():
            # One beat per interval until _stop_heartbeat wakes it.
            while not stop.is_set():
                try:
                    await asyncio.wait_for(stop.wait(), timeout=CLAIM_HEARTBEAT_SECONDS)
                except asyncio.TimeoutError:
                    if await self._heartbeat(remediation_id) is False:
                        logger.warning(f"CodeFix claim on {remediation_id} lost (taken over, or the item is gone)")
                        self.claim_lost = True
                        return

        self._heartbeat_task = asyncio.create_task(beat())

    def _stop_heartbeat(self):
        if self._heartbeat_stop is not None:
            self._heartbeat_stop.set()
        task, self._heartbeat_task = self._heartbeat_task, None
        if task and not task.done():
            task.cancel()

    async def _write_ending(self, remediation_id: str, ending: dict) -> Optional[bool]:
        """The run's one ending, decided once and written even when a stop lands meanwhile.

        Marked decided first, so a later stop or cleanup never replaces it with a
        second one. The write is shielded from a stop and kept, so cleanup()
        finishes it, and resends it when it got no answer (_finish_ending).

        Every ending of a run that reached the review loop carries its review
        history, so after a reload a person still sees what was proposed,
        accepted and rejected: a PR, no fix, an unfinished run, a stop, a refused
        or failed push. A run refused before the loop proposed nothing and leaves
        the last run's history on the item.
        """
        self._ended = True
        if self._reached_loop or self.state.diff_blocks:
            ending = {**ending, "fileChanges": serialize_file_changes(self.state.diff_blocks)}
        self._ending = (remediation_id, ending)
        self._ending_task = asyncio.ensure_future(self._release(remediation_id, ending))
        return await asyncio.shield(self._ending_task)

    async def _finish_ending(self) -> None:
        """See the decided ending through to the webapp before the run goes away.

        Waits for a write still in flight (a stop cancelled the run during it),
        then resends one that got no answer. A resend is safe: the webapp applies
        an ending only to a row this session still holds, so one that already
        landed answers 409 and changes nothing. Without it the item would stay
        `in_progress` until its claim went stale, and its notes and review
        history would be lost.
        """
        if self._ending is None:
            return
        task = self._ending_task
        if task is not None and not task.done():
            await asyncio.wait({task})
        landed = None if task is None or task.cancelled() or task.exception() else task.result()
        remediation_id, ending = self._ending
        for delay in ENDING_RETRY_DELAYS:
            if landed is not None:
                return
            await asyncio.sleep(delay)
            landed = await self._release(remediation_id, ending)
        if landed is None:
            logger.error(f"CodeFix ending for remediation {remediation_id} got no answer after "
                         f"{len(ENDING_RETRY_DELAYS) + 1} tries; the item stays in progress until its claim goes stale")

    async def _release(self, remediation_id: str, ending: dict) -> Optional[bool]:
        """Write the ending and give the item back, only while this session holds it.

        The webapp applies it only to a row still `in_progress` under this
        session id, so a session whose claim went stale and was taken changes
        nothing on the new holder's row. True: written. False: refused (another
        session holds the item, or the body was refused), which a resend cannot
        change. None: no answer (unreachable, a timeout, a 5xx).
        """
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.request(
                    "DELETE", self._claim_url(remediation_id), headers=INTERNAL_HEADERS,
                    json={**ending, **self._claim_body()})
        except Exception as e:
            logger.error(f"Failed to write the CodeFix ending: {type(e).__name__}: {e}")
            return None
        if resp.status_code == 409:
            logger.warning(f"CodeFix ending not written: this session no longer holds remediation {remediation_id}")
            return False
        if not resp.is_success:
            logger.error(f"Failed to write the CodeFix ending: HTTP {resp.status_code}")
            return None if resp.status_code >= 500 else False
        return True

    async def _init_llm(self):
        """Initialize LLM client using centralized setup_llm."""
        from orchestrator_helpers.llm_setup import setup_llm, _resolve_provider_key

        model = self.state.settings.model
        logger.info(f"Setting up codefix LLM: {model}")

        settings = getattr(self, '_settings_dict', {}) or {}
        user_providers = settings.get("user_llm_providers", [])
        custom_config = settings.get("custom_llm_config")

        openai_p = _resolve_provider_key(user_providers, "openai")
        anthropic_p = _resolve_provider_key(user_providers, "anthropic")
        openrouter_p = _resolve_provider_key(user_providers, "openrouter")
        bedrock_p = _resolve_provider_key(user_providers, "bedrock")
        deepseek_p = _resolve_provider_key(user_providers, "deepseek")
        gemini_p = _resolve_provider_key(user_providers, "gemini")
        glm_p = _resolve_provider_key(user_providers, "glm")
        kimi_p = _resolve_provider_key(user_providers, "kimi")
        qwen_p = _resolve_provider_key(user_providers, "qwen")
        xai_p = _resolve_provider_key(user_providers, "xai")
        mistral_p = _resolve_provider_key(user_providers, "mistral")

        return setup_llm(
            model,
            openai_api_key=(openai_p or {}).get("apiKey"),
            anthropic_api_key=(anthropic_p or {}).get("apiKey"),
            openrouter_api_key=(openrouter_p or {}).get("apiKey"),
            deepseek_api_key=(deepseek_p or {}).get("apiKey"),
            gemini_api_key=(gemini_p or {}).get("apiKey"),
            glm_api_key=(glm_p or {}).get("apiKey"),
            kimi_api_key=(kimi_p or {}).get("apiKey"),
            qwen_api_key=(qwen_p or {}).get("apiKey"),
            xai_api_key=(xai_p or {}).get("apiKey"),
            mistral_api_key=(mistral_p or {}).get("apiKey"),
            aws_access_key_id=(bedrock_p or {}).get("awsAccessKeyId"),
            aws_secret_access_key=(bedrock_p or {}).get("awsSecretKey"),
            aws_bearer_token=(bedrock_p or {}).get("awsBearerToken"),
            aws_region=(bedrock_p or {}).get("awsRegion") or "us-east-1",
            custom_llm_config=custom_config,
        )

    async def _call_llm(self, system: str, messages: list) -> dict:
        """Call the LLM and return structured response."""
        from langchain_core.messages import SystemMessage, HumanMessage, AIMessage, ToolMessage

        lc_messages = [SystemMessage(content=system)]

        for msg in messages:
            role = msg["role"]
            content = msg["content"]
            if role == "user":
                if isinstance(content, list):
                    # Check if all items are tool_results — use ToolMessage for each
                    all_tool_results = all(
                        isinstance(item, dict) and item.get("type") == "tool_result"
                        for item in content
                    )
                    if all_tool_results:
                        for item in content:
                            tool_content = item.get("content", "")
                            if item.get("is_error"):
                                tool_content = f"[ERROR] {tool_content}"
                            lc_messages.append(ToolMessage(
                                content=tool_content,
                                tool_call_id=item.get("tool_use_id", ""),
                            ))
                    else:
                        parts = []
                        for item in content:
                            if isinstance(item, dict) and item.get("type") == "tool_result":
                                prefix = "[ERROR] " if item.get("is_error") else ""
                                parts.append(
                                    f"Tool result ({item.get('tool_use_id', '')}):\n"
                                    f"{prefix}{item.get('content', '')}"
                                )
                            else:
                                parts.append(str(item))
                        lc_messages.append(HumanMessage(content="\n\n".join(parts)))
                else:
                    lc_messages.append(HumanMessage(content=content))
            elif role == "assistant":
                # Extract text content
                if isinstance(content, list):
                    text_parts = [
                        b["text"] for b in content
                        if isinstance(b, dict) and b.get("type") == "text"
                    ]
                    ai_content = "\n".join(text_parts) if text_parts else ""
                else:
                    ai_content = content or ""

                # Reconstruct tool_calls for LangChain if the assistant used tools
                tool_uses = msg.get("tool_uses", [])
                if tool_uses:
                    lc_tool_calls = [
                        {
                            "id": tu["id"],
                            "name": tu["name"],
                            "args": tu["input"],
                        }
                        for tu in tool_uses
                    ]
                    lc_messages.append(AIMessage(
                        content=ai_content,
                        tool_calls=lc_tool_calls,
                    ))
                else:
                    lc_messages.append(AIMessage(content=ai_content))

        llm = self.llm_client.bind_tools([
            {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}
            for t in CODEFIX_TOOLS
        ])

        from orchestrator_helpers.llm_retry import retry_llm_call
        debug = debug_logging()
        if debug:
            # An earlier reply's tool calls are already in the log, as that reply.
            logger.debug("Model prompt:\n" + "\n\n".join(
                f"[{type(m).__name__}] {m.content}" for m in lc_messages))
        response = await retry_llm_call(llm, lc_messages, label="cypherfix codefix")

        result = {
            "content": (
                response.content
                if isinstance(response.content, list)
                else [{"type": "text", "text": response.content}]
            ),
            "stop_reason": "end_turn",
            "tool_uses": [],
        }

        if hasattr(response, "tool_calls") and response.tool_calls:
            result["stop_reason"] = "tool_use"
            for tc in response.tool_calls:
                result["tool_uses"].append({
                    "id": tc.get("id", ""),
                    "name": tc["name"],
                    "input": tc["args"],
                })

        if debug:
            logger.debug(f"Model reply:\n{json.dumps(result, ensure_ascii=False, default=str)}")
        return result

    def add_guidance(self, message: str):
        """Add user guidance to be injected in next iteration."""
        self.guidance_messages.append(message)

    async def cleanup(self):
        """Give back this session's claim if its run wrote no ending, then tear down.

        Only this session's claim: a session that never got it, or whose run
        already ended, leaves the item to whoever holds it now.
        """
        self._stop_heartbeat()
        if self.state.remediation_id and self._claimed and not self._ended:
            try:
                await self._release_unfinished(self.state.remediation_id, "stopped")
                logger.info(f"Released remediation {self.state.remediation_id} (session interrupted)")
            except Exception as e:
                logger.error(f"Failed to release remediation: {e}")
        try:
            await self._finish_ending()
        except Exception as e:
            logger.error(f"Failed to finish the CodeFix ending: {type(e).__name__}: {e}")

        # Both teardowns below remove the worktree, which git may still be writing.
        clone = self._clone_task
        if clone is not None and not clone.done():
            logger.info("Waiting for the stopped clone to end before removing its worktree")
            await asyncio.wait({clone})

        # Tear down the build sandbox (and its worktree on the orchestrator side).
        if self.state.job_id:
            await sandbox_client.teardown(self.state.job_id)

        if self.repo_manager:
            logger.info("Cleaning up cloned repository")
            self.repo_manager.cleanup()
