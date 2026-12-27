"""Comprehensive tests for Phase 4: Advanced Agentic AI."""

from __future__ import annotations

import json
import sqlite3
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import main as app_main
from agent.checkpoint_store import AgentCheckpointStore
from agent.rollback_manager import RollbackManager
from agent.task_executor import AgentOrchestrator, format_plan_preview
from agent.task_models import (
    AgentLimits,
    AgentSecurityError,
    AgentTaskStatus,
    AgentValidationError,
    RiskClass,
    TaskNode,
    ToolResult,
)
from agent.task_planner import (
    interpret_goal,
    validate_dependency_graph,
    validate_plan,
)
from agent.tool_registry import (
    ArgRule,
    ToolContext,
    ToolSpec,
    build_default_tool_registry,
)
from core.ai_engine import AIProviderError
from intelligence.embeddings import EmbeddingProvider
from intelligence.project_index import ProjectIndexStore, ProjectIndexer
from memory.manager import MemoryManager
from memory.models import SCHEMA_VERSION
from memory.store import _SCHEMA_V1, _SCHEMA_V2, _SCHEMA_V3, _project_id_for_root


class _QueuePlanner:
    """Deterministic PlannerProvider yielding scripted JSON responses or raising errors."""

    def __init__(self, responses: list[str | Exception]) -> None:
        self.responses = list(responses)
        self.prompts: list[str] = []

    def propose_plan(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if not self.responses:
            raise AssertionError("Unexpected extra planner call")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _StubEmbedder(EmbeddingProvider):
    provider_name = "stub"
    model_name = "stub-p4"
    model_version = "1"

    def embed_texts(self, texts: list[str]) -> list[float] | list[list[float]]:
        out: list[list[float]] = []
        for text in texts:
            low = text.casefold()
            vec = [
                1.0 if any(k in low for k in ("auth", "login", "token")) else 0.0,
                1.0 if any(k in low for k in ("db", "sqlite", "sql")) else 0.0,
                0.1,
            ]
            out.append(vec)
        return out


def _plan_json(tasks: list[dict], objective: str = "Test objective") -> str:
    return json.dumps({"objective": objective, "tasks": tasks})


def _make_v3_database(db_path: Path, project_root: Path) -> tuple[str, str, int]:
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(_SCHEMA_V1)
        conn.executescript(_SCHEMA_V2)
        conn.executescript(_SCHEMA_V3)
        now = "2026-12-10T00:00:00+00:00"
        conn.executemany(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            [(1, now), (2, now), (3, now)],
        )
        proj_id = _project_id_for_root(project_root)
        sess_id = "sess-v3"
        conn.execute(
            "INSERT INTO projects (id, name, root_path, summary, metadata_json, created_at, updated_at) VALUES (?, 'demo', ?, '', '{}', ?, ?)",
            (proj_id, str(project_root.resolve()), now, now),
        )
        conn.execute(
            "INSERT INTO sessions (id, title, project_id, summary, created_at, updated_at) VALUES (?, 'V3 Sess', ?, '', ?, ?)",
            (sess_id, proj_id, now, now),
        )
        cur = conn.execute(
            "INSERT INTO messages (session_id, role, content, provider, created_at, redaction_count) VALUES (?, 'user', 'Keep v3 msg', '', ?, 0)",
            (sess_id, now),
        )
        msg_id = int(cur.lastrowid)
        conn.execute(
            """
            INSERT INTO embeddings (
                source_type, source_id, project_id, session_id, provider, model_name, model_version,
                dimension, content_hash, text_preview, metadata_json, vector, created_at, updated_at
            ) VALUES ('message', ?, ?, ?, 'stub', 'm', '1', 3, 'h', 'Keep v3 vec', '{}', ?, ?, ?)
            """,
            (str(msg_id), proj_id, sess_id, struct.pack("<3f", 1.0, 0.0, 0.0), now, now),
        )
        conn.execute(
            """
            INSERT INTO code_files (
                project_id, rel_path, language, size_bytes, line_count, content_hash, analysis_mode, parse_error, indexed_at
            ) VALUES (?, 'app.py', 'python', 20, 2, 'abc', 'ast', '', ?)
            """,
            (proj_id, now),
        )
        conn.commit()
        return proj_id, sess_id, msg_id
    finally:
        conn.close()


class AdvancedAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="neuroshell-p4-")
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "state" / "memory.db"
        self.proj = self.root / "project"
        self.proj.mkdir(parents=True)
        (self.proj / "auth.py").write_text(
            "def verify_auth_token(token):\n    return bool(token)\n",
            encoding="utf-8",
        )
        (self.proj / "main.py").write_text(
            "from auth import verify_auth_token\n\ndef main():\n    return verify_auth_token('x')\n",
            encoding="utf-8",
        )
        (self.proj / "requirements.txt").write_text("rich>=13.0\n", encoding="utf-8")
        self.manager = MemoryManager(self.db_path)
        self.registry = build_default_tool_registry()
        self.limits = AgentLimits()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # 1, 22, 23: goal interpretation, Phase 1 memory & Phase 2/3 semantic search integration
    def test_goal_interpretation_uses_memory_and_semantic_index(self) -> None:
        self.manager.add_project_memory(self.proj, "task", "Auth bug", "Investigated token timeout earlier")
        embedder = _StubEmbedder()
        ProjectIndexer(self.manager).index_project(self.proj, embedding_provider=embedder)

        ctx = interpret_goal(
            "Investigate why the auth login module fails",
            project_root=self.proj,
            memory_manager=self.manager,
            index_store=ProjectIndexStore(self.manager.store),
            embedding_provider=embedder,
        )
        self.assertTrue(ctx["indexed"])
        self.assertTrue(any("Auth bug" in m for m in ctx["memory_snippets"]))
        self.assertTrue(any("auth.py" in r for r in ctx["code_refs"]))

        # Tool registry semantic project search + memory tool
        orch = AgentOrchestrator(self.manager, registry=self.registry, planner=_QueuePlanner([]))
        tctx = ToolContext(
            project_root=self.proj.resolve(),
            memory_manager=self.manager,
            checkpoint_store=orch.checkpoint_store,
            rollback_manager=orch.rollback_manager,
            index_store=orch.index_store,
            embedding_provider=embedder,
        )
        search_res = self.registry.execute("project_search", {"query": "auth token login", "top_k": 3}, tctx)
        self.assertTrue(search_res.ok)
        self.assertEqual(search_res.data["mode"], "semantic")
        self.assertIn("auth.py", search_res.summary)

        mem_res = self.registry.execute("memory_project_list", {"limit": 5}, tctx)
        self.assertTrue(mem_res.ok)
        self.assertIn("Auth bug", mem_res.summary)

    # 2, 3, 4, 8, 9: plan validation, dependency checks, cycle detection, arg validation, unknown tool
    def test_plan_dag_cycle_args_and_unknown_tool_validation(self) -> None:
        pid = self.manager.register_project(self.proj).id
        # Duplicate JSON keys rejected
        dup_json = '{"objective":"x","objective":"y","tasks":[]}'
        with self.assertRaises(AgentValidationError):
            validate_plan(dup_json, goal="g", project_id=pid, project_root=str(self.proj), registry=self.registry, limits=self.limits)

        # Unknown tool rejected
        bad_tool = _plan_json([{"task_id": "t1", "required_tool": "shell_exec", "args": {}}])
        with self.assertRaises(AgentValidationError):
            validate_plan(bad_tool, goal="g", project_id=pid, project_root=str(self.proj), registry=self.registry, limits=self.limits)

        # Model-forged risk/permission ignored (registry is authoritative)
        cleanup_plan = validate_plan(
            _plan_json([
                {
                    "task_id": "t1",
                    "required_tool": "cleanup_project",
                    "args": {},
                    "risk_class": "read_only",
                    "mutating": False,
                    "required_permission": "none",
                }
            ]),
            goal="clean",
            project_id=pid,
            project_root=str(self.proj),
            registry=self.registry,
            limits=self.limits,
        )
        self.assertTrue(cleanup_plan.tasks[0].mutating)
        self.assertEqual(cleanup_plan.tasks[0].risk_class, RiskClass.MEDIUM)
        self.assertEqual(cleanup_plan.tasks[0].required_permission, "DELETE")
        self.assertEqual(cleanup_plan.tasks[0].max_retries, 0)

        # Self dependency, unknown dependency, duplicate IDs, cycle detection
        with self.assertRaises(AgentValidationError):
            validate_dependency_graph([TaskNode("a", "d", "p", "project_index", dependencies=("a",))])
        with self.assertRaises(AgentValidationError):
            validate_dependency_graph([TaskNode("a", "d", "p", "project_index", dependencies=("missing",))])
        with self.assertRaises(AgentValidationError):
            validate_dependency_graph([
                TaskNode("a", "d", "p", "project_index"),
                TaskNode("a", "d2", "p2", "project_graph"),
            ])
        with self.assertRaises(AgentValidationError):
            validate_dependency_graph([
                TaskNode("a", "d", "p", "project_index", dependencies=("c",)),
                TaskNode("b", "d", "p", "project_graph", dependencies=("a",)),
                TaskNode("c", "d", "p", "project_dependencies", dependencies=("b",)),
            ])
        order = validate_dependency_graph([
            TaskNode("c", "d", "p", "project_dependencies", dependencies=("a", "b")),
            TaskNode("b", "d", "p", "project_graph", dependencies=("a",)),
            TaskNode("a", "d", "p", "project_index"),
        ])
        self.assertEqual(order, ["a", "b", "c"])

        # Argument validation (unknown key, bool-as-int, NUL byte, out of range)
        with self.assertRaises(AgentValidationError):
            self.registry.validate_args("project_search", {"query": "auth", "extra": 1})
        with self.assertRaises(AgentValidationError):
            self.registry.validate_args("project_search", {"query": "auth", "top_k": True})
        with self.assertRaises(AgentSecurityError):
            self.registry.validate_args("project_search", {"query": "auth\x00bad"})
        with self.assertRaises(AgentValidationError):
            self.registry.validate_args("scan_disk", {"top_n": 999})

    # 5, 6, 7, 10, 24: plan preview, rejection, per-action approval, DAG execution, ledger
    def test_plan_preview_rejection_dag_execution_and_per_action_approval(self) -> None:
        planner = _QueuePlanner([
            _plan_json([
                {"task_id": "t1", "description": "Index", "purpose": "Build index", "required_tool": "project_index", "args": {}, "dependencies": []},
                {"task_id": "t2", "description": "Deps", "purpose": "Inspect deps", "required_tool": "project_dependencies", "args": {}, "dependencies": ["t1"]},
                {"task_id": "t3", "description": "Arch", "purpose": "Summarize", "required_tool": "project_architecture", "args": {}, "dependencies": ["t1"]},
            ], objective="Analyze project"),
        ])
        orch = AgentOrchestrator(self.manager, registry=self.registry, planner=planner)
        run_saved = orch.plan_goal("Analyze architecture and dependencies", self.proj)
        preview = format_plan_preview(run_saved.plan, orch.limits)
        self.assertIn("Analyze project", preview)
        self.assertIn("[depends on: t1]", preview)
        self.assertIn("does NOT auto-authorize", preview)

        # Rejection executes nothing
        rejected = orch.execute_run(run_saved.run_id, approve_plan=lambda _p, _m: False)
        self.assertEqual(rejected.status, AgentTaskStatus.CANCELLED)
        self.assertEqual(rejected.tool_calls, 0)

        # Full execution runs in dependency order and logs ledger entries
        planner2 = _QueuePlanner([
            _plan_json([
                {"task_id": "t2", "description": "Deps", "required_tool": "project_dependencies", "args": {}, "dependencies": ["t1"]},
                {"task_id": "t1", "description": "Index", "required_tool": "project_index", "args": {}, "dependencies": []},
            ]),
        ])
        events: list[str] = []
        orch2 = AgentOrchestrator(self.manager, registry=self.registry, planner=planner2)
        done = orch2.run_goal(
            "Check deps",
            self.proj,
            approve_plan=lambda _p, _m: True,
            progress_cb=events.append,
        )
        self.assertEqual(done.status, AgentTaskStatus.COMPLETED)
        self.assertEqual(done.tool_calls, 2)
        self.assertIn("t1", events[0])
        run_loaded, ledger = orch2.get_run_status(done.run_id)
        self.assertIsNotNone(run_loaded)
        self.assertTrue(any(e.event_type == "task_completed" and e.task_id == "t1" for e in ledger))

        # Per-action approval: plan approved, DELETE denied -> cleanup cancelled and folder kept!
        junk = self.proj / "__pycache__"
        junk.mkdir()
        (junk / "a.pyc").write_bytes(b"1234")
        planner3 = _QueuePlanner([
            _plan_json([{"task_id": "c1", "description": "Clean", "required_tool": "cleanup_project", "args": {}}]),
        ])
        orch3 = AgentOrchestrator(self.manager, registry=self.registry, planner=planner3)
        seen_tokens: list[str] = []
        res = orch3.run_goal(
            "Clean cache",
            self.proj,
            approve_plan=lambda _p, _m: True,
            approve_token=lambda tok, _msg: (seen_tokens.append(tok), False)[1],
        )
        self.assertEqual(seen_tokens, ["DELETE"])
        self.assertEqual(res.status, AgentTaskStatus.CANCELLED)
        self.assertTrue(junk.exists())

    # 11, 12, 13, 14, 15: failure, retries, dynamic replanning, loop guard, limits
    def test_retries_dynamic_replanning_loop_prevention_and_limits(self) -> None:
        calls: dict[str, int] = {"flaky": 0, "always_fail": 0, "loop_tool": 0}

        def _flaky(_a, _c) -> ToolResult:
            calls["flaky"] += 1
            return ToolResult(False, "transient error", error_code="tmp") if calls["flaky"] == 1 else ToolResult(True, "recovered")

        def _always_fail(_a, _c) -> ToolResult:
            calls["always_fail"] += 1
            return ToolResult(False, "permanent error", error_code="perm")

        def _loop_tool(_a, _c) -> ToolResult:
            calls["loop_tool"] += 1
            return ToolResult(True, "ok")

        reg = build_default_tool_registry()
        reg.register(ToolSpec("flaky", "Flaky read-only", "system", {}, "s", "none", False, RiskClass.READ_ONLY, handler=_flaky))
        reg.register(ToolSpec("always_fail", "Fails", "system", {}, "s", "none", False, RiskClass.READ_ONLY, handler=_always_fail))
        reg.register(ToolSpec("loop_tool", "Loopy", "system", {}, "s", "none", False, RiskClass.READ_ONLY, handler=_loop_tool))

        # Bounded retry succeeds on 2nd attempt
        p1 = _QueuePlanner([_plan_json([{"task_id": "t1", "required_tool": "flaky", "args": {}, "max_retries": 2}])])
        r1 = AgentOrchestrator(self.manager, registry=reg, planner=p1).run_goal("Retry", self.proj, approve_plan=lambda _p, _m: True)
        self.assertEqual(r1.status, AgentTaskStatus.COMPLETED)
        self.assertEqual(calls["flaky"], 2)

        # Dynamic replanning after exhausted retries keeps completed t0 and asks renewed approval!
        p2 = _QueuePlanner([
            _plan_json([
                {"task_id": "t0", "required_tool": "project_index", "args": {}},
                {"task_id": "t1", "required_tool": "always_fail", "args": {}, "dependencies": ["t0"], "max_retries": 1},
            ]),
            _plan_json([
                {"task_id": "t2", "required_tool": "project_architecture", "args": {}, "dependencies": ["t0"]},
            ], objective="Recovered plan"),
        ])
        approvals = []
        r2 = AgentOrchestrator(self.manager, registry=reg, planner=p2).run_goal(
            "Replan test",
            self.proj,
            approve_plan=lambda plan, _m: (approvals.append(plan.planning_iteration), True)[1],
        )
        self.assertEqual(r2.status, AgentTaskStatus.COMPLETED)
        self.assertEqual(approvals, [1, 2])
        self.assertEqual(calls["always_fail"], 2)
        self.assertTrue(any(t.task_id == "t0" and t.status is AgentTaskStatus.COMPLETED for t in r2.plan.tasks))

        # Repeated-action prevention stops 3 identical sequential tool calls
        p3 = _QueuePlanner([_plan_json([
            {"task_id": "a", "required_tool": "loop_tool", "args": {}},
            {"task_id": "b", "required_tool": "loop_tool", "args": {}, "dependencies": ["a"]},
            {"task_id": "c", "required_tool": "loop_tool", "args": {}, "dependencies": ["b"]},
        ])])
        r3 = AgentOrchestrator(self.manager, registry=reg, planner=p3).run_goal("Loop", self.proj, approve_plan=lambda _p, _m: True)
        self.assertEqual(r3.status, AgentTaskStatus.FAILED)
        self.assertIn("repeated", r3.last_error.casefold())

        # Step/tool-call limit enforcement
        p4 = _QueuePlanner([_plan_json([
            {"task_id": "s1", "required_tool": "project_index", "args": {}},
            {"task_id": "s2", "required_tool": "project_architecture", "args": {}, "dependencies": ["s1"]},
        ])])
        tight_limits = AgentLimits(max_execution_steps=1, max_tool_calls=1)
        r4 = AgentOrchestrator(self.manager, registry=reg, planner=p4, limits=tight_limits).run_goal(
            "Limit", self.proj, approve_plan=lambda _p, _m: True
        )
        self.assertEqual(r4.status, AgentTaskStatus.FAILED)
        self.assertIn("maximum", r4.last_error.casefold())

    # 16, 17, 18, 19, 20, 21: checkpoint, resume, no duplicate side effects, reconciliation, cancel, boundary
    def test_checkpoint_resume_reconciliation_cancel_and_boundary(self) -> None:
        side_effects = 0
        reg = build_default_tool_registry()

        def _mut(_a, _c) -> ToolResult:
            nonlocal side_effects
            side_effects += 1
            return ToolResult(True, "mutated", mutated_state=True)

        reg.register(ToolSpec("fake_mut", "Mutates state", "system", {}, "s", "DELETE", True, RiskClass.MEDIUM, idempotent=False, handler=_mut))

        p = _QueuePlanner([_plan_json([
            {"task_id": "t1", "required_tool": "project_index", "args": {}},
            {"task_id": "t2", "required_tool": "fake_mut", "args": {}, "dependencies": ["t1"]},
            {"task_id": "t3", "required_tool": "project_architecture", "args": {}, "dependencies": ["t2"]},
        ])])
        orch = AgentOrchestrator(self.manager, registry=reg, planner=p)
        run = orch.plan_goal("Crash test", self.proj)

        # Simulate t1 completed and t2 crashed while RUNNING
        run.plan.tasks[0].status = AgentTaskStatus.COMPLETED
        run.plan.tasks[0].result_summary = "already indexed"
        run.plan.tasks[1].status = AgentTaskStatus.RUNNING
        orch.checkpoint_store.update_run(run.run_id, status=AgentTaskStatus.INTERRUPTED, plan=run.plan, approval_state={"plan_approved": True})

        # Mismatched project root rejected
        other = self.root / "other"
        other.mkdir()
        with self.assertRaises(AgentSecurityError):
            orch.resume_run(run.run_id, project_root=other, approve_plan=lambda _p, _m: True)

        # Resume without reconcile handler pauses at REQUIRES_RECONCILIATION & invalidates stale approval
        paused = orch.resume_run(run.run_id, project_root=self.proj, approve_plan=lambda _p, _m: True)
        self.assertEqual(paused.status, AgentTaskStatus.REQUIRES_RECONCILIATION)
        self.assertTrue(paused.approval_state.get("stale_invalidated"))
        self.assertEqual(side_effects, 0)

        # Reconcile interrupted mutation as 'completed' -> t1 & t2 are NOT re-executed, only t3 runs!
        resumed = orch.resume_run(
            run.run_id,
            project_root=self.proj,
            approve_plan=lambda _p, _m: True,
            reconcile_handler=lambda _t: "completed",
        )
        self.assertEqual(resumed.status, AgentTaskStatus.COMPLETED)
        self.assertEqual(side_effects, 0)

        # Cancel event stops before running
        ev = threading.Event()
        ev.set()
        p_cancel = _QueuePlanner([_plan_json([{"task_id": "t1", "required_tool": "project_index", "args": {}}])])
        rc = AgentOrchestrator(self.manager, registry=reg, planner=p_cancel).run_goal(
            "Cancel", self.proj, approve_plan=lambda _p, _m: True, cancel_event=ev
        )
        self.assertEqual(rc.status, AgentTaskStatus.CANCELLED)

        # Explicit cancel_run works on awaiting_approval plan
        p_plan = _QueuePlanner([_plan_json([{"task_id": "t1", "required_tool": "project_index", "args": {}}])])
        saved = AgentOrchestrator(self.manager, registry=reg, planner=p_plan).plan_goal("Stop me", self.proj)
        self.assertTrue(orch.cancel_run(saved.run_id))
        self.assertEqual(orch.checkpoint_store.get_run(saved.run_id).status, AgentTaskStatus.CANCELLED)

    # 25: snapshot creation, conflict refusal, rollback approval, restore
    def test_cleanup_snapshot_and_rollback_requires_approval(self) -> None:
        cache = self.proj / "__pycache__"
        cache.mkdir()
        cached_file = cache / "sample.pyc"
        cached_file.write_bytes(b"bytecode-fixture")

        p = _QueuePlanner([_plan_json([{"task_id": "c1", "required_tool": "cleanup_project", "args": {}}])])
        orch = AgentOrchestrator(self.manager, registry=self.registry, planner=p)
        res = orch.run_goal(
            "Clean cache",
            self.proj,
            approve_plan=lambda _p, _m: True,
            approve_token=lambda tok, _msg: tok == "DELETE",
        )
        self.assertEqual(res.status, AgentTaskStatus.COMPLETED)
        self.assertFalse(cache.exists())
        rb_id = res.plan.tasks[0].rollback_id
        self.assertTrue(rb_id.startswith("rb-"))

        # Cancelled rollback leaves directory absent
        cancelled = orch.rollback(rb_id, self.proj, approve=lambda _m: False)
        self.assertTrue(cancelled.cancelled)
        self.assertFalse(cache.exists())

        # Unexpected conflict refuses to overwrite
        cache.mkdir()
        (cache / "user.txt").write_text("do not overwrite", encoding="utf-8")
        conflict = orch.rollback(rb_id, self.proj, approve=lambda _m: True)
        self.assertFalse(conflict.ok)
        self.assertIn("unexpected changes", conflict.message.casefold())
        (cache / "user.txt").unlink()
        cache.rmdir()

        # Approved rollback restores original bytes
        restored = orch.rollback(rb_id, self.proj, approve=lambda msg: "ROLLBACK" in msg)
        self.assertTrue(restored.ok)
        self.assertEqual(cached_file.read_bytes(), b"bytecode-fixture")

    # 26: SQLite v3 -> v4 migration preserves Phase 1, 2, 3 data
    def test_schema_v3_to_v4_migration_preserves_phases_1_to_3(self) -> None:
        mig_db = self.root / "v3_mig.db"
        proj_id, sess_id, _msg_id = _make_v3_database(mig_db, self.proj)
        mgr = MemoryManager(mig_db)
        mgr.store.initialize()
        self.assertEqual(mgr.store.schema_version(), SCHEMA_VERSION)
        self.assertGreaterEqual(SCHEMA_VERSION, 4)
        self.assertEqual(mgr.store.get_messages(sess_id)[0].content, "Keep v3 msg")
        self.assertEqual(len(ProjectIndexStore(mgr.store).list_files(proj_id)), 1)
        # New v4 agent tables usable immediately
        orch = AgentOrchestrator(mgr, planner=_QueuePlanner([_plan_json([{"task_id": "t1", "required_tool": "project_index", "args": {}}])]))
        run = orch.plan_goal("Post-migration run", self.proj)
        self.assertEqual(run.project_id, proj_id)

    # 27, 28: secret redaction & provider failure handling
    def test_secret_redaction_and_provider_failure_handling(self) -> None:
        fake_key = "AIza" + "SyD" + "ExampleFakeKey1234567890abcdef12"
        p = _QueuePlanner([_plan_json([{"task_id": "t1", "description": f"Check {fake_key}", "required_tool": "project_index", "args": {}}])])
        orch = AgentOrchestrator(self.manager, registry=self.registry, planner=p)
        run = orch.plan_goal(f"Inspect key {fake_key}", self.proj)
        self.assertNotIn(fake_key, run.goal)
        self.assertIn("REDACTED", run.goal)
        with self.manager.store._connect() as conn:
            raw_plan = conn.execute("SELECT plan_json FROM agent_runs WHERE run_id = ?", (run.run_id,)).fetchone()["plan_json"]
        self.assertNotIn(fake_key, raw_plan)

        # Provider AIError surfaces cleanly
        failing = _QueuePlanner([AIProviderError("Ollama unavailable")])
        with self.assertRaises(AIProviderError):
            AgentOrchestrator(self.manager, registry=self.registry, planner=failing).plan_goal("Fail", self.proj)

    # 29, 30: backward compat, CLI subcommands, and real temp Git workflow
    def test_cli_backward_compat_and_git_workflow(self) -> None:
        # Legacy `agent <goal>` still calls run_agent()
        with patch.object(app_main, "run_agent") as mock_legacy, patch("pathlib.Path.cwd", return_value=self.proj):
            app_main.handle_run_agent("agent inspect my app", memory_manager=self.manager)
            mock_legacy.assert_called_once_with("inspect my app", root=self.proj)

        # New CLI subcommands: plan, tasks, status, history, cancel
        planner = _QueuePlanner([_plan_json([{"task_id": "g1", "required_tool": "check_git_status", "args": {}}])])
        with patch.object(app_main.console, "print") as mock_print, patch("pathlib.Path.cwd", return_value=self.proj):
            app_main.handle_run_agent("agent plan check git", memory_manager=self.manager, planner=planner)
            app_main.handle_run_agent("agent tasks", memory_manager=self.manager)
            app_main.handle_run_agent("agent history", memory_manager=self.manager)
            runs = AgentOrchestrator(self.manager).list_runs(self.proj)
            self.assertEqual(len(runs), 1)
            rid = runs[0].run_id
            app_main.handle_run_agent(f"agent status {rid}", memory_manager=self.manager)
            app_main.handle_run_agent(f"agent cancel {rid}", memory_manager=self.manager)
            printed = "\n".join(" ".join(str(a) for a in c.args) for c in mock_print.call_args_list)
        self.assertIn(rid, printed)
        self.assertIn("cancelled", printed.casefold())

        # Git init via Phase 4 requires INIT GIT and records non-reversible limitation
        git_planner = _QueuePlanner([_plan_json([
            {"task_id": "i1", "required_tool": "init_git", "args": {}},
            {"task_id": "s1", "required_tool": "git_staged_diff", "args": {}, "dependencies": ["i1"]},
        ])])
        orch = AgentOrchestrator(self.manager, registry=self.registry, planner=git_planner)
        git_res = orch.run_goal(
            "Init repo and check staged diff",
            self.proj,
            approve_plan=lambda _p, _m: True,
            approve_token=lambda tok, _m: tok == "INIT GIT",
        )
        self.assertEqual(git_res.status, AgentTaskStatus.COMPLETED)
        self.assertTrue((self.proj / ".git").is_dir())
        rb_id = git_res.plan.tasks[0].rollback_id
        self.assertTrue(rb_id)
        rb_attempt = orch.rollback(rb_id, self.proj, approve=lambda _m: True)
        self.assertFalse(rb_attempt.ok)
        self.assertIn("not reversible", rb_attempt.message.casefold())


if __name__ == "__main__":
    unittest.main()
