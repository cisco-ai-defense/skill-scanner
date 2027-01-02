# Copyright 2026 Cisco Systems, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Control Flow Graph (CFG) builder for dataflow analysis.

Builds control flow graphs from Python ASTs to enable accurate dataflow
analysis through control structures (if/else, loops, functions).
"""

import ast
import heapq
import logging
import time
from collections.abc import Iterator
from typing import Any, Generic, TypeVar

from ..parser.python_parser import PythonParser

T = TypeVar("T")


class CFGNode:
    """Control Flow Graph node."""

    def __init__(self, node_id: int, ast_node: Any, label: str = "") -> None:
        """Initialize CFG node.

        Args:
            node_id: Unique node ID
            ast_node: Associated AST node
            label: Optional label
        """
        self.id = node_id
        self.ast_node = ast_node
        self.label = label
        self.predecessors: list[CFGNode] = []
        self.successors: list[CFGNode] = []

    def __repr__(self) -> str:
        """String representation."""
        return f"CFGNode({self.id}, {self.label})"


class ControlFlowGraph:
    """Control Flow Graph."""

    def __init__(self) -> None:
        """Initialize CFG."""
        self.nodes: list[CFGNode] = []
        self.entry: CFGNode | None = None
        self.exit: CFGNode | None = None
        self._node_counter = 0

    def create_node(self, ast_node: Any, label: str = "") -> CFGNode:
        """Create a new CFG node.

        Args:
            ast_node: AST node
            label: Optional label

        Returns:
            New CFG node
        """
        node = CFGNode(self._node_counter, ast_node, label)
        self._node_counter += 1
        self.nodes.append(node)
        return node

    def add_edge(self, from_node: CFGNode, to_node: CFGNode) -> None:
        """Add an edge between two nodes.

        Args:
            from_node: Source node
            to_node: Target node
        """
        from_node.successors.append(to_node)
        to_node.predecessors.append(from_node)

    def get_successors(self, node: CFGNode) -> list[CFGNode]:
        """Get successor nodes.

        Args:
            node: CFG node

        Returns:
            List of successor nodes
        """
        return node.successors

    def get_predecessors(self, node: CFGNode) -> list[CFGNode]:
        """Get predecessor nodes.

        Args:
            node: CFG node

        Returns:
            List of predecessor nodes
        """
        return node.predecessors


class DataFlowAnalyzer(Generic[T]):
    """Generic dataflow analysis framework."""

    def __init__(self, parser: PythonParser) -> None:
        """Initialize dataflow analyzer.

        Args:
            parser: Python parser instance
        """
        self.parser = parser
        self.cfg: ControlFlowGraph | None = None
        # Where ``continue`` and ``break`` lead to, for every open loop.
        self._loops: list[tuple[CFGNode, CFGNode, set[bool]]] = []
        self.in_facts: dict[int, T] = {}
        self.out_facts: dict[int, T] = {}
        self.logger = logging.getLogger(__name__)
        # True if the most recent analyze() stopped early (time or iteration budget);
        # results are then a sound under-approximation. Initialized here so callers can
        # read it even if analyze() has not run yet.
        self.analysis_incomplete = False

    def build_cfg(self) -> ControlFlowGraph:
        """Build Control Flow Graph from AST.

        Returns:
            Control Flow Graph
        """
        # Get AST from parser (PythonParser uses self.tree)
        ast_root = getattr(self.parser, "tree", None)
        if not ast_root:
            self.logger.warning("Cannot build CFG: no AST available. Call parser.parse() first.")
            return ControlFlowGraph()

        # Clear old state when building a new CFG to prevent state leakage
        self.in_facts.clear()
        self.out_facts.clear()

        cfg = ControlFlowGraph()
        self._build_python_cfg(ast_root, cfg)
        self.cfg = cfg
        return cfg

    def _build_stmt_list(
        self,
        statements: list[ast.stmt],
        cfg: ControlFlowGraph,
        current: CFGNode,
    ) -> CFGNode | None:
        """Chain a sequence of statements from ``current``, returning the final exit node.

        ``None`` when a ``break`` or ``continue`` leaves the sequence on every path.
        """
        for stmt in statements:
            stmt_entry, stmt_exit = self._build_python_cfg(stmt, cfg)
            cfg.add_edge(current, stmt_entry)
            if stmt_exit is None:
                return None
            current = stmt_exit
        return current

    @staticmethod
    def _join(cfg: ControlFlowGraph, merge: CFGNode, *exits: CFGNode | None) -> CFGNode | None:
        """Lead every path that goes on to ``merge``. ``None`` when there is none."""
        for node in exits:
            if node is not None:
                cfg.add_edge(node, merge)
        return merge if any(node is not None for node in exits) else None

    def _build_loop(
        self, node: ast.While | ast.For | ast.AsyncFor, cfg: ControlFlowGraph, header: CFGNode, kind: str
    ) -> CFGNode:
        """Build the body and the ``else`` suite of a loop, returning the node behind it."""
        body_entry = cfg.create_node(node, f"{kind}_body")
        cfg.add_edge(header, body_entry)
        exit_node = cfg.create_node(node, f"{kind}_exit")
        self._loops.append((header, exit_node, set()))
        body_exit = self._build_stmt_list(node.body, cfg, body_entry)
        self._loops.pop()
        if body_exit is not None:
            cfg.add_edge(body_exit, header)
        # ``break`` goes to the exit node and so skips the ``else`` suite.
        orelse_exit = self._build_stmt_list(node.orelse, cfg, header) if node.orelse else header
        if orelse_exit is not None:
            cfg.add_edge(orelse_exit, exit_node)
        return exit_node

    def _build_python_cfg(self, node: ast.AST, cfg: ControlFlowGraph) -> tuple[CFGNode, CFGNode | None]:
        """Build CFG for Python AST, returning ``(entry_node, exit_node)``."""
        if isinstance(node, ast.Module):
            entry = cfg.create_node(node, "entry")
            cfg.entry = entry
            current = self._build_stmt_list(node.body, cfg, entry)
            exit_node = cfg.create_node(node, "exit")
            cfg.exit = exit_node
            if current is not None:
                cfg.add_edge(current, exit_node)
            return entry, exit_node

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            entry = cfg.create_node(node, "func_entry")
            if not cfg.entry:
                cfg.entry = entry
            current = self._build_stmt_list(node.body, cfg, entry)
            exit_node = cfg.create_node(node, "func_exit")
            if not cfg.exit:
                cfg.exit = exit_node
            if current is not None:
                cfg.add_edge(current, exit_node)
            return entry, exit_node

        elif isinstance(node, ast.If):
            cond_node = cfg.create_node(node.test, "if_cond")
            then_entry = cfg.create_node(node, "then_entry")
            cfg.add_edge(cond_node, then_entry)
            then_exit = self._build_stmt_list(node.body, cfg, then_entry)

            merge = cfg.create_node(node, "if_merge")
            else_exit: CFGNode | None = cond_node
            if node.orelse:
                else_entry = cfg.create_node(node, "else_entry")
                cfg.add_edge(cond_node, else_entry)
                else_exit = self._build_stmt_list(node.orelse, cfg, else_entry)
            return cond_node, self._join(cfg, merge, then_exit, else_exit)

        elif isinstance(node, ast.While):
            cond_node = cfg.create_node(node.test, "while_cond")
            return cond_node, self._build_loop(node, cfg, cond_node, "while")

        elif isinstance(node, (ast.For, ast.AsyncFor)):
            iter_node = cfg.create_node(node.iter, "for_iter")
            return iter_node, self._build_loop(node, cfg, iter_node, "for")

        elif isinstance(node, (ast.Break, ast.Continue)) and self._loops:
            jump = cfg.create_node(node, type(node).__name__)
            leaves = isinstance(node, ast.Break)
            header, behind, jumps = self._loops[-1]
            cfg.add_edge(jump, behind if leaves else header)
            jumps.add(leaves)
            return jump, None

        elif isinstance(node, (ast.With, ast.AsyncWith)):
            with_entry = cfg.create_node(node, "with_entry")
            return with_entry, self._build_stmt_list(node.body, cfg, with_entry)

        elif isinstance(node, ast.Try) or (hasattr(ast, "TryStar") and isinstance(node, ast.TryStar)):
            try_entry = cfg.create_node(node, "try_entry")
            finally_entry = cfg.create_node(node, "finally_entry") if node.finalbody else None
            outer = self._loops[-1] if self._loops else None
            if finally_entry is not None and outer is not None:
                self._loops.append((finally_entry, finally_entry, set()))  # A jump runs the ``finally`` suite first
            body_exit = self._build_stmt_list(node.body, cfg, try_entry)
            if node.orelse and body_exit is not None:
                body_exit = self._build_stmt_list(node.orelse, cfg, body_exit)

            try_merge = cfg.create_node(node, "try_merge")
            exits = [body_exit]
            for handler in node.handlers:
                handler_entry = cfg.create_node(handler, "except_entry")
                cfg.add_edge(try_entry, handler_entry)
                exits.append(self._build_stmt_list(handler.body, cfg, handler_entry))
            merged = self._join(cfg, try_merge, *exits)
            if finally_entry is None:
                return try_entry, merged

            pending = self._loops.pop()[2] if outer is not None else set()
            if merged is not None:
                cfg.add_edge(merged, finally_entry)
            finally_exit = self._build_stmt_list(node.finalbody, cfg, finally_entry)
            if finally_exit is not None and outer is not None:
                for leaves in pending:  # Each jump goes on to where it was going
                    cfg.add_edge(finally_exit, outer[1] if leaves else outer[0])
                    outer[2].add(leaves)
            return try_entry, finally_exit

        elif isinstance(node, ast.Match):
            subject_node = cfg.create_node(node.subject, "match_subject")
            merge = cfg.create_node(node, "match_merge")
            if not node.cases:
                cfg.add_edge(subject_node, merge)
                return subject_node, merge
            has_wildcard = False
            case_exits: list[CFGNode | None] = []
            for case in node.cases:
                case_entry = cfg.create_node(case, "match_case")
                cfg.add_edge(subject_node, case_entry)
                case_exits.append(self._build_stmt_list(case.body, cfg, case_entry))
                if isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None and case.guard is None:
                    has_wildcard = True
            if not has_wildcard:
                case_exits.append(subject_node)
            return subject_node, self._join(cfg, merge, *case_exits)

        else:
            simple = cfg.create_node(node, type(node).__name__)
            return simple, simple

    # Wall-clock budget (seconds) for a single dataflow run. The fixpoint can do a
    # large amount of work on big, deeply-looping functions; this bounds it so the
    # analyzer degrades gracefully with a clear warning instead of appearing to hang
    # (and being killed by an outer process timeout). Override per instance if needed.
    max_analysis_seconds: float = 30.0

    def analyze(self, initial_fact: T, forward: bool = True, max_iteration_multiplier: int = 1000) -> None:
        """Run dataflow analysis using worklist algorithm.

        Args:
            initial_fact: Initial dataflow fact
            forward: True for forward analysis, False for backward
            max_iteration_multiplier: Base multiplier for max iterations (default: 1000, increased from 500)
                                      Max iterations = CFG nodes * effective_multiplier
                                      Adaptive limits based on CFG size to handle complex files
        """
        # True if the fixpoint stopped early (time or iteration budget); results are
        # then a sound under-approximation rather than a fully-converged fixpoint.
        self.analysis_incomplete = False
        if not self.cfg:
            self.build_cfg()

        if not self.cfg or not self.cfg.nodes:
            return

        # Clear facts dictionaries to ensure clean state (defensive programming)
        # This prevents any potential state leakage from previous analyses
        self.in_facts.clear()
        self.out_facts.clear()

        for node in self.cfg.nodes:
            self.in_facts[node.id] = initial_fact
            self.out_facts[node.id] = initial_fact

        # Nodes are taken in the order the code runs. A loop then settles before anything
        # after it is looked at, and a file of many loops costs about as much as its length.
        order = self._visiting_order(forward)
        by_rank = {rank: node for rank, node in enumerate(order)}
        rank_of = {node.id: rank for rank, node in by_rank.items()}
        worklist = list(by_rank)
        in_worklist = set(worklist)

        iteration_count = 0
        cfg_size = len(self.cfg.nodes)
        max_iterations = self.iteration_limit(cfg_size, max_iteration_multiplier)
        deadline = time.monotonic() + self.max_analysis_seconds
        # Only consult the clock periodically to keep the hot loop cheap.
        time_check_interval = 2048

        while worklist:
            iteration_count += 1

            # Safety check to prevent infinite loops
            if iteration_count > max_iterations:
                self.logger.warning(
                    f"Dataflow analysis exceeded max iterations ({max_iterations:,} iterations, "
                    f"CFG size: {cfg_size} nodes). Stopping early; results for this unit may be incomplete."
                )
                self.analysis_incomplete = True
                break

            # Wall-clock safety budget: a deeply-looping function can take a very long
            # time to reach the iteration cap. Stop gracefully with a clear warning so
            # the scan never appears to hang (and is not killed by an outer timeout).
            if iteration_count % time_check_interval == 0 and time.monotonic() > deadline:
                self.logger.warning(
                    f"Dataflow analysis exceeded its time budget "
                    f"({self.max_analysis_seconds:.0f}s, CFG size: {cfg_size} nodes, "
                    f"{iteration_count:,} iterations). Stopping early; results for this "
                    f"unit may be incomplete. Consider splitting very large functions."
                )
                self.analysis_incomplete = True
                break

            rank = heapq.heappop(worklist)
            in_worklist.discard(rank)
            node = by_rank[rank]

            if forward:
                pred_facts = [self.out_facts[pred.id] for pred in node.predecessors]
                if pred_facts:
                    in_fact = self.merge(pred_facts)
                else:
                    in_fact = initial_fact

                self.in_facts[node.id] = in_fact

                out_fact = self.transfer(node, in_fact)

                if out_fact != self.out_facts[node.id]:
                    self.out_facts[node.id] = out_fact

                    for succ in node.successors:
                        rank = rank_of[succ.id]
                        if rank not in in_worklist:
                            heapq.heappush(worklist, rank)
                            in_worklist.add(rank)
            else:
                succ_facts = [self.in_facts[succ.id] for succ in node.successors]
                if succ_facts:
                    out_fact = self.merge(succ_facts)
                else:
                    out_fact = initial_fact

                self.out_facts[node.id] = out_fact

                in_fact = self.transfer(node, out_fact)

                if in_fact != self.in_facts[node.id]:
                    self.in_facts[node.id] = in_fact

                    for pred in node.predecessors:
                        rank = rank_of[pred.id]
                        if rank not in in_worklist:
                            heapq.heappush(worklist, rank)
                            in_worklist.add(rank)

    @staticmethod
    def iteration_limit(cfg_size: int, multiplier: int) -> int:
        """Bound the visits of one run.

        A run that settles needs a few visits per node, so reaching the limit means that
        facts are missing. Small graphs get more visits per node.
        """
        scale = next((scale for size, scale in ((20, 1.0), (50, 0.8), (100, 0.6), (200, 0.4)) if cfg_size < size), 0.3)
        return max(min(cfg_size * int(multiplier * scale), 100_000), min(cfg_size * 20, 10_000_000))

    def _visiting_order(self, forward: bool) -> list[CFGNode]:
        """Order the nodes so that each comes after the nodes it depends on, loops aside."""
        assert self.cfg is not None

        def following(node: CFGNode) -> Iterator[CFGNode]:
            # The body of a loop is its first edge. Taken last here, it ends up before what follows the loop.
            return reversed(node.successors if forward else node.predecessors)

        finished: list[CFGNode] = []
        seen: set[int] = set()
        for root in self.cfg.nodes if forward else reversed(self.cfg.nodes):
            if root.id in seen:
                continue
            seen.add(root.id)
            stack = [(root, following(root))]
            while stack:
                node, targets = stack[-1]
                for target in targets:
                    if target.id not in seen:
                        seen.add(target.id)
                        stack.append((target, following(target)))
                        break
                else:
                    finished.append(node)
                    stack.pop()
        return finished[::-1]

    def transfer(self, node: CFGNode, in_fact: T) -> T:
        """Transfer function for dataflow analysis.

        Args:
            node: CFG node
            in_fact: Input dataflow fact

        Returns:
            Output dataflow fact
        """
        return in_fact

    def merge(self, facts: list[T]) -> T:
        """Merge multiple dataflow facts.

        Args:
            facts: List of facts to merge

        Returns:
            Merged fact
        """
        if facts:
            return facts[0]
        raise NotImplementedError("merge must be implemented by subclass")

    def get_reaching_definitions(self, node: CFGNode) -> T:
        """Get reaching definitions at a node.

        Args:
            node: CFG node

        Returns:
            Dataflow fact
        """
        return self.in_facts.get(node.id, self.in_facts.get(0) if self.in_facts else None)  # type: ignore
