# Bundled dependencies and self-mutating scripts

The static analyzer includes two complementary structural checks. Neither runs a
script, installs a dependency, unpacks a payload, or treats vendored code as trusted.
They do not replace decoded-code source-to-sink correlation.

## `SUPPLY_CHAIN_BUNDLED_DEPENDENCY_TREE`

Reports each outermost `node_modules/` directory represented in the loaded skill
inventory. It also reports `site-packages/` and `vendor/` trees containing recognized
script or native executable files. Findings contain the tree path, total file count,
and recognized code-file count. Nested installed trees are counted inside their
outermost tree, not reported repeatedly.

The baseline severity is **MEDIUM**. A finding becomes **HIGH** when SKILL.md
contains a supported command to run a script that directly imports from that tree
(or runs a script inside it). Literal JavaScript/TypeScript imports and `require`,
Python imports and literal `sys.path` additions, and simple Bash `source`/`.` commands
are recognized. A filename mentioned in prose, a rejected command, or a commented-out
import is not sufficient. A normal `package.json` without an installed dependency
tree does not trigger the rule. Documentation/data-only vendor trees are ignored.

Import resolution is deliberately limited: it does not execute package metadata,
resolve computed imports, traverse multi-hop wrapper scripts, or model arbitrary
module search-path changes. A HIGH finding is a static review signal, not proof
that a dependency executed. Symlinks are governed by the existing loader policy.

## `SCRIPT_SELF_OVERWRITE`

Reports script source that writes to, truncates, replaces, renames, or removes its
own path. Recognized identities include Python `__file__` and `sys.argv[0]`, Node
`__filename` and `process.argv[1]`, Bash `$0` and `${BASH_SOURCE[0]}`, simple ordered
aliases, and literal source filenames. Sibling mutations are included only after
an observed copy from that sibling into the script's own path.

The baseline severity is **MEDIUM**, raised to **HIGH** when the same file contains
a recognized execution or decoding call/command. This is co-occurrence, not a claim
that decoded bytes reached execution. Python uses its AST; JavaScript/TypeScript
uses the shared bounded lexer; Bash uses conservative simple-command scanning.
Comments, ordinary strings, and shell heredoc bodies are not executed as fixtures.
Python string `.replace()` operations and read-only use of update-mode file handles
are not treated as source replacement. Writing a different output file or cleaning
`dist/` alone does not trigger this rule.

This is not whole-program control-flow analysis. Computed paths, arbitrary aliases
of filesystem functions, complex shell expansion, filesystem descriptors, and
interprocedural/multi-file restoration can remain undetected. Legitimate self-updaters
may trigger the rule and need review rather than an automatic declaration of malware.

## Limitations

These rules provide bounded heuristic review signals, not complete language semantics.
In particular:

- Python expression subtrees deeper than the analysis depth limit are skipped.
  A walrus assignment inside a skipped subtree can leave a stale alias and cause
  a false positive (or a missed mutation). Rebinding inside depth-skipped expressions
  is not modeled.
- Python decorators, defaults, and annotations are inspected in their defining
  scope, but their exact evaluation order is not modeled. Competing walrus
  assignments in decorator expressions and parameter defaults can produce a missed
  self-write or a false positive.
- JavaScript initializer scans share a linear work budget. When exhausted, later
  assignment values become unknown; independent direct mutation checks still run.
  The lexer retains line numbers rather than punctuation offsets, so ASI handling
  conservatively treats same-line paired `+`/`-` tokens as prefix updates; it does
  not distinguish `++x` from whitespace-separated `+ +x`.
- Shell command-list separators (`;`, `&&`, `||`, `|`, and standalone `&`) and
  ordinary backslash continuations are recognized without implementing a full
  shell parser. Arbitrary substitutions, compound grammar, and complex expansions
  remain outside the supported simple-command model.

## Policy and registration

Both rules are enabled in the default, strict, low-noise, quiet, and permissive
presets. The pack declares HIGH as the maximum severity and MEDIUM as an allowed
demotion. Their Python implementation identities are registered in
`core/python_rule_inventory.py`, matching the schema-v2 core pack.

Use the existing policy `disabled_rules`, severity overrides, or scoped suppressions
for reviewed exceptions. No new policy knobs or changes to safe cleanup targets are
needed. In particular, removing a build's `node_modules/` remains a safe cleanup
operation; shipping that directory inside a distributed skill is a separate concern.
