# Architecture for a Bash Command Multi-Dimensional Risk Assessment System

## 1. Intent

This architecture supports a system that does **not** merely match a fixed set of commands, but tries to **generalize** from shell structure, semantics, and context.

It is built around the idea that the shell command should first be converted into a **structured representation**, then enriched with **semantic resolution**, then evaluated through **risk dimensions** and **policy**.

---

## 2. Key Design Position

Your instinct is correct:

- simple regex on paths or URLs is not enough
- the same token means different things depending on where it appears in the command structure
- a file path inside a comment, a quoted string, a heredoc, an argument to `echo`, a redirection target, or an argument to `rm` must not be treated the same
- context can be defined by the token’s **location in the AST / command graph**

So the design should be:

1. parse first
2. extract structure
3. resolve token roles in context
4. classify semantics
5. score risk
6. apply policy

---

## 3. High-Level Feasibility View

## 3.1 Can we synthesize many commands and build a general parser?
Yes, with an important distinction:

- synthetic commands are useful for coverage, stress-testing, and taxonomy development
- they help validate the parser and evaluator
- they do **not** replace the need for a real shell grammar and semantic modeling

In other words, synthesis is valuable for:
- parser test generation
- AST edge-case coverage
- adversarial examples
- ambiguity handling
- policy calibration

But the core must still rely on a **real shell parsing layer** rather than pattern-only heuristics.

## 3.2 Can this generalize beyond a fixed command list?
Yes, to a meaningful degree, if the system classifies based on:

- structural role in the AST
- argument position
- data flow
- redirection semantics
- execution chaining
- command families
- target/resource categories
- context-sensitive interpretation

Generalization should not mean “perfect understanding of every binary.”  
It should mean:

- understanding the shell structure robustly
- resolving many common semantic patterns
- attaching command-specific knowledge where useful
- degrading gracefully with uncertainty where knowledge is incomplete

This is stronger than a fixed allow/block signature model.

## 3.3 What is a target?
“Target” should be defined broadly as **anything the command is attempting to affect, access, modify, communicate with, or execute against**.

That includes:

- files and directories
- devices
- processes
- services
- network endpoints
- remote hosts
- URLs
- users / identities
- configs
- secrets
- startup mechanisms
- environment variables
- interpreters and external binaries

So yes, files and hosts are central, but the architecture should not artificially restrict the target model to only those two.

---

## 4. Architecture Overview

The system can be organized into eight main components:

1. **Input & Normalization Layer**
2. **Shell Parser / AST Builder**
3. **Semantic Resolver**
4. **Target & Context Resolver**
5. **Behavior Classification Engine**
6. **Risk Dimension Engine**
7. **Policy & Decision Engine**
8. **Explanation, Audit, and Feedback Layer**

A supporting knowledge plane sits alongside these components.


## 4.1 Current implementation state and observability

At the current implementation stage:

- the shell parser / AST layer is implemented
- the semantic resolver is implemented in a first-pass form
- the target and context resolver is implemented in a first-pass form
- the behavior classification engine is implemented in a first-pass form
- the risk-dimension engine is implemented in a first-pass form
- the policy layer is implemented in a first-pass form

To make these layers visible during development, the CLI now includes `cmdrisk inspect`, which exposes raw semantic operations, resolved targets, derived behaviors, preserved constraints, supporting facts, risk dimensions, derived flags, and confidence. This command is intentionally a developer-facing introspection surface, not the final user-facing risk assessment interface.

---

## 5. Component Description

## 5.1 Input & Normalization Layer

Purpose:
- accepts raw shell input
- normalizes encoding and line continuations
- preserves original text for audit
- creates a normalized representation for downstream analysis

Responsibilities:
- keep original command untouched for evidence
- normalize whitespace where safe
- split multi-command input into analyzable units
- identify comments, heredocs, strings, assignments, and shell operators at the lexical level

Important:
Normalization must never erase meaning.  
For example, quoting, escapes, and redirections are semantically important.

---

## 5.2 Shell Parser / AST Builder

Purpose:
- builds a structural representation of the shell command

Responsibilities:
- parse pipelines, lists, conditionals, subshells, command substitution, redirects, assignments, and expansions
- represent the command as an AST and optionally as an execution/data-flow graph
- identify token role by structural position

Examples of structural role:
- executable
- flag
- positional argument
- redirection target
- command substitution payload
- quoted literal
- comment
- heredoc body
- variable reference

Why this matters:
A path in:
- `rm /tmp/a`
- `echo /tmp/a`
- `grep /tmp/a file.txt`
- `cat <<EOF ... /tmp/a ... EOF`

has completely different meaning depending on AST position.

This is the core reason AST-driven analysis is the right approach.

---

## 5.3 Semantic Resolver

Purpose:
- interprets AST nodes into shell-relevant semantics

Responsibilities:
- determine which node is the executable
- determine how flags affect meaning
- interpret redirections as filesystem writes/reads
- interpret pipes as data flow between operations

Implementation note:
- current semantic resolution is intentionally command-family based plus AST/data-flow aware, not a claim of complete understanding for every binary
- when the implementation does not have sufficient command-specific knowledge, it should degrade conservatively and preserve uncertainty rather than fabricate precision
- the current first-pass implementation explicitly covers parser-backed redirections, remote-execution chains, copy-like commands, selected network/download tools, selected persistence-related commands, and raw-device write patterns

- detect dynamic execution constructs
- detect network or remote execution patterns
- distinguish literal strings from actual targets where possible

Examples:
- `>` means write target
- `>>` means append target
- `| bash` means downstream execution
- `sudo cmd` changes privilege semantics
- `ssh host cmd` introduces remote-host execution semantics
- `python script.py` differs from `python -c "..."`
- `eval "$x"` increases ambiguity and execution trust risk

This layer converts syntax into **operational meaning**.

---

## 5.4 Target & Context Resolver

Purpose:
- identifies what the command touches and in what role

Target categories may include:
- file path
- directory path
- block device
- URL
- hostname
- IP address
- process
- service
- user / group
- config location
- startup/persistence mechanism
- secret location
- remote execution endpoint

Responsibilities:
- determine whether a path is:
  - read target

Implementation note:
- the current target resolver distinguishes effectful target roles such as read target, write target, delete target, redirect target, network target, execution source, device target, and persistence target
- target locality labels are currently derived from caller-provided path-prefix context (workspace, sensitive, secret, absolute, unknown)
- developer inspection of these intermediate results is available through `cmdrisk inspect`

  - write target
  - delete target
  - execution source
  - config target
  - redirection destination
- determine whether a URL is:
  - download source
  - upload destination
  - API endpoint
  - remote execution source
- determine whether a host is:
  - remote shell endpoint
  - SCP/rsync destination
  - listener bind target
- attach sensitivity labels where known

This is where your point matters most:
A string match for a path or URL is insufficient.  
The **node role in the AST** and **data-flow position** determine target semantics.

---

## 5.5 Behavior Classification Engine

Purpose:
- assigns one or more semantic behavior classes

Examples:
- read
- write

Implementation note:
- current behavior classification is intentionally multi-label and may derive persistence behavior from resolved targets in addition to executable family
- this means a redirected write to a startup location can surface both filesystem-write behavior and persistence-modification behavior

- modify
- delete
- execute
- configure
- persist
- escalate privilege
- network access
- exfiltrate
- observe
- storage/device control

Responsibilities:
- map resolved semantic patterns into multi-label behaviors
- classify command chains, not isolated tokens
- preserve multiple simultaneous behaviors

Example:
`curl URL | bash`
should classify as:
- network access
- download
- code execution
- remote-code-execution pattern

not just “curl command seen”

---

## 5.6 Risk Dimension Engine

Purpose:
- score the command along the independent dimensions from the design

Examples:
- destructiveness
- scope
- reversibility
- privilege sensitivity
- persistence
- confidentiality risk
- exfiltration risk
- network exposure
- code execution trust
- obfuscation
- target sensitivity
- operational risk
- propagation risk
- uncertainty

Responsibilities:
- combine behavior, targets, AST role, and context into dimension outputs
- preserve uncertainty explicitly
- avoid collapsing all risk into one opaque score

---

## 5.7 Policy & Decision Engine

Purpose:
- maps assessed risk into an action

Outputs may include:
- allow
- allow with note
- warn
- require confirmation
- require approval
- sandbox only
- block

Responsibilities:
- consume the structured assessment
- apply environment-specific policy
- separate policy from analysis
- support overrides and organization-specific tuning

---

## 5.8 Explanation, Audit, and Feedback Layer

Purpose:
- make the decision understandable, reviewable, and governable

Responsibilities:
- produce human-readable rationale
- emit structured evidence
- store decision traces
- support policy tuning and false-positive review
- capture overrides and analyst feedback

This is essential if the system is used in a serious environment.

---

## 6. Supporting Knowledge Plane

A sidecar knowledge plane should support the runtime pipeline.

It may contain:

- shell grammar knowledge
- command family knowledge
- known binary semantics
- risk heuristics
- sensitive path taxonomy
- startup/persistence location taxonomy
- remote execution patterns
- network tool patterns
- storage/device patterns
- policy mappings

This is the place for:
- command-specific enrichments
- external binary metadata
- domain knowledge
- allowlists / denylists
- environment-specific sensitivity mappings

This enables generalization **with controlled specialization**.

---

## 7. Generalization Strategy

The right strategy is not:
- “hardcode every command”

The right strategy is:
- use shell structure as the foundation
- use semantic roles from AST positions
- apply command-family knowledge where available
- fall back to uncertainty when semantics are incomplete

So generalization comes from three levels:

### Level 1 — Structural generalization
Works across nearly all shell commands:
- parsing
- operator semantics
- pipes
- redirects
- substitutions
- quoting
- command chaining

### Level 2 — Behavioral generalization
Maps many commands into common action classes:
- read
- write
- execute
- network
- persistence
- privilege

### Level 3 — Binary-specific enrichment
Adds precision for known tools:
- `rm`
- `dd`
- `curl`
- `wget`
- `ssh`
- `scp`
- `rsync`
- `chmod`
- `systemctl`
- `tar`
- `bash`
- `python`
- `perl`
- `php`

This hybrid design is the practical path.

---

## 8. Synthetic Data Role

Synthetic command generation is valuable for:

- parser robustness testing
- AST coverage
- operator combination coverage
- benign/malicious ambiguity examples
- target-role disambiguation
- edge-case expansion handling
- policy threshold tuning

Examples of generated variations:
- same path in executable position vs literal string vs redirect target
- same URL as literal output vs download input vs upload destination
- same command under user vs root prefix
- same payload via direct exec vs eval vs heredoc vs pipe

Synthetic generation should therefore be treated as:
- a test and evaluation asset
- a taxonomy development asset
- a robustness asset

not as the main source of semantics.

---

## 9. Recommended Internal Representation

The architecture should keep at least four representations:

1. **Raw command**
2. **Normalized token stream**
3. **Shell AST / execution graph**
4. **Structured assessment object**

That separation makes the system explainable and easier to govern.

---

## 10. Architecture Diagram

```mermaid
flowchart TD
    A[Raw Shell Input] --> B[Input and Normalization Layer]
    B --> C[Shell Parser and AST Builder]
    C --> D[Semantic Resolver]
    D --> E[Target and Context Resolver]
    D --> F[Behavior Classification Engine]
    E --> G[Risk Dimension Engine]
    F --> G
    H[Knowledge Plane<br/>grammar, command families, target taxonomy, risk rules] --> D
    H --> E
    H --> F
    H --> G
    G --> I[Policy and Decision Engine]
    G --> J[Explanation, Audit, and Feedback Layer]
    I --> J
    I --> K[Decision Output<br/>allow, warn, approve, sandbox, block]
```

---

## 11. Recommended First Build Order

A strong build order would be:

1. shell parser / AST layer
2. target-role extraction from AST position
3. behavior classification
4. dimension scoring
5. policy layer
6. explanation and audit
7. command-family enrichment
8. synthetic robustness suite

This order maximizes architectural leverage.

---

## 12. Final Summary

The central architectural decision is:

**Do not classify shell commands directly from strings. Classify them from structured shell semantics.**

The AST is the right anchor because it lets you distinguish:
- string vs target
- literal vs executable
- comment vs action
- path mention vs path effect
- URL mention vs remote fetch
- host mention vs remote execution target

That structural distinction is what makes meaningful generalization possible.
