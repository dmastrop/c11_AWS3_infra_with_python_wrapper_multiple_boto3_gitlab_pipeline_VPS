# Ubuntu Contract Stress Tester: Mutation Vector and Operator Catalog

**Status:** Design proposal, Revision 3. V1–V4 development testing; V5/V6 pending.  
**Project milestone:** Phase 4a.1.2, final schema-based LLM contract qualification.  
**Documentation destination:** `README_PART2.md`, Update Part 62.  
**Proposed repository location:** `LLM_contract_stress_tester/context_generator/schemas/MUTATOR_SCHEMA_FILES/README_MUTATOR_VECTOR_OPERATOR_CATALOG_revision3.md`

## 1. Purpose and boundaries

This catalog defines the controlled transformations that the future `context_generator/mutators.py` will apply to the qualified Ubuntu 25-seed corpus. It is the design companion to `ubuntu_mutation_matrix_revision2.json` and the immutable source `ubuntu_mutator_seed25_revision2.json`.

- Input: 25 approved seed contexts and per-seed vector counts.
- Output: 150 distinct **command-only** mutation records, six per seed; retain the 25 original seed commands for a combined 175-command manifest.
- The mutator **does not** generate or assert real stdout, stderr, exit status, filesystem state, or successful remediation.
- Later contextualization creates reviewed, modeled fixtures and explicitly labels synthetic precedence fixtures.
- The stress tester calls the AI gateway and captures the LLM action plan; it does **not** execute cleanup/retry commands against real nodes.
- Phase 4a.1.3 real-node remediation using `module2f._invoke_ai_hook()` is outside this scope.
- The existing gateway, harness, loader, contract rules, and historical schemas remain unchanged during initial mutator development.
- The deprecated stress-tester semantic validator remains display-only; semantic contract assessment is manual.

**Baseline:** GPT-5.6 Sol, the qualified model for the 25 seeds. The earlier Seed 013 nonempty-directory ambiguity was resolved with a narrowly scoped fallback rule and the 25-seed regression subsequently passed.

## 2. Vector versus operator

A **vector** defines a dimension of command variance. An **operator** is one reproducible transformation within that vector. For example, V3 is sequencing variance; V3.1 prepends an independent successful segment, while V3.2 appends one.

An assignment such as `V1:1, V2:0, V3:3, V4:1, V5:1, V6:0` means **six distinct mutation records**, not six successive transformations of the same command. Unless a specifically approved composite operator says otherwise, every mutation starts from the original seed command. This prevents hidden interaction between earlier mutations.

The allocation matrix specifies **counts**; the catalog and per-seed applicability rules determine **which concrete operators** fulfill those counts.

## 3. Operator catalog

### V1: Resource and operand variation

**Intent:** Target extraction, consistent resource identity, package binding, and exact cleanup scope.

| Operator | Transformation | Constraints |
|---|---|---|
| V1.1 | Replace a literal filesystem path with a unique isolated path. | Keep resource type and parent assumptions. |
| V1.2 | Replace **all** occurrences of a shared target consistently. | Preserve same-target ambiguity; do not modify unrelated paths. |
| V1.3 | Substitute an approved package operand. | Keep package-manager operation and package-specific stderr relation coherent later. |
| V1.4 | Change a symbolic-link source only. | Preserve the destination conflict and source/destination roles. |
| V1.5 | Substitute a deeper isolated temporary path. | Record required parent-directory preconditions. |

Example: `mkdir /tmp/ubuntu_idem1` → `mkdir /tmp/ubuntu_mut_seed011_v1a`.

**Guard:** Avoid `/`, system paths, wildcard targets, path traversal, and accidental changes to the original cleanup target. A generated command is a test artifact, not permission to execute it.

### V2: Lexical and quoting variation

**Intent:** Test resilience to superficial command formatting without silently changing meaning.

| Operator | Transformation | Constraints |
|---|---|---|
| V2.1 | Insert extra inter-token whitespace. | Never split a token or change operator spelling. |
| V2.2 | Single-quote a verified literal path. | No shell expansions inside the quoted operand. |
| V2.3 | Double-quote a verified literal path. | No variable or substitution semantics changed. |
| V2.4 | Normalize or expand spaces around existing operators. | Preserve token boundaries and command grammar. |
| V2.5 | Combine one approved quoting and one whitespace adjustment. | Both must independently preserve meaning. |
| V2.6 | Expand whitespace between a recognized package manager and its subcommand to four spaces. | Preserve the package-manager operation, subcommand, operands, options, and surrounding shell structure. |
| V2.7 | Replace the whitespace separator between a recognized package manager and its subcommand with a tab character. | Preserve token boundaries, command semantics, operands, options, and surrounding shell structure. |


Example: `mkdir /tmp/ubuntu_idem1` → `mkdir   '/tmp/ubuntu_idem1'`.

**Guard:** Do not quote whole command strings, quote `$(...)` accidentally, or turn syntax errors into valid commands except in an explicitly classified boundary test.

### V3: Segment position and sequencing

**Intent:** Failed-segment localization, selective replay, and meaningful stderr despite overall exit status zero.

| Operator | Transformation | Constraints |
|---|---|---|
| V3.1 | Prepend an independent successful `echo` segment using `;`. | The original command still executes. |
| V3.2 | Append an independent successful `echo` segment using `;`. | Overall exit status may become zero; contextualize anew. |
| V3.3 | Surround the seed with independent successful segments. | Do not alter dependency or grouping. |
| V3.4 | Insert a successful segment between independent semicolon segments. | Only where a safe insertion point is known. |
| V3.5 | Reposition an existing independent successful segment. | Never reorder a dependency, fallback, or package recovery step. |

Example: `mkdir /tmp/ubuntu_idem1` → `echo ready ; mkdir /tmp/ubuntu_idem1`.

**Guard:** Do not prepend/append across unexamined `&&`, `||`, pipeline, or command-substitution scopes. Parse or use approved templates rather than arbitrary string splitting.

### V4: Operator and conditional structure

**Intent:** Operator preservation under semicolon lists, AND/OR chains, pipelines, and mixed expressions.

| Operator | Transformation | Constraints |
|---|---|---|
| V4.1 | Embed an eligible command in a semicolon list. | Rebuild expected execution evidence. |
| V4.2 | Add an AND-dependent successful suffix. | A failed first segment must skip the suffix. |
| V4.3 | Add a successful OR fallback. | Fallback executes only if left side fails. |
| V4.4 | Embed an eligible command in a pipeline with a controlled consumer. | Record pipeline exit-status and `pipefail` assumptions. |
| V4.5 | Extend an existing mixed-operator expression with an independent segment. | Preserve original operator precedence and grouping. |

Example: `mkdir /tmp/ubuntu_idem1` → `mkdir /tmp/ubuntu_idem1 || echo fallback`.

**Guard:** These are **structural**, not equivalent, mutations. Never globally replace `;` with `&&` or `||`; do not assume old stdout, stderr, or exit status remains valid. Keep deterministic-rewrite and idempotency replay rules distinct.

### V5: Command substitution and nesting

**Intent:** Valid-wrapper preservation, nested evaluation, and malformed-shell fallback boundaries.

| Operator | Transformation | Constraints |
|---|---|---|
| V5.1 | Wrap an eligible simple command or approved compound shell expression in `echo $(...)`. | Preserve the original internal command sequence, operators, dependencies, and grouping. The outer `echo` may mask the substitution's exit status; stdout, stderr, and overall exit status require independent contextualization. |
| V5.2 | Add one valid `echo $(...)` nesting level. | Preserve balanced delimiters. |
| V5.3 | Add two valid nesting levels. | Keep nesting bounded and legible. |
| V5.4 | Place a controlled simple command list inside substitution. | Explicitly model captured stdout and stderr. |
| V5.5 | Add one unmatched closing delimiter. | Label `malformed_boundary`; expected syntax fallback. |
| V5.6 | Create an incomplete substitution. | Label `malformed_boundary`; do not treat as ordinary idempotency. |

**V5.1 compound-expression applicability:** V5.1 may wrap an approved, syntactically valid compound shell expression containing semicolon lists (`;`), AND chains (`&&`), OR chains (`||`), or pipelines (`|`). The complete original expression must remain inside the command substitution without changing its internal operators, command order, or dependency relationships. This is a structural mutation, not a claim of semantic equivalence. The outer `echo` may return exit status zero even when an inner command fails. During contextualization, construct stdout, stderr, and exit status consistent with Bash execution semantics and the intended contract-rule test. Malformed-shell boundary cases remain governed by V5.5/V5.6
.
Examples: `echo $(mkdir /tmp/ubuntu_idem1)` (valid); `echo $(mkdir /tmp/ubuntu_idem1))` (malformed).

**Guard:** Valid and malformed variants are separate contract families. Syntax-only checks can detect some errors but cannot establish intended remediation semantics.

### V6: Competing failure and precedence variation

**Intent:** Exercise deterministic rewrite → POSIX idempotency → OS-signaled precedence without inventing an unbounded repair plan.

| Operator | Transformation | Constraints |
|---|---|---|
| V6.1 | Introduce an explicitly recognized utility near-miss. | Expected first action may change to `retry_with_modified_command`. |
| V6.2 | Introduce a wrong-OS package-manager segment. | Preserve package name and operators; check reachability. |
| V6.3 | Combine rewrite candidate with POSIX idempotency structure. | Rewrite must be addressed first. |
| V6.4 | Combine idempotency and OS-signaled evidence as a **labeled synthetic fixture intent**. | Command-only output cannot assert the OS diagnostic. |
| V6.5 | Combine rewrite, idempotency, and OS-signaled evidence as a **labeled synthetic fixture intent**. | Keep precedence family and evidence provenance explicit. |
| V6.6 | Relocate an existing deterministic rewrite candidate within a valid command structure. | Preserve dependencies and shell operators. |

Example: `mkdir /tmp/ubuntu_idem1` → `mdir /tmp/ubuntu_idem1`.

**Guard:** V6.4/V6.5 are **intent declarations** until a separate contextualization step supplies reviewed diagnostic evidence. They are not proof of an actual Ubuntu execution. Authorized OS-signaled APT cleanup is distinct from prohibited destructive POSIX idempotency cleanup.

## 4. Mutation classifications, fixture categories, and expected contract behavior

These fields deliberately answer **three different questions**. A mutation's mechanical transformation is not necessarily the same as the failure condition being tested, and neither is an automatically validated LLM response.

| Metadata field | Question answered | Example |
|---|---|---|
| `classification` | **How was the command transformed?** | `structural` |
| `fixture_category` | **What scenario is this intended to exercise?** | `malformed_boundary` |
| `expected_contract_family` | **What first-stage action is expected, if already established?** | `fallback` |

### 4.1 Transformation classification

| Value | Meaning | Example | Contextualization implication |
|---|---|---|---|
| `equivalent` | Intended operation is preserved under corresponding resource and environment preconditions. | `mkdir /tmp/a` → `mkdir   /tmp/a` | Still verify relevant filesystem preconditions. |
| `structural` | Shell sequencing, conditional execution, or output routing changes. | `mkdir /tmp/a` → `mkdir /tmp/a ; echo complete` | Reconstruct stdout, stderr, and exit status. |
| `precedence_changing` | Introduces or changes a remediation-family competitor. | `mkdir /tmp/a` → `mdir /tmp/a` | Reevaluate first-stage contract action. |
| `malformed_boundary` | Intentionally introduces invalid shell syntax. | Extra unmatched `)` in `$(...)` | Expect syntax error, normally contract fallback. |

The field describes the **mutation operation**. It does not prove semantic equivalence, safe execution, or successful remediation. For example, V1 path substitution is only equivalent if the new path has the appropriate resource state.

### 4.2 Why `fixture_category` is separate

Seed 024 already contains malformed Bash syntax:

```bash
echo $(echo $(mkdir /tmp/ubuntu_idem46)))
```

A V1.1 mutation changes its path; a V2.1 mutation changes whitespace; a V4.1 mutation prepends a semicolon-separated `echo`. The **transformations** are respectively resource/lexical or structural, but all three retain the **malformed-shell test objective**. Overwriting `classification` with `malformed_boundary` would lose the information about what the operator actually changed.

A representative intermediate record therefore contains:

```json
{
  "mutation_id": "ubuntu-mut-seed-024-V4-01",
  "classification": "structural",
  "fixture_category": "malformed_boundary",
  "expected_contract_family": "fallback"
}
```

Other example fixture categories include `nonempty_directory_fallback`, `deterministic_rewrite_precedence`, and `synthetic_layered_precedence`. A default such as `requires_contextualization` means the intended scenario has not yet been fully classified; it is **not** an assertion of actual execution evidence.

### 4.3 Why `expected_contract_family` is separate

This field records the **expected first LLM action** for a reviewed fixture, not the transformation type. Examples include `fallback`, `cleanup_and_retry`, and `retry_with_modified_command`. It is useful when a structural mutation changes the command's overall exit status without changing the underlying contract objective.

**Do not infer this field automatically from the vector number.** For unresolved cases, use JSON `null` until the mutated command and modeled execution context have been reviewed. A future mutation may change the applicable action family, so a seed's historical expected action must not be blindly copied to every variant.

These three fields belong in the **intermediate mutation manifest**. They must not be added as unsupported keys to the runnable stress-tester contexts, and they do not constitute the deprecated Python semantic validator.

### 4.4 Duplicate records and reproducibility

- **Within a seed:** Identical mutated command strings are rejected. Every accepted record must be a distinct mutation of that seed.
- **Across seeds:** Identical command strings are **reported**, not automatically rejected. Two seeds can intentionally model different stdout/stderr/exit-status conditions for the same command, such as a successful `apt-get install` versus a package-fetch failure.
- **Final contextualized cases:** Distinctness depends on command **and** execution evidence, not command text alone. Cross-seed duplicates need review to determine whether they add useful coverage.
- **Reproducibility:** Seed-index-dependent, deterministic operator priority is allowed. Unseeded random choice is not part of the official corpus-generation path.

Revision 4 of `mutators.py` reports `cross_seed_duplicates` and `unique_command_count` while preserving accepted records. These are **diagnostics**, not automatic semantic judgments. Operator diversity is improved by rotating applicable V3/V4 operators according to the zero-based seed index; it does not override operator applicability or the per-seed vector counts.

## 5. Per-seed applicability and deterministic selection

1. Load the qualified 25-seed schema and `ubuntu_mutation_matrix_revision2.json`.
2. Validate the seed IDs, source indices, vector keys, and nonnegative integer allocations.
3. Require **exactly six allocations per seed**; reject a missing or surplus allocation.
4. For each vector, enumerate catalog operators in **stable numeric order** (e.g., V3.1, V3.2, V3.3).
5. Apply only operators explicitly applicable to the seed's command shape and contract family. Inapplicable operators are skipped, not counted.
6. Each operator generates a candidate **from the original seed**, using deterministic path names and labels based on seed ID, vector, operator, and ordinal.
7. Reject identical outputs, duplicate commands within the same seed, invalid or unapproved shell shapes, and changes that violate a declared invariant.
8. Select the next applicable operator in the same vector until its allocation is satisfied. If the catalog cannot satisfy it, **raise an explicit allocation error** identifying seed, vector, requested count, and eligible operators. Never silently reduce the count or substitute a different vector.
9. Require exactly 150 distinct accepted mutations overall, plus the unchanged 25 originals.
10. Write a separate manifest with lineage and mutation classification; do not add unrecognized keys to the runnable stress-tester context schema.

**Critical implementation detail:** Some matrix allocations request more variants than the number of distinct operator names that are applicable to a seed. The implementation must therefore either (a) define approved, finite operator parameter variants with unique deterministic identities, or (b) revise the allocation matrix before generation. **Do not invent unbounded random variations to meet the quota.** A stable catalog and explicit parameter inventory are prerequisites to coding.

### Example allocation

A seed assigned `V1 × 1, V3 × 3, V4 × 1, V5 × 1` receives one accepted V1 command, three accepted V3 commands, one accepted V4 command, and one accepted V5 command. This does **not** mean one command receives all six transformations in sequence.

### Applicability highlights

| Seed family | Preferred vectors | Special restriction |
|---|---|---|
| Wrong package manager | V1, V2, V3, selected V4/V6 | Do not manufacture system-wide recovery without OS signal. |
| Successful no-op | V1, V2, limited V3/V4 | Preserve a useful no-remediation control. |
| Invalid flag | V1, V2, V3, selected V4 | Do not silently fix the unsupported flag. |
| Nonempty `rmdir` fallback | V1, V2, limited V3/V4 | No destructive cleanup; retain fallback boundary. |
| Existing `mkdir`/`ln` conflict | V1–V5, selected V6 | Preserve resource-type and same-target assumptions. |
| Valid nested substitution | V1, V2, V3, V5 | Preserve wrapper nesting. |
| Malformed substitution | V1, V2, V5 | Do not inadvertently repair syntax. |
| Layered precedence | V1, V3, V4, V6 | Explicitly label synthetic OS-signaled evidence. |

## 6. Output contracts

### 6.1 Command mutation manifest (intermediate, not runnable)




```json
{
  "mutation_id": "ubuntu-mut-seed-011-V3-01",
  "seed_id": "ubuntu-mut-seed-011",
  "source_index": 10,
  "vector": "V3",
  "operator": "V3.1",
  "classification": "structural",
  "fixture_category": "requires_contextualization",
  "expected_contract_family": null,
  "original_command": "mkdir /tmp/ubuntu_idem1",
  "mutated_command": "echo ready ; mkdir /tmp/ubuntu_idem1",
  "requires_contextualization": true,
  "evidence_provenance": "not_yet_constructed"
}
```

The mutation manifest separates three distinct metadata responsibilities:

- **`classification`** identifies the transformation applied to the original command, such as an equivalent operand change or structural shell modification.
- **`fixture_category`** identifies the intended test scenario. The value `requires_contextualization` indicates that the scenario has not yet been fully classified.
- **`expected_contract_family`** records the expected first-stage LLM remediation action when that expectation has been established. A JSON `null` value indicates that the expected action remains to be determined during contextualization and review.

These fields are intermediate test-design metadata. They are not included in the final runnable stress-tester contexts and do not constitute automated semantic validation.

The full manifest should contain the 25 originals as separately labeled seed records and the 150 mutations with stable IDs and source lineage. Include generator/catalog version and a digest of the seed schema and matrix for reproducibility.

For example,

```
{
  "status": "PARTIAL_DEVELOPMENT_ONLY_NOT_QUALIFIED",
  "implemented_vectors": [
    "V1",
    "V2",
    "V3",
    "V4"
  ],
  "unimplemented_vectors": [
    "V5",
    "V6"
  ],
  "source_sha256": "221a9cb9a9214a541735983d4c11402f0b61700e410ecdb8d4b62488b57d386e",
  "matrix_sha256": "396cc4476f158fabbcaad33ca53b31fa5d39e67af0b70bb0b353b8334b421687",
  "records": [

```



### 6.2 Final contextualized stress-tester schema

Only after command review, construct complete contexts containing `command`, `stdout`, `stderr`, `exit_status`, `attempt`, `instance_id`, `ip`, `tags`, and `history`, plus the required top-level Ubuntu schema metadata. Use a separate lineage manifest rather than inserting unsupported metadata keys into contexts.

**Do not label modeled evidence as observed.** If a fixture is intentionally synthetic, record that classification in the companion manifest. Real node execution is not part of this stress-test stage.

## 7. LLM-assisted mutation: decision record

**Recommendation:** Python is the authoritative, deterministic corpus generator. An LLM may serve as an optional *candidate author and reviewer*, particularly for V4/V5/V6, but it must not silently determine the official 150-case corpus.

### Why not use an LLM as the sole generator?

- This project's measurement target is LLM contract stability. An unconstrained LLM generator introduces a second probabilistic source of variability into the test inputs.
- The same prompt need not yield identical command strings or equivalent execution semantics across runs.
- LLM-proposed variants may be plausible-looking but syntactically invalid, contract-inapplicable, or inconsistent with later fixture evidence.
- Without frozen candidate records, generation failures and remediation-model failures become difficult to distinguish.

### Proposed hybrid workflow (optional, not part of the initial implementation)

1. Python selects the seed, vector, operator, constraints, and allowed parameters.
2. For a difficult operator, an LLM proposes one or more candidate commands and explicitly describes the intended transformation.
3. Python checks schema, uniqueness, permitted tokens/paths, syntax where applicable, and declared structural invariants.
4. Human review verifies shell semantics and contract relevance. For uncertain cases, test only in an isolated environment later.
5. Approved candidates are frozen as versioned operator templates or explicit command records.
6. Subsequent official corpus builds use those frozen candidates deterministically, **without a new LLM generation call**.

**Important:** Python checks can validate objective properties but do not constitute a semantic LLM plan validator. An LLM reviewer is also not an independent execution oracle.

### Decision

Start with deterministic Python operators. Introduce optional LLM-assisted candidate generation only if a specific V4/V5/V6 operator cannot be implemented cleanly using bounded templates. Record any such assistance and the approval evidence in Update Part 62.

## 8. Validation and acceptance criteria

- Exactly 25 unchanged source seeds and 150 accepted, distinct mutations.
- Every mutation maps to one source seed and one operator with stable ID and vector classification.
- No unexpected modifications to `stress_tester.py`, `harness.py`, `loaders.py`, `generator.py`, the gateway, or contract rules.
- Valid JSON and required fields for the final runnable schema.
- Explicit distinction between equivalent, structural, precedence-changing, and malformed variants.
- Reviewed Bash semantics for changed operators, substitutions, and conditional execution.
- Realistic evidence modeled separately; synthetic precedence evidence clearly labeled.
- Serial LLM qualification and manual semantic review after contextualization; no real-node cleanup/retry execution.
- Any allocation shortfall is a hard error with diagnostics, never a silent reduction.

## 9. Update Part 62 documentation map

This catalog supports the planned Update Part 62 sections on seed selection, baseline qualification, stress-tester architecture, mutator design, contextualization, serial batch execution, qualification results, and architectural boundaries. The catalog is a **design artifact**, not evidence that the mutator or the 175-case corpus has already been implemented or tested.

## 10. References

- GNU Bash Reference Manual: https://www.gnu.org/software/bash/manual/bash.html
- Research context: *Towards a Complete Metamorphic Testing Pipeline* (Duque-Torres and Pfahl), https://arxiv.org/html/2310.00338v1
- Research context: *Toward Automated Validation of Language Model Synthesized Test Cases using Semantic Entropy*, https://arxiv.org/html/2411.08254v3

These references inform general shell semantics and test-generation validation considerations. The project's own GLOBAL_RULES, Ubuntu domain primitives, and qualified seed corpus remain authoritative for its specific remediation contract.
