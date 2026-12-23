#!/usr/bin/env python3
"""Deterministic Ubuntu command-only mutator, development revision 6.

This revision preserves V1-V6 candidate generators and adds deterministic V6
operator-priority rotation. V3/V4 rotation is unchanged and documented.
All six vectors are implemented; generated records still require contextualization.
No stdout/stderr/exit-status fabrication and no command execution.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

VECTORS = tuple(f"V{i}" for i in range(1, 7))
IMPLEMENTED = set(VECTORS)
PATH_RE = re.compile(r"(?<![\w./-])(/tmp/[A-Za-z0-9_./-]+)")


class MutationError(ValueError):
    """A deterministic mutation cannot be safely produced."""


def read_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        obj = json.load(stream)
    if not isinstance(obj, dict):
        raise MutationError(f"Expected JSON object: {path}")
    return obj


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(seed: dict[str, Any], matrix: dict[str, Any]) -> list[tuple[dict, dict]]:
    contexts = seed.get("contexts")
    assignments = matrix.get("assignments")
    if not isinstance(contexts, list) or len(contexts) != 25:
        raise MutationError("Seed schema must contain exactly 25 contexts")
    if not isinstance(assignments, list) or len(assignments) != 25:
        raise MutationError("Matrix must contain exactly 25 assignments")
    if seed.get("os_name") != "Ubuntu" or seed.get("shell") != "bash":
        raise MutationError("Expected Ubuntu bash seed schema")
    seen_ids = set()
    total = 0
    for index, (ctx, assignment) in enumerate(zip(contexts, assignments)):
        if not isinstance(ctx, dict) or not isinstance(assignment, dict):
            raise MutationError(f"Invalid context/assignment at index {index}")
        ident = ctx.get("instance_id")
        if not isinstance(ident, str) or ident in seen_ids:
            raise MutationError(f"Duplicate or invalid seed ID at {index}: {ident}")
        seen_ids.add(ident)
        if assignment.get("seed_id") != ident or assignment.get("source_index") != index:
            raise MutationError(f"Seed identity/index mismatch at {index}")
        command = ctx.get("command")
        if not isinstance(command, str) or not command.strip():
            raise MutationError(f"Missing command for {ident}")
        if assignment.get("source_command") != command:
            raise MutationError(f"Source command mismatch for {ident}")
        counts = assignment.get("vector_counts")
        if not isinstance(counts, dict) or set(counts) != set(VECTORS):
            raise MutationError(f"Invalid vector keys for {ident}")
        if any(type(counts[v]) is not int or counts[v] < 0 for v in VECTORS):
            raise MutationError(f"Invalid vector counts for {ident}")
        if sum(counts.values()) != 6 or assignment.get("total_mutations") != 6:
            raise MutationError(f"Expected six allocations for {ident}")
        total += sum(counts.values())
    if total != 150:
        raise MutationError(f"Expected 150 allocations, found {total}")
    return list(zip(contexts, assignments))


def eligible_paths(command: str) -> list[str]:
    """Return distinct literal /tmp operands, not substring matches."""
    candidates = []
    for match in PATH_RE.finditer(command):
        path = match.group(1)
        # Reject prefix matches: /tmp/a must not match /tmp/ab.
        if match.end() < len(command) and command[match.end()] in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-":
            continue
        if ".." in path.split("/") or path.endswith("/"):
            continue
        if path not in candidates:
            candidates.append(path)
    return candidates


def replace_path_token(command: str, old: str, new: str) -> str:
    """Replace only complete literal path operands, never prefix paths."""
    expression = re.compile(r"(?<![A-Za-z0-9_./-])" + re.escape(old) + r"(?![A-Za-z0-9_./-])")
    return expression.sub(lambda match: new, command)


def path_occurrences(command: str, path: str) -> int:
    expression = re.compile(r"(?<![A-Za-z0-9_./-])" + re.escape(path) + r"(?![A-Za-z0-9_./-])")
    return len(expression.findall(command))


def v1_candidates(command: str, seed_id: str):
    """V1 resource/operand transformations; all start from original command."""
    paths = eligible_paths(command)
    suffix = seed_id.rsplit("-", 1)[-1]

    # V1.1: Independent target, excluding symlink sources (V1.4 owns those).
    link_match = re.search(r"\bln\s+-s\s+(/tmp/[A-Za-z0-9_./-]+)\s+(/tmp/[A-Za-z0-9_./-]+)", command)
    link_source = link_match.group(1) if link_match else None
    independent = next((p for p in paths if path_occurrences(command, p) == 1 and p != link_source), None)
    if independent:
        yield "V1.1", replace_path_token(command, independent, f"/tmp/ubuntu_mut_{suffix}_v1a"), "equivalent"

    # V1.2: Shared target, all occurrences replaced with exact-token matching.
    shared = next((p for p in paths if path_occurrences(command, p) > 1), None)
    if shared:
        yield "V1.2", replace_path_token(command, shared, f"/tmp/ubuntu_mut_{suffix}_v1b"), "equivalent"

    # V1.3: Approved package operand, not an arbitrary occurrence of its name.
    package = re.search(r"\b(?:install|add|-S)\s+(?:-y\s+)?(nginx|curl|bash|htop|nano)\b", command)
    if package:
        old = package.group(1)
        replacement = "nano" if old != "nano" else "curl"
        a, b = package.span(1)
        yield "V1.3", command[:a] + replacement + command[b:], "equivalent"

    # V1.4: Change the symbolic-link source, leaving destination untouched.
    if link_match and link_match.group(1) != link_match.group(2):
        a, b = link_match.span(1)
        yield "V1.4", command[:a] + f"/tmp/ubuntu_mut_{suffix}_source" + command[b:], "equivalent"

    # V1.5: Deeper path requires a pre-existing parent at contextualization.
    if independent:
        nested = f"/tmp/ubuntu_mut_{suffix}_v1c/nested"
        yield "V1.5", replace_path_token(command, independent, nested), "structural"


def v2_candidates(command: str, seed_id: str):
    """V2 lexical transformations; never change command operator semantics."""
    simple = re.search(r"\b(mkdir|rmdir|touch|ln|echo|apt-get|yum|dnf|apk|pacman) ([^\s;&|]+)", command)

    # V2.1: Extra whitespace after the first recognized utility.
    if simple:
        a, b = simple.span()
        yield "V2.1", command[:a] + simple.group(1) + "   " + simple.group(2) + command[b:], "equivalent"

    paths = eligible_paths(command)
    # V2.2/V2.3: Quote only simple literal paths outside substitutions.
    if paths and "$(" not in command:
        path = paths[0]
        yield "V2.2", replace_path_token(command, path, "'" + path + "'"), "equivalent"
        yield "V2.3", replace_path_token(command, path, '\"' + path + '\"'), "equivalent"

    # V2.4: Spacing around semicolon separators.
    if " ; " in command:
        yield "V2.4", command.replace(" ; ", "  ;  "), "equivalent"

    # V2.5: Combine path quoting with extra token whitespace.
    if simple and paths and "$(" not in command:
        quoted = replace_path_token(command, paths[0], "'" + paths[0] + "'")
        candidate = quoted.replace(simple.group(1) + " ", simple.group(1) + "   ", 1)
        yield "V2.5", candidate, "equivalent"

    # V2.6/V2.7: Bounded lexical variants for package-manager-only commands.
    # These are proposed additions to the catalog, not silent replacements.
    pm = re.search(r"\b(apt-get|yum|dnf|apk|pacman)\s+(update|install|add|-S)\b", command)
    if pm:
        a, b = pm.span()
        yield "V2.6", command[:a] + pm.group(1) + "    " + pm.group(2) + command[b:], "equivalent"
        yield "V2.7", command[:a] + pm.group(1) + "\t" + pm.group(2) + command[b:], "equivalent"

def v3_candidates(command: str, seed_id: str):
    """V3: Position independent successful segments without changing seed internals.

    Every candidate starts from the original command. These are structural
    variants; their stdout, stderr and exit status must be contextualized anew.
    """
    # --------------------------------------------------------
    # V3.1 - Prepend an independent successful segment
    # --------------------------------------------------------
    yield "V3.1", f"echo ready ; {command}", "structural"

    # --------------------------------------------------------
    # V3.2 - Append an independent successful segment
    # This can mask the original nonzero exit status.
    # --------------------------------------------------------
    yield "V3.2", f"{command} ; echo complete", "structural"

    # --------------------------------------------------------
    # V3.3 - Surround original command with independent segments
    # --------------------------------------------------------
    yield "V3.3", f"echo ready ; {command} ; echo complete", "structural"

    # --------------------------------------------------------
    # V3.4 - Insert an independent segment in a semicolon list
    # Restrict to the first top-level separator of an uncomplicated list.
    # --------------------------------------------------------
    if "$(" not in command and " ; " in command:
        first, remainder = command.split(" ; ", 1)
        yield "V3.4", f"{first} ; echo checkpoint ; {remainder}", "structural"

    # --------------------------------------------------------
    # V3.5 - Move an independent successful prefix/suffix
    # Only when the exact safe echo segment is recognized.
    # --------------------------------------------------------
    if command.startswith("echo ok ; ") and "$(" not in command:
        remainder = command[len("echo ok ; "):]
        yield "V3.5", f"{remainder} ; echo ok", "structural"


def v4_candidates(command: str, seed_id: str):
    """V4: Controlled operator/conditional variations.

    No blind replacement of &&, ||, ;, or |. Every mutation is a new
    structural test requiring independent execution-evidence modeling.
    """
    # --------------------------------------------------------
    # V4.1 - Embed command in a semicolon list
    # --------------------------------------------------------
    yield "V4.1", f"echo operator_start ; {command}", "structural"

    # --------------------------------------------------------
    # V4.2 - Add an AND-dependent successful suffix
    # For complex commands, do not imply grouping of the entire expression.
    # --------------------------------------------------------
    if not any(token in command for token in (" ; ", " && ", " || ", " | ", "$(")):
        yield "V4.2", f"{command} && echo and_complete", "structural"

    # --------------------------------------------------------
    # V4.3 - Add a successful OR fallback
    # Only for a single simple command, not an existing OR list.
    # --------------------------------------------------------
    if not any(token in command for token in (" ; ", " && ", " || ", " | ", "$(")):
        yield "V4.3", f"{command} || echo fallback", "structural"

    # --------------------------------------------------------
    # V4.4 - Add a pipeline consumer
    # Restrict to a simple command with predictable stdout routing.
    # --------------------------------------------------------
    if not any(token in command for token in (" ; ", " && ", " || ", " | ", "$(")):
        yield "V4.4", f"{command} | cat", "structural"

    # --------------------------------------------------------
    # V4.5 - Extend an existing mixed-operator expression
    # Append only at top level; original expression is not restructured.
    # --------------------------------------------------------
    if any(token in command for token in (" ; ", " && ", " || ", " | ")) and "$(" not in command:
        yield "V4.5", f"{command} ; echo operator_complete", "structural"


def v5_candidates(command: str, seed_id: str):
    """V5: Bounded command-substitution and malformed-shell variations.

    The mutator never executes the commands. Existing malformed seed 024
    remains malformed; no operator silently repairs its syntax.
    """
    # --------------------------------------------------------
    # V5.5 / V5.6 - Malformed substitution boundary variants
    # Two bounded parameter choices for V5.5 provide the three
    # distinct variants assigned to Seed 024 without new operators.
    # --------------------------------------------------------
    if seed_id.endswith("-024"):
        yield "V5.5", command + ")", "malformed_boundary"
        yield "V5.5", command + "))", "malformed_boundary"
        # Append an incomplete substitution, ensuring a parsing failure.
        yield "V5.6", command + " ; echo $(", "malformed_boundary"
        return

    # --------------------------------------------------------
    # V5.1 - Wrap an eligible command in an echo substitution
    # An outer echo may mask the inner exit status.
    # --------------------------------------------------------
    if "$(" not in command:
        yield "V5.1", f"echo $({command})", "structural"

    # --------------------------------------------------------
    # V5.2 - Add one valid echo substitution nesting level
    # --------------------------------------------------------
    if "$(" in command:
        yield "V5.2", f"echo $({command})", "structural"

    # --------------------------------------------------------
    # V5.3 - Add two valid nesting levels
    # --------------------------------------------------------
    yield "V5.3", f"echo $(echo $({command}))", "structural"

    # --------------------------------------------------------
    # V5.4 - Controlled list inside command substitution
    # Only for a single simple command without existing operators.
    # --------------------------------------------------------
    if not any(x in command for x in (" ; ", " && ", " || ", " | ", "$(")):
        yield "V5.4", f"echo $(echo before ; {command})", "structural"


def v6_candidates(command: str, seed_id: str):
    """V6: Competing remediation-family command mutations.

    V6.4/V6.5 carry *synthetic intent*, not observed OS diagnostics.
    Contextualization must independently approve all evidence and actions.
    Operator priority is rotated downstream; these applicability guards
    and the catalog-order yields are intentionally unchanged.
    """
    # --------------------------------------------------------
    # V6.1 - Introduce an approved utility near-miss
    # Replace an existing mkdir near-miss target, or append a separate typo.
    # --------------------------------------------------------
    if "mkdir " in command:
        yield "V6.1", command.replace("mkdir ", "mdir ", 1), "precedence_changing"
    else:
        yield "V6.1", f"{command} ; mdir /tmp/ubuntu_mut_{seed_id[-3:]}_v6", "precedence_changing"

    # --------------------------------------------------------
    # V6.2 - Wrong-OS package-manager candidate
    # If dnf already exists, substitute yum to retain rewrite family.
    # --------------------------------------------------------
    if "dnf install " in command:
        yield "V6.2", command.replace("dnf install ", "yum install ", 1), "precedence_changing"
    elif "yum install " in command:
        yield "V6.2", command.replace("yum install ", "dnf install ", 1), "precedence_changing"
    else:
        yield "V6.2", f"{command} ; yum install nginx", "precedence_changing"

    # --------------------------------------------------------
    # V6.3 - Rewrite candidate alongside existing idempotency
    # Keep original operator structure; add an independent typo.
    # --------------------------------------------------------
    if "mkdir " in command or "ln -s " in command:
        yield "V6.3", f"{command} ; mdir /tmp/ubuntu_mut_{seed_id[-3:]}_v6b", "precedence_changing"

    # --------------------------------------------------------
    # V6.4 - Idempotency plus OS-signaled synthetic fixture intent
    # This command is only a candidate; stderr is not fabricated.
    # --------------------------------------------------------
    if seed_id.endswith("-022"):
        yield "V6.4", f"{command} ; apt-get update -y", "precedence_changing"

    # --------------------------------------------------------
    # V6.5 - Layered precedence synthetic fixture intent
    # Keep existing competing failures; add distinct APT operation.
    # --------------------------------------------------------
    if seed_id.endswith("-022"):
        yield "V6.5", f"{command} ; apt-get install -y curl", "precedence_changing"

    # --------------------------------------------------------
    # V6.6 - Relocate a deterministic candidate safely
    # Only for a known semicolon-separated wrong-PM segment.
    # --------------------------------------------------------
    if " ; dnf install nginx ; " in command:
        left, right = command.split(" ; dnf install nginx ; ", 1)
        yield "V6.6", f"dnf install nginx ; {left} ; {right}", "precedence_changing"


def prioritized_candidates(generator, command: str, seed_id: str, vector: str, source_index: int):
    """Deterministically rotate candidate priority for V3, V4 and V6.

    The original first-applicable selection clustered V3/V4 around their
    first operators. Revision 4 therefore rotated the *applicable* list
    using the zero-based seed index. This is reproducible: identical inputs
    always yield the same ordered candidates, with no random-number state.

    Revision 6 extends exactly that priority policy to V6. V6 is especially
    sensitive: its operators introduce competing remediation families, so
    rotation only changes selection order. It does NOT bypass eligibility
    guards inside v6_candidates(), invent OS diagnostic evidence, or assign
    an expected contract action. Those require later contextualization.

    Candidate order within each generator remains stable and documented.
    For a seed requiring several variants, selection continues through the
    rotated list until its assigned count is met. Duplicate checks and
    allocation-shortfall reporting remain in generate_partial().
    
    This design is intentional and important to preserve control in the testing
    environment. The same seeds will result in the same V3,V4,V6 variant distributions
    so that successive test runs can be compared to each other. 

    """
    candidates = list(generator(command, seed_id))
    if vector not in ("V3", "V4", "V6") or len(candidates) < 2:
        return candidates

    # Rotate the already-applicable list, not the entire operator catalog.
    # This preserves the generator's command-shape/seed eligibility guards.
    # The same source_index and candidate list always produce the same order.
    offset = source_index % len(candidates)
    return candidates[offset:] + candidates[:offset]

def fixture_metadata(seed_id: str, vector: str, classification: str):
    """Keep mutation mechanics separate from the fixture's contract goal."""
    if seed_id.endswith("-024"):
        return "malformed_boundary", "fallback"
    if seed_id.endswith("-013"):
        return "nonempty_directory_fallback", "fallback"
    if seed_id.endswith("-022"):
        return "synthetic_layered_precedence", "retry_with_modified_command"
    if seed_id.endswith("-021"):
        return "deterministic_rewrite_precedence", "retry_with_modified_command"
    return "requires_contextualization", None


def generate_partial(pairs: list[tuple[dict, dict]], seed_path: Path, matrix_path: Path) -> dict:
    records = []
    issues = []
    global_commands = {}  # command -> first mutation ID
    cross_seed_duplicates = []
    for index, (ctx, assignment) in enumerate(pairs):
        original = ctx['command']
        seed_id = ctx['instance_id']
        seen = {original}
        for vector, generator in (("V1", v1_candidates), ("V2", v2_candidates),
                                  ("V3", v3_candidates), ("V4", v4_candidates),
                                  ("V5", v5_candidates), ("V6", v6_candidates)):
            requested = assignment['vector_counts'][vector]
            accepted = 0
            for operator, candidate, classification in prioritized_candidates(
                    generator, original, seed_id, vector, index):
                if accepted >= requested:
                    break
                if not candidate.strip() or candidate in seen:
                    continue
                seen.add(candidate)
                accepted += 1
                mutation_id = f"{seed_id}-{vector}-{accepted:02d}"
                previous = global_commands.get(candidate)
                if previous is not None:
                    cross_seed_duplicates.append({
                        "command": candidate,
                        "first_mutation_id": previous,
                        "duplicate_mutation_id": mutation_id,
                    })
                else:
                    global_commands[candidate] = mutation_id
                fixture_category, expected_family = fixture_metadata(seed_id, vector, classification)
                if vector == "V5" and classification == "malformed_boundary":
                    fixture_category, expected_family = "malformed_boundary", "fallback"
                if vector == "V6":
                    # New precedence-changing evidence is not yet modeled.
                    # Do not assume the seed's historical expected action.
                    fixture_category = ("synthetic_layered_precedence" if operator in ("V6.4", "V6.5")
                                        else "precedence_requires_contextualization")
                    expected_family = None
                records.append({
                    "mutation_id": mutation_id,
                    "seed_id": seed_id,
                    "source_index": index,
                    "vector": vector,
                    "operator": operator,
                    "classification": classification,
                    "fixture_category": fixture_category,
                    "expected_contract_family": expected_family,
                    "original_command": original,
                    "mutated_command": candidate,
                    "requires_contextualization": True,
                    "evidence_provenance": "not_yet_constructed",
                })
            if accepted < requested:
                issues.append({"seed_id": seed_id, "vector": vector,
                               "requested": requested, "generated": accepted,
                               "reason": "Insufficient applicable deterministic operators"})
    return {
        "status": "PARTIAL_DEVELOPMENT_ONLY_NOT_QUALIFIED",
        "implemented_vectors": sorted(IMPLEMENTED),
        "unimplemented_vectors": sorted(set(VECTORS) - IMPLEMENTED),
        "source_sha256": digest(seed_path),
        "matrix_sha256": digest(matrix_path),
        "records": records,
        "allocation_issues": issues,
        "cross_seed_duplicates": cross_seed_duplicates,
        "unique_command_count": len(global_commands),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seeds', type=Path, required=True)
    parser.add_argument('--matrix', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--validate-only', action='store_true')
    parser.add_argument('--allow-partial', action='store_true',
                        help='Development mode: emit V1-V6 candidates, not yet a qualified corpus')
    args = parser.parse_args(argv)
    try:
        pairs = validate(read_json(args.seeds), read_json(args.matrix))
        print('VALID: 25 seed assignments; 150 allocated mutations; six per seed.')
        # first stage is to validate only the two json file inputs for construct integrity
        if args.validate_only:
            return 0
        if not args.allow_partial:
            raise MutationError('Use --allow-partial for command-only development output pending integrity review')
        if args.output is None:
            raise MutationError('--output is required for partial generation')
        # This will actually generate a partial mutation entry (intermediate step). With validate above, this is never executed
        result = generate_partial(pairs, args.seeds, args.matrix)
        args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        print(f"PARTIAL ONLY: {len(result['records'])} records, "
              f"{len(result['allocation_issues'])} allocation issues. Output: {args.output}")
        return 0 if not result['allocation_issues'] else 2
    except (MutationError, OSError, json.JSONDecodeError) as exc:
        print(f'MUTATOR ERROR: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
