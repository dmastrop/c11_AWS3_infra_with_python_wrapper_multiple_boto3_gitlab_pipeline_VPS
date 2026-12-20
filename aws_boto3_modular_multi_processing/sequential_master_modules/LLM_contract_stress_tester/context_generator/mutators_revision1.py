#!/usr/bin/env python3
"""Deterministic Ubuntu command-only mutator, development revision 1.

This first revision implements V1 and V2 only. It validates the entire
25-seed assignment matrix but deliberately refuses to generate V3-V6.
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
IMPLEMENTED = {"V1", "V2"}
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
    """Conservatively recognize unquoted literal /tmp paths only."""
    candidates = list(dict.fromkeys(PATH_RE.findall(command)))
    return [p for p in candidates if '..' not in p.split('/') and not p.endswith('/')]


def v1_candidates(command: str, seed_id: str):
    paths = eligible_paths(command)
    if paths:
        old = paths[0]
        suffix = seed_id.rsplit('-', 1)[-1]
        for operator, replacement in (
            ("V1.1", f"/tmp/ubuntu_mut_{suffix}_v1a"),
            ("V1.2", f"/tmp/ubuntu_mut_{suffix}_v1b"),
            ("V1.5", f"/tmp/ubuntu_mut_{suffix}_v1c/nested"),
        ):
            # Replacement is simultaneous for all occurrences of the same path.
            yield operator, command.replace(old, replacement), "equivalent"
    # Package substitution is restricted to a known package operand in an
    # install/add command; never alter unrelated stderr, flags or shell tokens.
    if re.search(r'\b(?:install|add|-S)\s+(?:-y\s+)?(?:nginx|curl|bash|htop|nano)\b', command):
        match = re.search(r'\b(?:install|add|-S)\s+(?:-y\s+)?(nginx|curl|bash|htop|nano)\b', command)
        if match:
            old = match.group(1)
            replacement = "nano" if old != "nano" else "curl"
            a, b = match.span(1)
            yield "V1.3", command[:a] + replacement + command[b:], "equivalent"


def v2_candidates(command: str, seed_id: str):
    # Only transformations whose token boundaries are known. No quoting
    # command substitution, shell operators or non-literal expressions.
    simple = re.search(r'\b(mkdir|rmdir|touch|ln|echo|apt-get|yum|dnf|apk|pacman) ([^\s;&|]+)', command)
    if simple:
        start, end = simple.span()
        yield "V2.1", command[:start] + simple.group(1) + "   " + simple.group(2) + command[end:], "equivalent"
    paths = eligible_paths(command)
    if paths and "$(" not in command:
        path = paths[0]
        yield "V2.2", command.replace(path, "'" + path + "'"), "equivalent"
        yield "V2.3", command.replace(path, '"' + path + '"'), "equivalent"
    if ' ; ' in command:
        yield "V2.4", command.replace(' ; ', '  ;  '), "equivalent"
    if simple and paths and "$(" not in command:
        path = paths[0]
        yield "V2.5", command.replace(path, "'" + path + "'").replace(simple.group(1) + ' ', simple.group(1) + '   ', 1), "equivalent"


def generate_partial(pairs: list[tuple[dict, dict]], seed_path: Path, matrix_path: Path) -> dict:
    records = []
    issues = []
    for index, (ctx, assignment) in enumerate(pairs):
        original = ctx['command']
        seed_id = ctx['instance_id']
        seen = {original}
        for vector, generator in (("V1", v1_candidates), ("V2", v2_candidates)):
            requested = assignment['vector_counts'][vector]
            accepted = 0
            for operator, candidate, classification in generator(original, seed_id):
                if accepted >= requested:
                    break
                if not candidate.strip() or candidate in seen:
                    continue
                seen.add(candidate)
                accepted += 1
                records.append({
                    "mutation_id": f"{seed_id}-{vector}-{accepted:02d}",
                    "seed_id": seed_id,
                    "source_index": index,
                    "vector": vector,
                    "operator": operator,
                    "classification": classification,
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
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seeds', type=Path, required=True)
    parser.add_argument('--matrix', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--validate-only', action='store_true')
    parser.add_argument('--allow-partial', action='store_true',
                        help='Development mode: emit only V1/V2, never a qualified corpus')
    args = parser.parse_args(argv)
    try:
        pairs = validate(read_json(args.seeds), read_json(args.matrix))
        print('VALID: 25 seed assignments; 150 allocated mutations; six per seed.')
        # first stage is to validate only the two json file inputs for construct integrity
        if args.validate_only:
            return 0
        if not args.allow_partial:
            raise MutationError('V3-V6 are not implemented; use --allow-partial for development only')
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

