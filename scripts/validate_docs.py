#!/usr/bin/env python3
"""Validate documentation-only repository; no service or network access required."""
from pathlib import Path
import json
import re
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
errors = []


def require(ok, message):
    if not ok:
        errors.append(message)


def read_json(path):
    try:
        return json.loads((ROOT / path).read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        errors.append(f'{path}: {exc}')
        return {}


def check_dag(items, label):
    graph = {x['id']: x['depends_on'] for x in items}
    require(len(graph) == len(items), f'{label}: duplicate IDs')
    for node, deps in graph.items():
        require(len(deps) == len(set(deps)), f'{label}: duplicate dependency {node}')
        for dep in deps:
            require(dep in graph, f'{label}: unknown dependency {node} -> {dep}')
    active, done = set(), set()

    def walk(node):
        if node in active:
            errors.append(f'{label}: cycle involving {node}')
            return
        if node in done or node not in graph:
            return
        active.add(node)
        for dep in graph[node]:
            walk(dep)
        active.remove(node)
        done.add(node)

    for node in graph:
        walk(node)
    return graph


def main():
    bootstrap = "--bootstrap" in sys.argv[1:]
    required = ['README.md', 'AGENTS.md', 'CONTRIBUTING.md', 'SECURITY.md',
                'CODE_OF_CONDUCT.md', 'LICENSE-PENDING.md', 'CHANGELOG.md',
                'docs/architecture/system-design.md', 'docs/architecture/contracts.md',
                'docs/architecture/migrations.md', 'docs/architecture/threat-model.md',
                'docs/architecture/audit-trace.md', 'docs/adr/000-template.md',
                'docs/adr/README.md', 'docs/runbooks/recovery.md', 'planning/release-gates.md',
                'planning/open-decisions.md', 'planning/phase-0/README.md',
                '.github/workflows/docs-validation.yml', '.github/PULL_REQUEST_TEMPLATE.md']
    for path in required:
        require((ROOT / path).is_file(), f'missing required file {path}')
    manifest = read_json('specs/manifest.json')
    dep = read_json('planning/dependencies.json')
    trace = read_json('planning/traceability.json')
    expected = {f'PA-{i:02}' for i in range(1, 24)}
    specs = manifest.get('specifications', [])
    spec_ids = {x['id'] for x in specs}
    require(spec_ids == expected and len(specs) == 23, 'expected exactly PA-01–PA-23 in manifest')
    actual = {p.stem for p in (ROOT / 'specs').glob('PA-*.md')}
    require(actual == expected, f'wrong spec file set: missing {sorted(expected-actual)}, extra {sorted(actual-expected)}')
    all_criteria = set()
    for spec in specs:
        sid = spec['id']
        path = ROOT / 'specs' / (sid + '.md')
        if not path.is_file():
            continue
        s = path.read_text(encoding='utf-8')
        require(s.startswith(f'# {sid} — '), f'{sid}: wrong heading')
        require('```go' in s and re.search(r'^## .*Schema', s, re.M | re.I), f'{sid}: missing interface or schema')
        require('## Acceptance criteria' in s and '## Definition of done' in s, f'{sid}: missing acceptance or done')
        require(re.search(r'^## .*recovery', s, re.M | re.I), f'{sid}: missing recovery section')
        require(spec['source_url'] in s and re.fullmatch(r'https://app\.notion\.com/p/[a-f0-9]{32}', spec['source_url']), f'{sid}: invalid source reference')
        require('V1.1 normative audit corrections' not in s, f'{sid}: unmerged amendment')
        found = re.findall(r'^- \*\*((?:PA-\d{2}-A\d{2}|AUD-\d{2}-T1))\.\*\*', s, re.M)
        require(set(found) == set(spec['acceptance_ids']) and len(found) == len(spec['acceptance_ids']), f'{sid}: acceptance IDs mismatch')
        require(f'AUD-{sid[-2:]}-T1' in found, f'{sid}: missing audit acceptance ID')
        require(not all_criteria.intersection(found), f'{sid}: duplicated acceptance IDs')
        all_criteria.update(found)
        require(set(spec['contract_dependencies']) <= expected - {sid}, f'{sid}: unknown/self contract dependency')
        require(set(spec['gates']) <= {f'G{i}' for i in range(7)}, f'{sid}: unknown gate')
        require(spec['status'] in {'specified','in_progress','implemented','blocked'}, f'{sid}: invalid status')
        if bootstrap:
            require(spec['status'] == 'specified', f'{sid}: bootstrap cannot claim implementation')
    require(sum(x['severity']=='P0' for x in specs)==20 and sum(x['severity']=='P1' for x in specs)==3, 'audit severity counts mismatch')
    require(manifest.get('baseline') == dep.get('baseline') == trace.get('baseline'), 'baseline version mismatch')
    rows = trace.get('criteria', [])
    trace_ids = {r['id'] for r in rows}
    require(trace_ids == all_criteria and len(trace_ids) == len(rows), 'traceability does not match acceptance IDs')
    for r in rows:
        require(r['spec'] in expected, f"{r['id']}: unknown spec")
        require(r['status'] in {'pending','pass','fail','blocked','skipped'}, f"{r['id']}: invalid status")
        if bootstrap:
            require(r['status']=='pending' and r['test_path'] is None and r['evidence_ref'] is None, f"{r['id']}: bootstrap falsely claims evidence")
        if r['status'] == 'pass':
            require(bool(r['test_path'] and r['required_gate'] and r['evidence_ref']), f"{r['id']}: pass needs test, gate and evidence")
            if r['test_path']:
                test = (ROOT / r['test_path']).resolve()
                require(test.is_relative_to(ROOT) and test.is_file(), f"{r['id']}: missing executable test path")
    tasks = dep.get('work_items', [])
    graph = check_dag(tasks, 'work items')
    require(set(graph) == {f'W0-{i:02}' for i in range(1,7)}, 'expected six Phase 0 work items')
    subtasks = set()
    for t in tasks:
        p = ROOT / 'planning' / t['file']
        require(p.is_file(), f"missing task {t['file']}")
        require(set(t['specs']) <= expected, f"{t['id']}: unknown spec")
        if p.is_file():
            s=p.read_text(encoding='utf-8')
            require('## Exit criteria' in s and '## Failure and rollback' in s, f"{t['id']}: missing task exit or recovery")
            for st in t['subtasks']:
                require(st['id'] in s and st['id'] not in subtasks, f"{st['id']}: missing or duplicated subtask")
                subtasks.add(st['id'])
    require(len(subtasks)==24, 'expected 24 Phase 0 subtasks')
    gates = dep.get('release_gates', [])
    ggraph = check_dag(gates, 'release gates')
    require(set(ggraph)=={f'G{i}' for i in range(7)}, 'missing release gate')
    if bootstrap:
        require(all(g['status']=='blocked_pending_evidence' for g in gates), 'no gate enabled in documentation baseline')
    for g in gates:
        if g['status']=='enabled':
            require(bool(g.get('evidence_ref') and g.get('owner_approval_ref')), f"{g['id']}: enabled gate lacks evidence/owner approval")
            applicable = [x for x in rows if x.get('required_gate') == g['id']]
            require(bool(applicable) and all(x['status']=='pass' for x in applicable), f"{g['id']}: missing or failing required acceptance evidence")
    # Check local Markdown links outside fenced code; remote URLs intentionally not fetched.
    links = 0
    for p in ROOT.rglob('*.md'):
        s = p.read_text(encoding='utf-8')
        fence = False
        for line in s.splitlines():
            if line.lstrip().startswith('```'):
                fence = not fence
                continue
            if fence:
                continue
            for target in re.findall(r'(?<!\!)\[[^\]\n]+\]\(([^\s)]+)\)', line):
                u=urlsplit(target)
                if u.scheme or u.netloc or not u.path:
                    continue
                links += 1
                resolved=(p.parent / unquote(u.path)).resolve()
                require(resolved.is_relative_to(ROOT), f'{p.relative_to(ROOT)}: link escapes repo: {target}')
                require(resolved.exists(), f'{p.relative_to(ROOT)}: broken local link {target}')
        require(not fence, f'{p.relative_to(ROOT)}: unclosed code fence')
    # Bootstrap strict check only; normal docs CI must allow future implementation.
    if bootstrap:
        for suffix in ('.go', '.ts', '.tsx', '.sql', '.tf'):
            require(not any(ROOT.rglob('*'+suffix)), f'unexpected bootstrap implementation file {suffix}')
    if errors:
        print('\n'.join('ERROR: '+e for e in errors), file=sys.stderr)
        print(f'FAIL: {len(errors)} documentation validation error(s)', file=sys.stderr)
        return 1
    print(f'PASS: {len(specs)} specs, {len(all_criteria)} acceptance IDs, {len(tasks)} work items, {len(subtasks)} subtasks, {len(gates)} gates, {links} local Markdown links; delivery DAG acyclic.')
    print('Documentation validation only; no implementation, live security or runtime test evidence.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
