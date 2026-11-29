#!/usr/bin/env python3
"""Summarize `go test -json` output into a Markdown table (stdlib only).

Usage: summarize_gotest.py <go-test.json> [--title TITLE]
Counts only test-level events (package-level events are listed separately).
A skipped test is reported as SKIP, never as pass.
"""
import json
import sys


def main():
    path = sys.argv[1]
    final = {}
    pkgs = {}
    order = []
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith('{'):
                continue
            ev = json.loads(line)
            act = ev.get('Action')
            if act not in ('pass', 'fail', 'skip'):
                continue
            if ev.get('Test'):
                key = (ev['Package'], ev['Test'])
                if key not in final:
                    order.append(key)
                final[key] = act
            else:
                pkgs[ev['Package']] = act
    counts = {'pass': 0, 'fail': 0, 'skip': 0}
    for k in order:
        counts[final[k]] += 1
    print(f"Test-level results: {counts['pass']} pass, {counts['fail']} fail, {counts['skip']} skip ({len(order)} total, subtests included)\n")
    print('Packages:\n')
    with_tests = {k[0] for k in order}
    for p in sorted(pkgs):
        label = pkgs[p]
        if label == 'skip' and p not in with_tests:
            label = 'no test files (not a skipped test)'
        print(f'- `{p}`: {label}')
    print('\n| Package | Test | Result |\n|---|---|---|')
    for pkg, test in sorted(order):
        print(f"| {pkg.removeprefix('github.com/dipjyotimetia/personal-agent-os/')} | `{test}` | {final[(pkg, test)].upper()} |")
    return 1 if counts['fail'] else 0


if __name__ == '__main__':
    sys.exit(main())
