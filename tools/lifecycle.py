"""Maintain a mainline ledger and move explicitly validated upgrades."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FILES = ('changelog.md', 'future-upgrades.md', 'completed-upgrades.md')
GENERATED = set(FILES) | {'README.md'}
ENTRY = re.compile(r'^- (GU-[0-9]{3,}): (.+)$', re.M)
BASE = 'https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/'


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def history():
    if git('rev-parse', '--is-shallow-repository') != 'false':
        raise ValueError('Use a full checkout')
    for line in git('log', '--first-parent', '--reverse', '--format=%H %cs %s').splitlines():
        sha, date, subject = line.split(' ', 2)
        paths = set(git('diff-tree', '--root', '--diff-merges=first-parent', '--no-commit-id',
                        '--name-only', '-r', sha).splitlines())
        # GitHub's default merge subject names the PR, not the bot commit.
        # Check the merged tip as well, but never hide a mixed code change.
        if paths <= GENERATED:
            title = 'Sync GravityGuard records'
            parents = git('show', '-s', '--format=%P', sha).split()
            if len(parents) == 1 and re.fullmatch(r'Sync GravityGuard records(?: [(]#[0-9]+[)])?', subject):
                continue
            if len(parents) == 2 and git('show', '-s', '--format=%s', parents[1]) == title:
                # Only the single generated commit may be new to main.
                if git('rev-list', '--count', parents[0] + '..' + parents[1]) == '1':
                    continue
        yield sha, date, subject, paths


def propose(paths, used):
    # Select the next uncovered verification scenario for the changed component.
    checks = {
        'activate_candidate.py': ('sandbox activation', 'an interrupted database swap'),
        'collect_history.py': ('history collection', 'a rotated FTL snapshot with hidden clients'),
        'build_candidate.py': ('candidate builds', 'a truncated HTTPS response'),
        'troubleshoot.py': ('device troubleshooting', 'a daylight-saving time transition'),
        'gravityguard.py': ('coverage audits', 'overlapping group assignments'),
    }
    # Replay older root-level changes as well as packaged commands.
    paths = set(paths)
    for path in tuple(paths):
        if path.startswith("gravityguard/"):
            name = path.removeprefix("gravityguard/")
            if name == "history.py":
                paths.add("collect_history.py")
            elif name == "snapshots.py":
                paths.add("gravityguard.py")
            paths.add("gravityguard.py" if name in {"core.py", "__main__.py"} else name)
    areas = [v for k, v in checks.items() if k in paths]
    areas.append(('repository automation', 'two merges arriving before the records PR lands'))
    for area, scenario in areas:
        for action in ('Add a regression fixture for', 'Measure peak memory for',
                       'Document a recovery procedure for', 'Check diagnostic redaction for'):
            idea = f'{action} {area} during {scenario}.'
            if idea.casefold() not in used:
                return idea
    # Increase the workload when the basic checks already have proposals.
    size = 1000
    while True:
        idea = f"Stress-test {areas[0][0]} over {size:,} cycles and report resource growth."
        if idea.casefold() not in used:
            return idea
        size *= 2


def update(log, future, done, commits, evidence):
    if log.count('<!-- history -->') != 1:
        raise ValueError('Invalid history marker')
    entries = ENTRY.findall(future + '\n' + done)
    ids = {key for key, _ in entries}
    if len(ids) != len(entries):
        raise ValueError('Duplicate upgrade ID')
    used = {desc.split(' **Evidence:')[0].casefold() for _, desc in entries}
    next_id = max([int(k[3:]) for k in ids] + [0]) + 1
    pending = dict(ENTRY.findall(future))
    completed = dict(ENTRY.findall(done))
    for sha, date, subject, paths in commits:
        link = f'[{sha[:10]}]({BASE}{sha})'
        if link not in log:
            title = subject.replace(chr(96), "'").replace('<', '‹').replace('>', '›')
            row = f'- {date} {link} `{title}` ({len(paths)} files)'
            log = log.replace('<!-- history -->', '<!-- history -->\n' + row)
        for path in sorted(paths):
            match = re.fullmatch(r'docs/completions/(GU-[0-9]{3,})\.md', path)
            if not match:
                continue
            key = match[1]
            if key in completed:
                continue
            if key not in pending:
                raise ValueError(f'Unknown completion: {key}')
            proof = evidence(sha, path)
            for field in ('Shipped', 'Verified', 'Assessment'):
                if not re.search(rf'^{field}: [^\s].+', proof, re.M):
                    raise ValueError(f'{key}: missing {field}')
            desc = pending.pop(key)
            source = f'- {key}: {desc}'
            tier = future[:future.index(source)].rsplit('## Tier ', 1)
            if len(tier) != 2 or not re.match(r'[123] ', tier[1]):
                raise ValueError('Missing tier')
            idea = propose(paths, used)
            used.add(idea.casefold())
            new = f'GU-{next_id:03d}'
            next_id += 1
            pending[new] = idea
            future = future.replace(source, f'- {new}: {idea}', 1)
            done = done.rstrip() + f'\n\n{source} **Evidence:** [validation and reassessment]({path}), {date} {link}, tier {tier[1][0]}.\n'
            completed[key] = desc
    return log, future, done


if __name__ == '__main__':
    outputs = update(*(ROOT.joinpath(f).read_text() for f in FILES), history(),
                     lambda sha, path: git('show', f'{sha}:{path}'))
    for name, result in zip(FILES, outputs):
        ROOT.joinpath(name).write_text(result)
