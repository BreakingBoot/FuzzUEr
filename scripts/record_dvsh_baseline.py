#!/usr/bin/env python3
"""Record scripts/dvsh_baseline.json from a completed run's captured logs.

--test grades the vendored DVSH board against a baseline, and this is how the baseline
is produced: by scoring a real run's serial logs with bench_cases.py's own score_one,
never by writing the verdicts down. A hand-written baseline is a wish, and a wish that
disagrees with the board turns the gate into noise the first time someone trusts it.

No firmware boots here. score_one's only contact with the outside world is boot(), which
is replaced with a reader over <run>/bench_dvsh/<case>/{serial,debug}.log -- so this also
re-scores an old run under a newer board, which is how a row that moved between the
scored and parked columns gets a baseline without burning two hours of runner time.

    scripts/record_dvsh_baseline.py ~/fuzzuer-dvsh/46730224418
    scripts/record_dvsh_baseline.py ~/fuzzuer-dvsh/46730224418 --check
"""
import argparse
import datetime
import io
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench_cases as bench                                        # noqa: E402

BASELINE = os.path.join(HERE, 'dvsh_baseline.json')

COMMENT = [
    'What the vendored DVSH board actually did, recorded from a real run rather than',
    'written down as a wish. --test grades against this: a row that was PASS and is no',
    'longer fails the stage, a row that newly passes is reported as an improvement and',
    'asks for this file to be updated, and a scored row missing from here is a WARN so',
    'that adding a row cannot quietly pass on no expectation at all.',
    'build_knobs is the build this was recorded from. A board graded against another',
    'configuration reports the difference as a regression, so the gate compares that',
    'field first and goes report-only when it does not match.',
    'Regenerate with scripts/record_dvsh_baseline.py against a completed run.',
]


KNOB_LINE = 'per-codebase build knobs:'


class NoBoard(Exception):
    """A run directory with no DVSH board in it.

    An exception and not sys.exit, because this is a library function: the pipeline calls
    score() in-process to grade a run, and sys.exit raises SystemExit, which derives from
    BaseException and so walks straight through `except Exception`. That turned "this run
    has no DVSH board" -- the ordinary case for every workflow that does not pass --dvsh
    -- into a killed pipeline. The CLI below is what converts this into an exit status.
    """


def build_knobs_of(logdir):
    """The --extra-defines/--extra-pcds this run built with, read from its own pipeline.log.

    The board is configuration-dependent: DVSH_SMM_STACK=TRUE takes the stack grid from
    0 of 4 to 4 of 4, so a baseline recorded with it and compared without it reports four
    regressions and fails a run in which nothing regressed. Recorded here rather than
    passed in, because this script is run by hand against a finished directory and a
    configuration the operator has to remember to type is one they will get wrong.

    Absent line, absent file -- both mean no extra knobs, which is what the default
    pipeline prints (it only prints the line when there is something to print).
    """
    try:
        text = io.open(os.path.join(logdir, 'pipeline.log'),
                       encoding='utf-8', errors='replace').read()
    except OSError:
        return ''
    for line in text.splitlines():
        if line.startswith(KNOB_LINE):
            return ' '.join(line[len(KNOB_LINE):].split())
    return ''


def score(logdir):
    """Every DVSH row's verdict, scored from captured logs. Returns (rows, detected, scored)."""
    board = os.path.join(logdir, 'bench_dvsh')
    if not os.path.isdir(board):
        raise NoBoard('no bench_dvsh under %s -- that run did not reach the DVSH board'
                      % logdir)

    def from_logs(_args, case, _work):
        case_dir = os.path.join(board, case)
        return (bench.read(os.path.join(case_dir, 'serial.log')),
                bench.read(os.path.join(case_dir, 'debug.log')))

    # Save and restore, because fuzz_edk2 calls this in-process during the detects
    # stage and then goes on using bench_cases for other things. A module-level
    # monkeypatch that outlives its caller is a landmine for whoever grades next.
    was = bench.boot
    try:
        bench.boot = from_logs
        args = types.SimpleNamespace(smm=True, dvsh=True, stale_interface=False)
        results = {}
        for name, expect, unreachable in bench.DVSH_CASES:
            results[name] = bench.score_one(args, name, expect, unreachable,
                                            os.path.join(board, name))
    finally:
        bench.boot = was
    detected, scored, _exempt = bench.tally(results, bench.DVSH_CASES)
    return {n: r['verdict'] for n, r in results.items()}, detected, scored


def compare(rows, baseline):
    """(regressions, improvements, unrecorded) against a recorded baseline.

    Only a scored row can regress. A parked row's verdict is recorded too, because a
    parked row that starts passing is worth hearing about, but it cannot fail a run: its
    reason column says the runtime cannot do it, and a reason being wrong is good news.
    """
    scored = {c[0] for c in bench.DVSH_CASES if c[2] is None}
    was = baseline.get('rows', {})
    regressions, improvements, unrecorded = [], [], []
    for name, now in sorted(rows.items()):
        before = was.get(name)
        if before is None:
            if name in scored:
                unrecorded.append(name)
            continue
        if before == 'PASS' and now != 'PASS' and name in scored:
            regressions.append((name, before, now))
        elif before != 'PASS' and now == 'PASS':
            improvements.append((name, before, now))
    return regressions, improvements, unrecorded


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('run', help="a run's output directory, holding bench_dvsh/")
    parser.add_argument('--check', action='store_true',
                        help='do not write: exit non-zero if the recorded baseline '
                             'disagrees with what this run scores. For CI, where a '
                             'silently stale baseline is the failure mode')
    parser.add_argument('--run-id', default='',
                        help='what to record as the source run. Default: the directory name')
    args = parser.parse_args()

    try:
        rows, detected, scored = score(os.path.abspath(args.run))
    except NoBoard as exc:
        sys.exit(str(exc))
    doc = {
        '_comment': COMMENT,
        'recorded_from_run': args.run_id or os.path.basename(os.path.abspath(args.run)),
        'recorded_on': datetime.date.today().isoformat(),
        'build_knobs': build_knobs_of(os.path.abspath(args.run)),
        'board_total': len(bench.DVSH_CASES),
        'scored': scored,
        'detected': detected,
        'graded_line': bench.graded_line(detected, scored),
        'rows': dict(sorted(rows.items())),
    }

    if args.check:
        if not os.path.isfile(BASELINE):
            sys.exit('no baseline at %s' % BASELINE)
        have = json.load(io.open(BASELINE, encoding='utf-8'))
        drift = [(n, have['rows'].get(n), v) for n, v in sorted(rows.items())
                 if have['rows'].get(n) != v]
        if drift:
            for name, was, now in drift:
                print('  %-42s baseline %-8s run %s' % (name, was, now))
            sys.exit('%d row(s) disagree with the recorded baseline' % len(drift))
        print('baseline agrees with %s: %s' % (doc['recorded_from_run'], doc['graded_line']))
        return 0

    io.open(BASELINE, 'w', encoding='utf-8').write(json.dumps(doc, indent=2) + '\n')
    print('recorded %s: %s' % (BASELINE, doc['graded_line']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
