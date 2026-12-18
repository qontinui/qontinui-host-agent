"""detector_reach -- the fleet's reach-reporting contract, as code.

Plan: 2026-09-03-detector-reach-is-measured-not-described
(dossier:unmeasured-detector-reach). Four things live in this package, each in
its own module so the phases that ship them stay file-disjoint:

- the REACH LINE every grep wrapper prints before any output cap
  (`REACH_LINE_FORMAT` here; `reach_grep.py` is the Python twin of
  `scripts/reach-grep.sh`),
- the DETECTOR SELF-TEST CONTRACT (`scope_banner`, `mutation_selftest`,
  below) that `scripts/lint-detector-reach.py` (check #47) enforces, which
  reaches PYTHON detectors only because it is a function they import,
- the DISCHARGE TRAILER (`DISCHARGE_TRAILER_FORMAT`, `discharge_verdict`),
  the same obligation expressed as OUTPUT rather than as a call, so it reaches
  the .ps1 and .sh suites check #47 cannot -- enforced by
  `scripts/lint-mutation-discharge.py` (check #53) statically and by
  `scripts/run-guard-tests.sh` at run time. Plan
  2026-09-06-a-vacuous-assertion-is-invisible-outside-the-python-detectors
  (dossier:vacuous-assertion),
- the ROUTE CENSUS (`route_census.py`) behind `scripts/coord-route-census.sh`.

Nothing here imports a lint; a lint imports this. Importing this package runs
no scan and reads no file.
"""

from __future__ import annotations

import ast
import functools
import re
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Mapping, NamedTuple, Sequence, TypeVar

#: A detector's declared reach: the inputs its comparator consumes, as strings
#: a reader can match against the detector's prose. Declared ONCE, module-level,
#: as `READS = (...)`; the banner is generated from it and the per-key mutation
#: self-test is derived from it, so neither can drift from the comparator the
#: way a hand-written scope paragraph did (qontinui-claude-config#593 shipped
#: check #40 saying it compared "the `on:` MAPPING" while `compare()` read only
#: `branches`; dossier unmeasured-detector-reach, instance #10).
Reads = tuple[str, ...]

# -- The reach line ----------------------------------------------------------
#
# Printed to stderr by `scripts/reach-grep.sh` and `reach_grep.py` BEFORE any
# stdout, exactly once, whether or not a `--limit` cap was applied. It is the
# one line a `| head -N` cannot hide. Field grammar:
#
#   matches        integer, or UNKNOWN when the search itself did not complete
#                  (grep exit >= 2, program missing) -- never 0 for a failed run
#   files_scanned  integer, or UNKNOWN when the census could not be established
#                  (an unreadable target, no git tree behind --git)
#   shown          integer -- how many match lines actually reached stdout
#   truncated      true | false, or UNKNOWN when matches is UNKNOWN (nothing can
#                  say whether a partial listing was cut short)
#   tree           `git rev-parse --short HEAD` of the search cwd, or `none`
#                  outside a git work tree -- so a wrong-tree search is visible
#
# The bash wrapper does not import this file; its test asserts that every line
# the wrapper prints parses under REACH_LINE_RE, which is what keeps the two
# from drifting.
REACH_LINE_FORMAT = (
    "reach: matches={matches} files_scanned={files_scanned} shown={shown} "
    "truncated={truncated} tree={tree}"
)
REACH_LINE_RE = re.compile(
    r"^reach: matches=(?P<matches>\d+|UNKNOWN)"
    r" files_scanned=(?P<files_scanned>\d+|UNKNOWN)"
    r" shown=(?P<shown>\d+)"
    r" truncated=(?P<truncated>true|false|UNKNOWN)"
    r" tree=(?P<tree>[0-9a-f]{4,64}|none)$"
)

# -- The route-census trailer (Phase 6) --------------------------------------
#
#   census: fragment=<f> hosts_read=<h1>,<h2> ref=<sha>,<sha> routes=<n|UNKNOWN>
#           unextracted=<n> unmounted=<n> generated=<ISO time>
#
# `fragment` may contain `/` (it is a route path fragment); `hosts_read` and
# `ref` are comma-separated lists with no spaces; `routes=UNKNOWN` parses, so a
# census that could not count is still a census line rather than a missing one.
CENSUS_TRAILER_FORMAT = (
    "census: fragment={fragment} hosts_read={hosts_read} ref={ref} "
    "routes={routes} unextracted={unextracted} unmounted={unmounted} "
    "generated={generated}"
)
CENSUS_TRAILER_RE = re.compile(
    r"^census: fragment=(?P<fragment>\S+)"
    r" hosts_read=(?P<hosts_read>[^\s,]+(?:,[^\s,]+)*)"
    r" ref=(?P<ref>[^\s,]+(?:,[^\s,]+)*)"
    r" routes=(?P<routes>\d+|UNKNOWN)"
    r" unextracted=(?P<unextracted>\d+)"
    r" unmounted=(?P<unmounted>\d+)"
    r" generated=(?P<generated>\S+)$"
)

# -- The FLOOR-CLAIM line (coord-revive.sh --floor-claim) --------------------
#
#   FLOOR-CLAIM: verdict=<LIVE|FLOOR|UNKNOWN> probed_at=<ISO Z>
#                runner_build=<id|UNKNOWN — unrecorded> load=<l>/<n>
#                build_procs=<n> health_ms=<n|timeout|UNKNOWN> doors=<n>
#                live=<n>[ reason=...][ envelope=UNKNOWN(key not confirmed)]
#
# The ONE Python spelling of `coord-revive.sh`'s `FLOOR_CLAIM_LINE_RE` (POSIX
# ERE there, Python here; the only translation is the em-dash alternation).
# Moved here from `scripts/lint-capability-floor-stamp.py` (check #60) by plan
# 2026-09-30-a-capability-negative-is-checked-where-it-is-published Phase 1, so
# check #60 and the capability-negative classifier
# (`detector_reach.capability_negative`) import ONE grammar rather than each
# holding a copy. The bash original stays in the producer, where
# `floor-claim-test.sh` case (e) parses real runs through it. MULTILINE and
# anchored, so `.search()` over a whole text finds a line inside it.
FLOOR_CLAIM_LINE_RE = re.compile(
    r"^FLOOR-CLAIM: verdict=(LIVE|FLOOR|UNKNOWN) probed_at=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"
    r" runner_build=(UNKNOWN (\u2014|-) unrecorded|[A-Za-z0-9._-]+)"
    r" load=(\d+(\.\d+)?|UNKNOWN)/(\d+|UNKNOWN) build_procs=(\d+|UNKNOWN)"
    r" health_ms=(\d+|timeout|UNKNOWN) doors=\d+ live=\d+( reason=[^ ].*)?"
    r"( envelope=UNKNOWN\(key not confirmed\))?$",
    re.MULTILINE,
)


# -- The tree-identity line (2026-09-05 plan, Phase 1) -----------------------
#
#   tree: root=<name> head=<sha|unknown> dirty=<digest|clean|unknown>
#         dirty_files=<n|UNKNOWN> measured=<ISO time>
#
# Printed by `scripts/lib/tree-identity.sh`, the fleet's ONE producer of "which
# tree did this report actually read". A verification report that names a PR, a
# suite and a verdict but not the tree it ran over is unfalsifiable: the reader
# cannot tell a green run on the intended commit from a green run on a stale
# checkout with a peer's uncommitted edits in it.
#
# `root` is a checkout NAME (the basename of the resolved root), not a path --
# an operator path in a shared artifact is its own problem, and the name is what
# a reader matches against. It carries no whitespace, so `\S+` is exact rather
# than lenient.
#
# THE UNKNOWN ARMS PARSE, for the same reason `routes=UNKNOWN` does above: a
# probe that could not measure emits a LINE rather than no line, so "I did not
# look" is visible instead of absent. `dirty=clean` is a THIRD value distinct
# from both a digest and `unknown` and is emitted ONLY on a successful
# enumeration that found nothing -- a failed enumeration renders `unknown`,
# never `clean` (verification-and-evidence `silent-empty-is-unknown`).
#
# ⚠️ `unknown` HERE IS A SENTINEL, NOT A VALUE. Two unresolved measurements
# carry the same token and would compare EQUAL under `==`; qontinui-claude-config
# PR #778 is the live instance of exactly that (cargo-guard's `unknown` dirty
# key collided with itself and served a cache HIT, exit 0, nothing compiled --
# both key producers are `git -C "$RUNNER_ROOT"`, so they fail together and for
# persistent reasons). Any consumer comparing two of these lines MUST treat
# "either side unresolved" as UNKNOWN and never as SAME; `tree_identity_compare`
# in scripts/lib/tree-identity.sh is the reference implementation.
TREE_IDENTITY_FORMAT = (
    "tree: root={root} head={head} dirty={dirty} dirty_files={dirty_files} "
    "measured={measured}"
)
TREE_IDENTITY_RE = re.compile(
    r"^tree: root=(?P<root>\S+)"
    r" head=(?P<head>[0-9a-f]{4,64}|unknown)"
    r" dirty=(?P<dirty>[0-9a-f]{4,64}|clean|unknown)"
    r" dirty_files=(?P<dirty_files>\d+|UNKNOWN)"
    r" measured=(?P<measured>\S+)$"
)

#: The PINNED READ line, printed to stderr before any stdout by
#: scripts/lib/pinned-read.sh -- the fleet's one producer of it.
#
# WHY IT EXISTS. The fleet's prescribed "read what actually landed" idiom,
# `git show <ref>:<path>`, cannot carry its own answer. Its only signal that the
# path is ABSENT FROM THE REF is exit 128, and that is destroyed by the pipe it
# is always used inside: `git show <ref>:<path> 2>/dev/null | grep -c <pat>`
# prints `0` and exits 1 BOTH when the pattern is absent from a file that is
# there AND when the path is not in the ref at all. `set -o pipefail` does not
# separate them -- `grep -c` legitimately exits 1 on zero matches. The obvious
# substitute has the same shape: `git grep` has no exit code distinguishing "the
# pathspec matched no files at that ref" from "the pattern is not there".
#
# So the states are named on the line rather than inferred from an exit code
# that a pipe has already spent:
#
#   FOUND           a BLOB exists at that path at that ref
#   MISSING_AT_REF  the ref resolved, and the path is not a blob in it
#   PATHSPEC_EMPTY  the pathspec selected NO files at that ref (grep verb only)
#   UNKNOWN         nothing could be established -- never rendered as absence
#
# `ref` is the ref AS GIVEN and `sha` is what it RESOLVED TO, both on the same
# line, because the exit metric this grammar serves is "names a ref AND was read
# through it" -- which a branch name cannot satisfy on its own. `origin/main`
# moves under a long session, so two reads that both truthfully say "against
# origin/main" can read two different trees; only the resolved sha closes that.
#
# `path` is PERCENT-ENCODED for whitespace and `%` (`%20`, `%09`, `%25`) so every
# field stays one whitespace-free token, as in the three grammars above; a raw
# space would silently reshape the field count. `parse_pin_line` decodes it. For
# the `grep` verb the field carries the PATHSPEC rather than a single path.
#
# THE UNKNOWN ARMS PARSE, for the same reason `routes=UNKNOWN` and
# `dirty=unknown` do: a probe that could not measure emits a LINE, so "I did not
# look" is visible instead of absent (verification-and-evidence
# `silent-empty-is-unknown`).
#
# ⚠️ `UNKNOWN` HERE IS A SENTINEL, NOT A VALUE -- the same #778 collision the
# `tree:` grammar above carries, and this surface has a LIVE instance of it. Two
# shipped surfaces pipe a pinned read straight into a hash: a MISSING path
# yields `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` from `git hash-object
# --stdin` and `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
# from `sha256sum` -- the digests of NOTHING. They are well-formed, they look
# like measurements, and two DIFFERENT absent paths therefore compare EQUAL, so
# two missing files "verify as identical". Any consumer comparing two of these
# lines MUST treat "either side unresolved" as UNKNOWN and never as SAME.
PIN_LINE_FORMAT = (
    "pin: ref={ref} sha={sha} path={path} state={state} type={type} "
    "measured={measured}"
)
PIN_LINE_RE = re.compile(
    r"^pin: ref=(?P<ref>\S+)"
    # 40 hex (SHA-1) or 64 hex (a SHA-256 repository), as `_pin_is_oid` accepts.
    r" sha=(?P<sha>[0-9a-f]{40}(?:[0-9a-f]{24})?|UNKNOWN)"
    r" path=(?P<path>\S+)"
    r" state=(?P<state>FOUND|MISSING_AT_REF|PATHSPEC_EMPTY|UNKNOWN)"
    r" type=(?P<type>blob|tree|commit|none|UNKNOWN)"
    r" measured=(?P<measured>\S+)$"
)

#: The digests of NOTHING, named so a consumer that inherited a hash from an
#: unguarded `git show <ref>:<missing> | ...` can RECOGNISE the collision rather
#: than rediscover it. A comparison that yields one of these is UNKNOWN.
PIN_EMPTY_BLOB = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
PIN_EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# -- The pinned-copy recheck line --------------------------------------------
#
#   pin-recheck: file=<copy> state=<CURRENT|STALE|EDITED|UNKNOWN> \
#                ref=<as-saved> path=<path> root=<checkout> \
#                saved_sha=<oid|UNKNOWN> as_of=<oid|UNKNOWN> \
#                saved_blob=<oid|UNKNOWN> current_blob=<oid|none|UNKNOWN> \
#                local_blob=<oid|UNKNOWN> reason=<token> measured=<ISO time>
#
# Printed to stderr, once, by `pinned-read.sh recheck <file>` -- the second
# half of `pinned-read.sh cat <ref> <path> --save <file>`, which writes a body
# ONLY in state FOUND and beside it a `<file>.pin` sidecar whose first line is
# the ordinary `pin:` line above. Plan
# 2026-09-20-a-probe-that-could-not-answer-is-published-as-a-measurement
# Phase 4 (sub-shape C, finding b3d269a4: the freshness check diffed a new
# worktree against `origin/main` -- new-vs-new, so it could not fail -- while
# the phase detail was read from a 16 h old scratchpad copy).
#
# WHY A SECOND LINE AND NOT MORE `pin:` STATES. `pin:` is the provenance of ONE
# read of `<ref>:<path>`, and its six fields are fixed -- `pinned-read-test.sh`
# asserts the field count, because a consumer splits on it. A recheck is a
# COMPARISON of three blob ids (the one saved, the one the ref holds NOW, the
# one the local bytes hash to), and none of those fit a six-field read line
# without making every existing `pin:` consumer parse fields it never needed.
#
# `as_of` is the sha `ref` resolved to AT RECHECK TIME, in `root`, with NO
# fetch. So CURRENT means "current as of this checkout's last fetch" and
# nothing more -- the line names the sha so that is visible rather than
# implied. `saved_sha` is the sha it resolved to when the copy was saved.
#
# THE STATES, and which comparisons put a line in each (enforced by
# `parse_pin_recheck_line`, so a producer that prints an inconsistent line does
# not parse):
#
#   CURRENT  local_blob == saved_blob == current_blob.
#   STALE    local_blob == saved_blob != current_blob: the ref MOVED the blob.
#            `missing_at_ref` / `not_a_blob_at_ref` are STALE, not UNKNOWN --
#            the ref resolved and the path was measured, and a measured absence
#            is exactly what `MISSING_AT_REF` exists to keep apart from "could
#            not tell"; folding it into UNKNOWN would be the collapse
#            pinned-read.sh was written to stop, in the other direction.
#   EDITED   local_blob != saved_blob: the bytes on disk are no longer the ones
#            that were read, whatever the ref now says.
#   UNKNOWN  no comparison was possible; `reason` names which input was missing.
#
# The ⚠️ on `PIN_LINE_FORMAT` applies: `UNKNOWN` in a field is a sentinel, and
# two UNKNOWN blob ids are not equal blob ids.
PIN_RECHECK_REASONS: dict[str, tuple[str, ...]] = {
    "CURRENT": ("blob_unchanged",),
    "STALE": ("ref_moved_blob", "missing_at_ref", "not_a_blob_at_ref"),
    "EDITED": ("local_bytes_differ",),
    "UNKNOWN": (
        "no_sidecar",
        "sidecar_malformed",
        "copy_missing",
        "root_gone",
        "ref_unresolvable",
        "hash_failed",
    ),
}
_PIN_OID = r"[0-9a-f]{40}(?:[0-9a-f]{24})?"
PIN_RECHECK_LINE_FORMAT = (
    "pin-recheck: file={file} state={state} ref={ref} path={path} root={root} "
    "saved_sha={saved_sha} as_of={as_of} saved_blob={saved_blob} "
    "current_blob={current_blob} local_blob={local_blob} reason={reason} "
    "measured={measured}"
)
PIN_RECHECK_LINE_RE = re.compile(
    r"^pin-recheck: file=(?P<file>\S+)"
    r" state=(?P<state>CURRENT|STALE|EDITED|UNKNOWN)"
    r" ref=(?P<ref>\S+)"
    r" path=(?P<path>\S+)"
    r" root=(?P<root>\S+)"
    rf" saved_sha=(?P<saved_sha>{_PIN_OID}|UNKNOWN)"
    rf" as_of=(?P<as_of>{_PIN_OID}|UNKNOWN)"
    rf" saved_blob=(?P<saved_blob>{_PIN_OID}|UNKNOWN)"
    rf" current_blob=(?P<current_blob>{_PIN_OID}|none|UNKNOWN)"
    rf" local_blob=(?P<local_blob>{_PIN_OID}|UNKNOWN)"
    r" reason=(?P<reason>[a-z_]+)"
    r" measured=(?P<measured>\S+)$"
)

# -- The typed-probe line ----------------------------------------------------
#
#   probe: verb=<verb> state=<STATE> reach=<what-was-examined> \
#          [<key>=<value> ...] measured=<ISO time>
#
# Printed to stderr, once per invocation and before any stdout, by
# `scripts/lib/typed-probe.sh` -- the verbs `pin:` has no room for: `checkout`
# (can this directory be read at all), `compare` (are two measurements the
# same), `contains` (is one commit reachable from another), `content` (does a
# file have bytes), `absent` (did a search that NAMES WHERE IT LOOKED find
# nothing). Plan
# 2026-09-20-a-probe-that-could-not-answer-is-published-as-a-measurement
# (dossier:empty-read-published-as-verdict). The bash producer does not import
# this file; `scripts/typed-probe-test.sh` asserts every line it prints parses
# under `parse_probe_line`, the same conformance arrangement `pin:` has.
#
# WHY IT EXISTS. Every recorded occurrence in that dossier is a probe that
# could not have answered and answered anyway: `git -C <a reaped worktree>`
# exits 128 with EMPTY stdout, so `A=$(...); B=$(...); [ "$A" = "$B" ]` passes
# and `[ -n "$(...)" ] || echo ABSENT` reports absence -- both unconditionally;
# `wc -l` reads 0 on a CR-only file that has content. So every verb has a
# third state, UNKNOWN, and the line says which it was.
#
# FIELD RULES, enforced by `parse_probe_line` and not only described:
#
#   verb      a key of `PROBE_STATES` below.
#   state     one of THAT verb's states. A verb/state pair outside the table
#             does not parse -- `SAME` from `content` is not a measurement, it
#             is a producer bug, and it must not read as one.
#   reach     what was examined: a directory, a file, the comma-joined search
#             set. ALWAYS present, so an ABSENT line cannot be produced without
#             naming where it looked (`59f1c308`: "no PowerShell" from a probe
#             that never looked in `~/.local/bin`).
#   extras    zero or more `<key>=<value>` tokens between `reach` and
#             `measured` -- `reason`, `reapable`, `git_dir`, `ancestor`,
#             `descendant`, `bytes`, `lf`, `cr`, `crlf`, `runs`, `hits`,
#             `failed`, `a`, `b`; for `baseline_*`: `value`, `prior`, `delta`,
#             `over`, `readings`, `min_gap`, `newest_age`, `recorded`, `line`,
#             `n`, `min_n`, `p50`, `p90`, `max`, `running_for`. Keys are
#             lowercase; a key may appear once and may not shadow a core
#             field.
#   reason    REQUIRED when state is UNKNOWN. "I could not tell" names why.
#
# Every value is PERCENT-ENCODED for whitespace and `%` (`%20`, `%09`, `%25`) by
# the producer (it reuses pinned-read.sh's `_pin_encode`), and decoded here --
# the same injective scheme as `pin: path=`.
#
# ⚠️ UNKNOWN HERE IS A STATE, NOT A VALUE -- and it is the whole point: two
# UNKNOWN `compare` lines are not "the same UNKNOWN", and a consumer that reads
# `state` must treat UNKNOWN as "no measurement", never as a match or a miss.
#
# Adding a verb: register its states in `PROBE_STATES` in the same change as
# the producer, or the conformance case fails on the first line the new verb
# prints.
#
# `baseline` (plan Phase 5) is ONE command-line verb with two kinds, and TWO
# line verbs -- `baseline_counter` and `baseline_ci_duration` -- so each kind
# keeps its own vocabulary: a counter line claiming EXCEEDS, or a CI line
# claiming FLAT, is a producer bug and does not parse. `RESET` (a counter that
# went DOWN) is deliberately not a state: it is exit 2, so it is spelled
# `state=UNKNOWN reason=reset` -- a process restart is not a rate, and the
# grammar keeps "2 is UNKNOWN everywhere" true on the line as well as the rc.
# `BASELINE` is the ci-duration answer when no running duration was given:
# the p50/p90 with no verdict about any run.
PROBE_STATES: dict[str, tuple[str, ...]] = {
    "checkout": ("USABLE", "UNKNOWN"),
    "compare": ("SAME", "DIFFERENT", "UNKNOWN"),
    "contains": ("CONTAINED", "NOT_CONTAINED", "UNKNOWN"),
    "content": ("HAS_CONTENT", "EMPTY", "UNKNOWN"),
    "absent": ("PRESENT", "ABSENT", "UNKNOWN"),
    "baseline_counter": ("MOVING", "FLAT", "UNKNOWN"),
    "baseline_ci_duration": ("WITHIN_BASELINE", "EXCEEDS", "BASELINE", "UNKNOWN"),
}
PROBE_LINE_FORMAT = (
    "probe: verb={verb} state={state} reach={reach}{extras} measured={measured}"
)
PROBE_LINE_RE = re.compile(
    r"^probe: verb=(?P<verb>[a-z][a-z0-9_]*)"
    r" state=(?P<state>[A-Z][A-Z_]*)"
    r" reach=(?P<reach>\S+)"
    r"(?P<extras>(?: [a-z][a-z0-9_]*=\S+)*)"
    r" measured=(?P<measured>\S+)$"
)
_PROBE_CORE_FIELDS = frozenset({"verb", "state", "reach", "measured"})

# -- The refusal-read line (plan 2026-09-30 capability-negative, Phase 1) ----
#
#   refusal-read: code=<code> tool=<tool>
#                 state=<REMEDY_WORKS|REMEDY_PRECONDITION_UNMET|REMEDY_FAILED|NO_REMEDY_PROBE|UNKNOWN>
#                 detail=<token> measured=<ISO>
#
# Printed by `scripts/refusal-remedy.sh` (Phase 3) after it RUNS the remedy a
# typed coord refusal names -- never after reading it. It is the third of the
# three lines the detector-reach fence reads beside a capability negative
# (`.claude/commands/_detector-reach-fence.md`), and it counts only when its
# sha256 is in the box-local emitted ledger the producer wrote
# (`scripts/lib/capability-evidence.sh`); a well-formed line alone confers
# nothing. It is NEVER evidence FOR a negative (review round 9): a typed
# refusal proves coord answered and named a precondition, so a line whose
# (state, detail) shows coord answered CONTRADICTS the negative it matches,
# and every other line has no effect -- capability_negative.py
# `REFUSAL_SETTLING` / `_refusal_answered`.
#
# Registered beside the `probe:` grammar, not as a `probe:` verb, because its
# fields are the refusal's (code, tool) rather than a file/compare reach.
# `code` and `tool` are tokens (no whitespace); `detail` is one token.
# `tool` is the tool the remedy PROBE EXERCISED, or `-` -- never merely the
# refused tool a caller named with `--tool`, because no probe calls that
# tool. It is informational: the classifier derives the answered tool from
# the state/detail, never from this field.
REFUSAL_READ_STATES = (
    "REMEDY_WORKS",
    "REMEDY_PRECONDITION_UNMET",
    "REMEDY_FAILED",
    "NO_REMEDY_PROBE",
    "UNKNOWN",
)
REFUSAL_READ_LINE_FORMAT = (
    "refusal-read: code={code} tool={tool} state={state} detail={detail} "
    "measured={measured}"
)
REFUSAL_READ_LINE_RE = re.compile(
    r"^refusal-read: code=(?P<code>\S+)"
    r" tool=(?P<tool>\S+)"
    r" state=(?P<state>REMEDY_WORKS|REMEDY_PRECONDITION_UNMET|REMEDY_FAILED|NO_REMEDY_PROBE|UNKNOWN)"
    r" detail=(?P<detail>\S+)"
    r" measured=(?P<measured>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))$"
)

# -- The discharge trailer ---------------------------------------------------
#
#   discharge: suite=<repo-relative path> cases=<n|UNKNOWN> declared=<n>
#              applied=<n> red=<n> collapsed=<n|UNKNOWN> measured=<ISO time>
#
# Printed ONCE by a guard/self-test suite, in any language, at the end of its
# own run. It answers the one question a PASS/FAIL tally cannot:
# **was this suite ever shown to be able to fail?**
#
# WHY THIS GRAMMAR AND NOT A SECOND `mutation_selftest`. `mutation_selftest`
# above is a PYTHON FUNCTION -- a detector imports it and drives it in-process.
# `scripts/lint-detector-reach.py`'s population is `scripts/lint-*.py` and
# `scripts/*-selftest.py` (both pathspecs end in `.py`), so the contract it
# enforces reaches ZERO of the .ps1 and .sh suites on
# `scripts/run-guard-tests.sh`'s roster -- and 8 of the 10 occurrences in
# dossier `vacuous-assertion` live in exactly those two languages. A .ps1 suite
# cannot import a Python function, so the declaration has to be something every
# language can EMIT rather than something one language can CALL.
#
# That is the same resolution this package already reached once, for the reach
# line: `REACH_LINE_RE` is the one grammar, `scripts/reach-grep.sh` and
# `reach_grep.py` are two producers, and the conformance test asserts every
# line each producer prints parses under the one RE. The DETECTOR stays single
# (this RE, plus check #53); only the emitters are per-language, and an emitter
# is a printf. Do not add a second RE for a second language.
#
# FIELD GRAMMAR:
#
#   suite       the suite's OWN repo-relative path. It is the anchor a reader
#               pairs on, and a suite would have to print its own roster path
#               to forge it -- the same unforgeability `run-guard-tests.sh`
#               buys with `^== <roster path>$`.
#   cases       assertions the suite actually ran, or UNKNOWN when it does not
#               count them. `cases=0` is a suite that asserted nothing.
#   declared    mutations this suite declared it would drive.
#   applied     of those, how many were VERIFIED to have changed the subject.
#               `applied < declared` means a mutation silently matched nothing,
#               which is a green run proving nothing (finding 952fafad
#               instance 6) rather than a passing case.
#   red         of the applied ones, how many actually reddened the suite.
#               `red < applied` means a property the suite claims to pin is
#               not pinned by anything.
#   collapsed   the shape-1 verdict: case pairs whose REALIZED input and
#               expectation were both identical, i.e. one fixture degraded into
#               a duplicate of its neighbour. UNKNOWN when the suite does not
#               instrument its inputs -- which is NOT zero, and is why the
#               token parses (`verification-and-evidence`
#               `silent-empty-is-unknown`).
#   measured    ISO time.
#
# ⚠️ THE UNKNOWN ARMS PARSE, and they carry the same sentinel warning as
# `TREE_IDENTITY_RE` above: `UNKNOWN` is "I did not look", never a value. A
# consumer comparing two trailers must treat either side unresolved as UNKNOWN
# and never as SAME. `declared`, `applied` and `red` have NO unknown arm on
# purpose -- a suite that cannot say how many mutations it drove has driven
# none, and rendering that as UNKNOWN would let the whole contract be satisfied
# by a shrug.
DISCHARGE_TRAILER_FORMAT = (
    "discharge: suite={suite} cases={cases} declared={declared} "
    "applied={applied} red={red} collapsed={collapsed} measured={measured}"
)
DISCHARGE_TRAILER_RE = re.compile(
    r"^discharge: suite=(?P<suite>\S+)"
    r" cases=(?P<cases>\d+|UNKNOWN)"
    r" declared=(?P<declared>\d+)"
    r" applied=(?P<applied>\d+)"
    r" red=(?P<red>\d+)"
    r" collapsed=(?P<collapsed>\d+|UNKNOWN)"
    r" measured=(?P<measured>\S+)$"
)


def discharge_verdict(line: str) -> tuple[str, str]:
    """Read one discharge trailer and say whether the suite proved it can fail.

    Returns `(verdict, detail)` where verdict is one of:

      DISCHARGED  -- declared >= 1, every declared mutation applied AND
                     reddened, no collapsed pair, and at least one case ran.
      VACUOUS     -- the suite ran but nothing shows it could have failed, or
                     something it claims to pin is not pinned.
      MALFORMED   -- the line does not parse under DISCHARGE_TRAILER_RE.

    There is deliberately no third "probably fine" arm. This is the reference
    implementation both check #53 and `run-guard-tests.sh` are pinned against,
    so that a bash reader and a Python reader cannot disagree about what a
    given trailer means.
    """
    m = DISCHARGE_TRAILER_RE.match(line.strip())
    if not m:
        return "MALFORMED", "does not parse under DISCHARGE_TRAILER_RE"
    declared = int(m.group("declared"))
    applied = int(m.group("applied"))
    red = int(m.group("red"))
    cases = m.group("cases")
    collapsed = m.group("collapsed")
    if declared < 1:
        return "VACUOUS", "declared=0 -- no mutation was driven, so nothing shows this suite can fail"
    if applied < declared:
        return (
            "VACUOUS",
            f"applied={applied} < declared={declared} -- {declared - applied} mutation(s) "
            "changed nothing, so their red (if any) proves nothing",
        )
    if red < applied:
        return (
            "VACUOUS",
            f"red={red} < applied={applied} -- {applied - red} applied mutation(s) left the "
            "suite green, so the property each pins is not pinned",
        )
    if cases != "UNKNOWN" and int(cases) == 0:
        return "VACUOUS", "cases=0 -- the suite asserted nothing"
    if collapsed != "UNKNOWN" and int(collapsed) > 0:
        return (
            "VACUOUS",
            f"collapsed={collapsed} -- that many case pairs realized IDENTICAL input and "
            "expectation, so one fixture degraded into a duplicate of its neighbour",
        )
    return "DISCHARGED", f"declared={declared} applied={applied} red={red} cases={cases} collapsed={collapsed}"

# -- Mutant labels: one label, one mutant ------------------------------------
#
# A mutant's LABEL is its identity. It is the token a run log prints, a PR
# description cites ("M56 reddens") and a reviewer matches a claim against, so
# two mutations sharing one label make every one of those ambiguous.
#
# This is a MEASURED recurrence with a mechanism, not a tidiness rule. Two pull
# requests each number a new mutant max+1 against a base that does not yet
# carry the other's; the two edits touch different lines, so nothing conflicts,
# both land, and the file ships two mutations under one label:
#
#   #1044 -- #1026 and #1041 both claimed M58     (renumbered M61-M63)
#   #1048 --  #992 and #1026 both claimed M56/M57 (renumbered M64/M65)
#
# Both were found by hand: the sweep is written out in #1048's description
# (`grep -noE '"M[0-9]+ ' <suite> | ... | sort | uniq -c`), and the second
# collision was caught only because that PR's follow-up review re-read the
# same file.
#
# TWO READERS, ONE RULE, and the same arrangement as `discharge_verdict` above.
# `mc_label_key` in `scripts/lib/mutation-control.sh` is the bash twin, applied
# at RUNTIME as each mc_expect_red is accepted; this is the Python one, applied
# STATICALLY by check #53 over the source. Neither is redundant: the runtime
# registry sees only the calls that EXECUTE, so two colliding calls in mutually
# exclusive platform arms are invisible to it (the #1044 shape exactly, one arm
# of which sits behind a U+2028 probe), while the static reader sees every arm
# and cannot know which of them run. `mutation-discharge-selftest.sh` section 6g
# drives BOTH keys over one case table and requires them to agree, which is what
# stops the KEY becoming a fork. Read that arm for what it is: the key is
# compared, the scope walk and the literal-label test are this side's alone, and
# the one policy around the key that both sides implement -- an empty label is
# UNKNOWN, never an identity -- is kept in step by comment rather than by
# assertion.

_MUTANT_NUMBER_RE = re.compile(r"\AM[0-9]+\Z")


def mutant_label_key(label: str) -> str:
    """The identity two mutants collide on.

    A leading `M<digits>` token is the identity on its own -- that is the token
    this fleet's logs and PR descriptions cite, and two different descriptions
    sharing one number is exactly the collision #1044 and #1048 repaired. Any
    other label is identified by its whole text. The number parse is EXACT:
    `M12x` is not the number 12, and a loose prefix match would fuse two
    unrelated mutants and send an author renumbering a label nobody took.
    """
    first = label.split(" ", 1)[0]
    return first if _MUTANT_NUMBER_RE.match(first) else label


#: One mc_expect_red / mc_init STATEMENT: the call at the head of its logical
#: line, with the label as a literal double-quoted string when it has one.
#:
#: The anchor is not cosmetic. An earlier draft allowed the token anywhere on
#: the line (`.*?\bmc_...`), which read the library's own `mc_init() {`
#: DEFINITION and a `bad "mc_init did not reset ..."` message as scope openers
#: -- so a collision straddling a sentence that merely mentions the function
#: went unreported, and an author told to renumber could silence the finding by
#: adding prose. Measured over every tracked shell file, the anchor drops six
#: matches and all six are that false positive.
#:
#: `(?![ \t]*\()` excludes a definition; the definitions in
#: `scripts/lib/mutation-control.sh` are the only ones in the tree and they are
#: not calls.
_MC_CALL_RE = re.compile(
    r'^[ \t]*mc_(?P<call>init|expect_red)\b(?![ \t]*\()[ \t]*(?:"(?P<label>[^"]*)")?'
)

#: A heredoc opener. Its BODY is fixture text, not statements: a suite that
#: writes a throwaway suite with `cat > f <<'EOS'` would otherwise have the
#: fixture's mc_expect_red calls reported as collisions in the HOST file.
#: `mutation-discharge-selftest.sh` already writes fixture suites this way, so
#: the shape is one edit from existing.
#: `<<\TAG` is bash's third quoting spelling (the body is not expanded, exactly
#: as `<<'TAG'`), so `bs` makes it an opener and `ShellHeredoc.quoted` true.
#: The backslash is read ONLY outside quotes: inside `<<'\PY'` it is a literal
#: character of the terminator, which a `PY` tag would never meet.
_HEREDOC_RE = re.compile(
    r"""<<-?[ \t]*(?P<q>["'])?(?P<bs>(?(q)|\\?))(?P<tag>[A-Za-z_][A-Za-z0-9_]*)(?(q)(?P=q))""")

#: Spelled as characters rather than as escapes: a backslash in a source
#: literal describing backslash handling is the thing most likely to be
#: mangled by whatever writes this file.
_BSLASH = chr(92)
_ESCAPABLE = "$`" + chr(34) + _BSLASH


def _literal_label(raw: str) -> str | None:
    """The string bash would pass, or `None` when the call decides it at runtime.

    Inside a double-quoted word bash expands an UNESCAPED `$` or backtick, so a
    label holding one is chosen by the caller and is UNKNOWN to a source
    reader: `"$@"` and `"$label"` are wrapper call sites, and two live in this
    tree. A BACKSLASH-escaped one is an ordinary character, and unescaping it
    is what makes this reader see the same string `mc_label_key` is handed at
    runtime -- `scripts/land-evidence-test.sh`'s `M34` label carries a
    backslash-escaped dollar before CORPUS and is a perfectly resolvable
    mutant, which a blanket `$` test dropped. Cited by LABEL rather than by
    line: a mutant's label is its identity and cannot move, while the line
    already had. Cited by LABEL rather than by line: a mutant's label is
    its identity and cannot move, while the line already had.
    """
    out: list[str] = []
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == _BSLASH and i + 1 < len(raw) and raw[i + 1] in _ESCAPABLE:
            out.append(raw[i + 1])
            i += 2
            continue
        if c in "$`":
            return None
        out.append(c)
        i += 1
    return "".join(out)


#: The one exemption, and it exists for exactly one shape: a suite whose
#: SUBJECT is the collision rule must be able to build a colliding pair on
#: purpose. `scripts/mutation-discharge-selftest.sh` section 6 is the shipped
#: example -- without this marker the detector would redden on the fixtures
#: that prove it works, which is the "a stated count in a fixture is still a
#: stated count sitting in the tree" shape this repo has paid for before.
#:
#: It is a HOLE, so it is COUNTED and PRINTED rather than merely honoured: a
#: marker nobody reports is an off switch. Callers surface `exempt` beside
#: `checked`. It is read over the whole LOGICAL line, so a marker on a
#: `\`-continuation exempts too.
MUTANT_LABEL_FIXTURE_MARKER = "mutant-label: fixture"


class MutantLabelScan(NamedTuple):
    """What one source's mc_expect_red labels look like.

    `checked` is the load-bearing field beside `collisions`: zero collisions
    over zero labels is a file this rule did not apply to, not a clean one
    [verification-and-evidence silent-empty-is-unknown]. `exempt` is the
    fixture marker's own count, for the same reason.
    """

    collisions: list[tuple[str, str, int, str, int]]
    checked: int
    exempt: int


class ShellHeredoc(NamedTuple):
    """One heredoc a shell source carries, located in that source.

    `opener` is the whole LOGICAL statement that opened it, so a reader
    deciding what consumes the body sees the command, its arguments and its
    redirections together. Physical lines are joined by bash's rule (see
    `_shell_statements`): a backslash-newline outside `'` / `$'` is removed
    (the lines meet with nothing between them), and a line ending inside an open quote is joined with its newline.
    `body` is the RAW physical lines between the opener and the terminator;
    for an unquoted heredoc the terminator is found after bash's
    backslash-newline removal: `EO`, backslash, newline, `F` ends a body,
    and a `body` line ending in a backslash hides the `EOF` line after it.
    `body_line` is the 1-based line of the body's first line in the source,
    so a finding inside the body can cite the HOST line. `quoted` is True for `<<'TAG'` / `<<"TAG"` / a backslash-quoted tag, the spelling
    under which the shell expands nothing and the body is exactly what the
    consumer reads.
    """

    opener_line: int
    opener: str
    tag: str
    quoted: bool
    body_line: int
    body: str


#: Frames of the opener walk's quote stack. Code context is an empty stack or a
#: top of `$(`, `(`, a backtick, `case` or a `bash -c '` program; `"`, `'` and
#: `$'` are quoted text, `((` is arithmetic.
_DQ, _SQ, _ANSI, _ARITH, _CASE, _SHELL_C = '"', "'", "$'", "((", "case", "sh -c '"
#: `bash -c '` / `sh -lc '`: the single-quoted string is a PROGRAM for another
#: shell, so its heredocs are real (a `wsl ... bash -c '` wrapping a whole body).
_SHELL_C_RE = re.compile(r"(?:^|[\s;&|(`/])(?:ba|da|z|k)?sh(?:\s+-[A-Za-z]+)*\s+-[A-Za-z]*c\s*$")
_WORD_START = " \t;&|(`"
#: What may precede a reserved word in COMMAND position (`case`): a separator,
#: an opening `(` / `$(` / backtick / `{`, or one of these keywords.
_COMMAND_KEYWORD_RE = re.compile(r"(?:^|[\s;&|(`{])(?:then|do|else|elif|if|while|until|!)$")


def _command_position(buf: str, i: int) -> bool:
    """True when the word at `buf[i]` is in command position (a reserved word counts)."""
    j = i
    while j > 0 and buf[j - 1] in " \t":
        j -= 1
    if j == 0:
        return True
    pre = buf[:j]
    if pre.endswith((";", "|", "(", "`", "{", "&&")):
        return True
    return bool(_COMMAND_KEYWORD_RE.search(pre))


class _LineScan(NamedTuple):
    """What `_heredoc_openers` found in one scan, and how the scanned text ENDED.

    `openers` are the heredoc operators the shell would honour. `comment` is
    True when the scan stopped at an unquoted word-start `#`; `comment_line`
    when that `#` was the first non-blank character scanned (a whole-line
    comment). `escaped_eol` is True when the last character was consumed as an
    ESCAPING backslash (an odd trailing run, counted in pairs by the scan) in a
    frame where bash removes backslash-newline: code, `(`, `$(`, `case`, `"`,
    a backtick, `((`, or a single-quoted `bash -c '` program (the inner shell
    joins it). Inside `'` and `$'` a trailing backslash removes nothing, so it
    is False there; the statement still continues because the quote is open,
    which the caller reads off the carried stack.
    """

    openers: list[re.Match[str]]
    comment: bool
    comment_line: bool
    escaped_eol: bool


def _heredoc_openers(buf: str, stack: list[str] | None = None, start: int = 0) -> _LineScan:
    """The `_HEREDOC_RE` matches in one logical line that the SHELL would honour.

    A `<<` inside quotes is data, and so is the second `<` of a `<<<`
    here-string or a shift inside `$(( ))` / `(( ))`. Measured:
    `.claude/hooks/tests/command-trap-warn-test.sh` passes
    `$'... grep x <<<hello\\n...'` as a test argument, and the quote-blind regex
    read `<<hello` there as an opener whose terminator never arrives,
    swallowing the 1300 lines after it.

    Quote context is tracked across `"`, `'`, `$'...'`, and the code frames
    `$( ... )`, a bare `( ... )`, `case ... esac` (recognised only in command
    position, so `f case y` and `for case in` open nothing; a pattern's `)`
    closes no `$(`), backticks, and the program of a SINGLE-quoted `bash -c '...'`,
    which is code (its heredocs are read) and which the outer shell ends at its
    next `'` whatever the program has open -- no `$'` frame opens inside it.
    The program of a DOUBLE-quoted `bash -c "..."` is read as a string, so its
    heredocs are data to this reader. `$$` is one token. Code again even inside
    double quotes is `$( ... )`, which is where `-c "$(cat <<'PY'` puts a real
    opener. A backslash escapes the next character outside single quotes, and an
    unquoted `#` that starts a word ends the line (a comment's apostrophe opens
    nothing).

    `stack` is the caller's quote state, CARRIED across physical lines and
    updated in place: a double-quoted string that spans lines and holds an
    apostrophe (`msg="it's` / `done"; python3 - <<'PY'`) leaves the next line
    in the string, not in a single quote that never closes.

    `start` is where the scan begins: the caller appends each continuation
    line to `buf` and scans only the new text, so a word-start or
    command-position test on that text still sees what precedes it. The result
    also reports how the scanned text ended (`_LineScan`), which is what
    `_walk` decides line continuation from -- one scanner owns quote, comment
    and continuation state, so the three cannot disagree.
    """
    found: list[re.Match[str]] = []
    if stack is None:
        stack = []
    i = start
    n = len(buf)
    escaped_eol = False
    while i < n:
        c = buf[i]
        top = stack[-1] if stack else ""
        if top == _SQ:
            if c == "'":
                stack.pop()
            i += 1
            continue
        in_shell_c = _SHELL_C in stack
        if c == "'" and in_shell_c:
            # The OUTER shell ends a `bash -c '` program at its next `'`, whatever
            # the inner program had open (`'"'"'` splices are the usual shape).
            del stack[len(stack) - 1 - stack[::-1].index(_SHELL_C):]
            i += 1
            continue
        if c == _BSLASH:
            if i == n - 1:
                # The line's LAST character, escaping the newline. Bash removes
                # that backslash-newline everywhere this branch is reached
                # except inside `$'...'`, whose frame check comes below.
                escaped_eol = top != _ANSI
            # Inside a `bash -c '` program the outer shell reads no escape: a `\'`
            # still ends the program, so only the backslash is stepped over.
            i += 1 if in_shell_c and buf.startswith("'", i + 1) else 2
            continue
        if top == _ANSI:
            if c == "'":
                stack.pop()
            i += 1
            continue
        if buf.startswith("$$", i):
            i += 2
            continue
        if top == _DQ:
            if c == '"':
                stack.pop()
                i += 1
            elif buf.startswith("$((", i):
                stack += [_ARITH, _ARITH]
                i += 3
            elif buf.startswith("$(", i):
                stack.append("$(")
                i += 2
            elif c == "`":
                stack.append("`")
                i += 1
            else:
                i += 1
            continue
        if top == _ARITH:
            if c == "(":
                stack.append(_ARITH)
            elif c == ")":
                stack.pop()
            i += 1
            continue
        # Code context.
        if c == "#" and (i == 0 or buf[i - 1] in " \t;&|()"):
            # A comment: the rest of the line is prose, and it ends the
            # statement even when the line ends in a backslash.
            return _LineScan(found, True, not buf[start:i].strip(), False)
        if buf.startswith("$'", i) and not in_shell_c:
            stack.append(_ANSI)
            i += 2
        elif c == "'":
            stack.append(_SHELL_C if _SHELL_C_RE.search(buf, 0, i) else _SQ)
            i += 1
        elif c == '"':
            stack.append(_DQ)
            i += 1
        elif c == "`":
            if top == "`":
                stack.pop()
            else:
                stack.append("`")
            i += 1
        elif buf.startswith("$((", i) or (buf.startswith("((", i) and (i == 0 or buf[i - 1] != "$")):
            stack += [_ARITH, _ARITH]
            i += 3 if c == "$" else 2
        elif buf.startswith("$(", i):
            stack.append("$(")
            i += 2
        elif buf.startswith("case", i) and (i + 4 == n or buf[i + 4] in " \t") \
                and _command_position(buf, i):
            stack.append(_CASE)  # a pattern's `)` closes no `$(`
            i += 4
        elif buf.startswith("esac", i) and (i == 0 or buf[i - 1] in _WORD_START) \
                and (i + 4 == n or buf[i + 4] in " \t;&|)`") and _CASE in stack:
            del stack[len(stack) - 1 - stack[::-1].index(_CASE):]
            i += 4
        elif c == "(":
            stack.append("(")
            i += 1
        elif c == ")":
            if top in ("$(", "("):
                stack.pop()
            i += 1
        elif buf.startswith("<<<", i):
            i += 3
        elif buf.startswith("<<", i):
            m = _HEREDOC_RE.match(buf, i)
            if m:
                found.append(m)
                i = m.end()
            else:
                i += 2
        else:
            i += 1
    return _LineScan(found, False, False, escaped_eol)


def _odd_trailing_backslashes(line: str) -> bool:
    """Does `line` end in an ODD run of backslashes (the last one escaping the newline)?"""
    return (len(line) - len(line.rstrip(_BSLASH))) % 2 == 1


class ShellWalk(NamedTuple):
    """One shell source's statements, and whether the quote-aware walk was trusted.

    `fallback` is None when the quote-aware walk ended the file with an empty
    quote stack. Otherwise it names the frames left open, and `statements` come
    from the QUOTE-BLIND walk (every `<<TAG` outside a comment is an opener):
    one mis-parsed quote must not cost the rest of the file, so a file this
    walk cannot close is read exactly as it was read before the walk existed.
    """

    statements: list[tuple[int, str, list[ShellHeredoc]]]
    fallback: str | None


def _read_statement(lines: list[str], i: int, quotes: list[str]) -> tuple[int, str | None, list[re.Match[str]]]:
    """Read the quote-aware statement starting at physical line `i`.

    Returns `(next line index, statement text or None, heredoc openers)`;
    None is a whole-line comment, which is no statement. `quotes` is the
    walk's quote stack, carried across lines and updated in place.

    The statement continues by BASH's rule, decided from the scanner's
    end-of-line state (plan 2026-11-28-shell-walk-line-continuation-matches-bash):
      * an escaping backslash (odd run) ending the line in a frame where bash
        removes backslash-newline joins the next line with NOTHING between
        them -- `mc_expect\\` then `_red` is `mc_expect_red`, `<\\` then `<EOF`
        is a heredoc, and `a\\` then `#x` is the word `a#x`, not a comment;
      * an open `'`, `"` or `$'` at end of line carries the statement on,
        backslash (if any) kept, joined with the newline;
      * a comment -- whole-line or mid-line -- ends the statement, even when
        the line ends in a backslash.

    A backslash join can make a token out of text on both sides of it, so the
    scan of the SEGMENT that grew (the text since the statement start or since
    the last open-quote join) is redone from that segment's start, with the
    quote stack it began with. An open-quote join keeps the newline, which
    bash keeps too, so the next segment is scanned from where it begins.
    """
    n = len(lines)
    buf = lines[i]
    seg_start = 0
    seg_stack = list(quotes)
    prior: list[re.Match[str]] = []  # openers of the closed segments
    scan = _heredoc_openers(buf, quotes)
    while True:
        if scan.comment_line and seg_start == 0:
            # A whole-line COMMENT, in any code frame (empty stack, `(`, `$(`,
            # `case`, a `bash -c '` program): no statement. The scan stopped at
            # the `#`, so a comment quoting a heredoc opener opens nothing.
            # scripts/verify-page-verdict-helper-test.sh carries the comment line
            #   # text between `cat > "$HELPER" <<'HELPER_EOF'` and `HELPER_EOF` from the script
            # and reading it as an opener swallowed the rest of that file and hid
            # all 7 of its labels.
            return i + 1, None, []
        if scan.comment or i + 1 >= n:
            break
        if scan.escaped_eol:
            i += 1
            buf = buf[:-1] + lines[i]
            quotes[:] = seg_stack
            scan = _heredoc_openers(buf, quotes, seg_start)
        elif quotes and quotes[-1] in (_SQ, _DQ, _ANSI):
            i += 1
            prior += scan.openers
            buf += "\n"
            seg_start = len(buf)
            seg_stack = list(quotes)
            buf += lines[i]
            scan = _heredoc_openers(buf, quotes, seg_start)
        else:
            break
    return i + 1, buf, prior + scan.openers


def _read_blind_statement(lines: list[str], i: int) -> tuple[int, str | None, list[re.Match[str]]]:
    """The quote-blind fallback's statement at physical line `i` (see `_read_statement`).

    With no quote state it cannot tell a `#` inside a string from a comment:
    it joins on an odd trailing run (with nothing between, as bash does)
    unless the physical line is a whole-line comment, and a statement that
    begins with one is no statement.
    """
    n = len(lines)
    buf = lines[i]
    while _odd_trailing_backslashes(lines[i]) and not lines[i].lstrip().startswith("#") and i + 1 < n:
        i += 1
        buf = buf[:-1] + lines[i]
    if buf.lstrip().startswith("#"):
        return i + 1, None, []
    # The quote-blind walk still skips a `<<<` here-string: finditer would
    # otherwise match it at its second `<`.
    return i + 1, buf, [m for m in _HEREDOC_RE.finditer(buf) if buf[m.start() - 1:m.start()] != "<"]


def _find_terminator(lines: list[str], i: int, tag: str, quoted: bool,
                     in_shell_c: bool) -> tuple[int, int, str | None]:
    """Find the end of a heredoc body that starts at physical line `i`.

    Returns `(body_end, next_line, glued)`: the body is `lines[i:body_end]`,
    the walk resumes at `next_line`, and `glued` is the text after the tag
    when a terminator inside a `bash -c '` program carries the closing quote
    (`EOF'`). An unterminated body runs to the end of the source.

    An UNQUOTED body has backslash-newline removed before bash tests for the
    terminator: a `body` line ending in a backslash followed by an `EOF` line
    is the body line `body EOF`, while `EO`, backslash, newline, `F` IS the
    terminator. Measured on bash 5.2.37; a quoted body removes nothing.
    """
    n = len(lines)
    while i < n:
        if in_shell_c and lines[i].lstrip().startswith(tag + "'"):
            return i, i + 1, lines[i].lstrip()[len(tag):]
        last = i
        logical = lines[i]
        while not quoted and _odd_trailing_backslashes(logical) and last + 1 < n:
            last += 1
            logical = logical[:-1] + lines[last]
        if logical.strip() == tag:
            return i, last + 1, None
        i = last + 1
    return n, n + 1, None


def _walk(source: str, quote_aware: bool) -> tuple[list[tuple[int, str, list[ShellHeredoc]]], list[str]]:
    lines = source.split("\n")
    n = len(lines)
    i = 0
    quotes: list[str] = []  # the opener walk's quote state, carried across lines
    out: list[tuple[int, str, list[ShellHeredoc]]] = []
    while i < n:
        start = i
        i, buf, openers = _read_statement(lines, i, quotes) if quote_aware else _read_blind_statement(lines, i)
        if buf is None:
            continue
        docs: list[ShellHeredoc] = []
        for m in openers:
            tag = m.group("tag")
            quoted = bool(m.group("q") or m.group("bs"))
            body_end, nxt, glued = _find_terminator(lines, i, tag, quoted, quote_aware and _SHELL_C in quotes)
            docs.append(ShellHeredoc(start + 1, buf, tag, quoted, i + 1, "\n".join(lines[i:body_end])))
            i = nxt  # past the terminator (or past the end, which ends the walk)
            if glued is not None:
                _heredoc_openers(glued, quotes)  # the `'` ends the program; read the rest for state
        out.append((start + 1, buf, docs))
    return out, quotes


def shell_walk(source: str) -> ShellWalk:
    """The quote-aware walk, or the quote-blind one when that walk cannot close the file."""
    statements, stack = _walk(source, quote_aware=True)
    if not stack:
        return ShellWalk(statements, None)
    blind, _ = _walk(source, quote_aware=False)
    return ShellWalk(blind, "quote walk ended the file with %s open" % "/".join(stack))


def _shell_statements(source: str):
    r"""Yield `(lineno, text, heredocs)` per shell statement.

    The one walk `_logical_lines` and `shell_heredocs` share (through
    `shell_walk`, with its quote-blind fallback), so the two readers cannot
    disagree about where a heredoc body starts and ends. Three things a naive
    per-physical-line walk gets wrong, each measured rather than imagined: a
    `\`-continued call carries its label on line 1 and may carry the fixture
    marker on line 2; a comment is not a statement; and a heredoc BODY is data,
    not code. The terminator test is `strip() == tag`, which is how every
    heredoc in this tree is written and errs toward skipping too much -- a
    missed collision, never an invented one. `heredocs` is the list of
    `ShellHeredoc` the statement opened, in opener order.

    WHERE A STATEMENT ENDS is bash's rule, decided per physical line from the
    opener scanner's end-of-line state (plan
    2026-11-28-shell-walk-line-continuation-matches-bash). The statement
    continues when the line ends in an ESCAPING backslash (an odd run) in code,
    `(`, `$(`, `case`, `"`, a backtick, `((` or a `bash -c '` program (the
    backslash-newline is removed, so the lines meet with nothing between
    them, exactly as bash reads them), or when the line ends inside an
    open `'`, `"` or `$'` (joined with the newline, any backslash kept). It
    ends at a comment outside any open quote -- whole-line or mid-line, even
    one ending in a backslash -- and a whole-line comment in any code frame is
    no statement at all. The quote-blind fallback joins on an odd trailing run
    unless the line is a whole-line comment. Inside an UNQUOTED heredoc body a
    line ending in an odd run is joined to the next before the terminator test,
    as bash removes that backslash-newline; a quoted body removes nothing.
    scripts/detector-reach-continuation-oracle.py re-derives every pinned case
    from bash.
    """
    yield from shell_walk(source).statements


def _logical_lines(source: str):
    """Yield `(lineno, text)` per shell statement (heredoc bodies skipped)."""
    for lineno, text, _docs in _shell_statements(source):
        yield lineno, text


def shell_heredocs(source: str) -> list[ShellHeredoc]:
    """Every heredoc a shell source opens outside a comment, in source order."""
    return [d for _ln, _text, docs in _shell_statements(source) for d in docs]


def scan_mutant_labels(source: str) -> MutantLabelScan:
    """Walk one suite's source and find mc_expect_red calls sharing an identity.

    A collision row is `(key, first_label, first_line, second_label, second_line)`.

    THE SCOPE IS PER-`mc_init`, mirroring the runtime registry the bash twin
    resets there. A suite that drives several synthetic sub-suites -- each its
    own `mc_init` -- may legitimately reuse a label between them, and
    `mutation-discharge-selftest.sh` is a shipped example.

    This reader is deliberately STRICTER than the runtime one in a way worth
    naming: it cannot tell that two calls sit in mutually exclusive branches,
    so it reports a collision the runtime registry would never see. That is the
    intended direction -- two mutants under one label are ambiguous in a log
    whichever of them ran -- and it is what gives this reader the M58 case that
    the runtime one cannot reach on a box where that arm does not run.

    WHAT IT DOES NOT COVER, said plainly so a green is not over-read: a suite
    that calls mc_expect_red through a wrapper passing `"$@"` has labels this
    reader cannot resolve, and they are counted in neither `checked` nor
    `collisions`. Two such suites ship today. The runtime registry sees those
    labels; this reader does not.
    """
    scope = 0
    checked = 0
    exempt = 0
    seen: dict[tuple[int, str], tuple[str, int]] = {}
    collisions: list[tuple[str, str, int, str, int]] = []
    for lineno, text in _logical_lines(source):
        m = _MC_CALL_RE.match(text)
        if not m:
            continue
        if m.group("call") == "init":
            scope += 1
            continue
        label = m.group("label")
        # UNKNOWN arms, in the order they are cheapest to decide. None of them
        # is a clean row: an unreadable label is not a label.
        if label is None or not label.strip():
            continue
        label = _literal_label(label)
        if label is None:
            continue
        if MUTANT_LABEL_FIXTURE_MARKER in text:
            exempt += 1
            continue
        checked += 1
        key = (scope, mutant_label_key(label))
        if key in seen:
            first_label, first_line = seen[key]
            collisions.append((key[1], first_label, first_line, label, lineno))
            continue
        seen[key] = (label, lineno)
    return MutantLabelScan(collisions, checked, exempt)


def mutant_label_collisions(source: str) -> list[tuple[str, str, int, str, int]]:
    """`scan_mutant_labels(source).collisions`, for readers that want only those."""
    return scan_mutant_labels(source).collisions


# -- Check identity: the slug id space and the frozen legacy ordinals --------
#
# Plan 2026-09-24-check-ids-are-hand-allocated-integers-so-the-collision-class-
# survives-its-guard, Phase 1. Coord finding 5fde7270-705f-4fe2-9896-e3637b2471cb
# (topic conflict-backlog).
#
# THE DEFECT. Check ids were hand-allocated INTEGERS: a branch adding a check
# read "the next number" off the `main` it forked from and wrote it into every
# surface that names the check. Two branches forking from one `main` pick the
# SAME integer, and git merges them cleanly because the surfaces they touch sit
# lines apart. The plan records three collisions on one pull request, ccfg#909
# (the first two are coord finding 5fde7270-705f-4fe2-9896-e3637b2471cb; the
# third is the plan's 2026-09-30 vet measurement). The allocation guard in
# lint-command-frontmatter.py makes such a collision LOUD; it cannot make one
# impossible while the id is a counter.
#
# THE DESIGN. A check's identity is a SLUG derived from something git already
# refuses to merge twice:
#   * an own-script check -> its script STEM minus `lint-`
#     (`lint-skill-script-render.py` -> `skill-script-render`); two branches
#     adding two checks add two files, and one name twice is an add/add
#     conflict;
#   * a check inside lint-command-frontmatter.py -> the name of the function
#     that implements it, kebab-cased (`selftest_runner_localhost` ->
#     `runner-localhost`). Two same-named `def`s added at different positions
#     DO merge cleanly (Python silently rebinds the name), so what holds this
#     half is the allocation guard's duplicate member / key arm, not git;
#   * a sub-arm, or a shared script hosting several checks -> that name plus a
#     discriminating suffix (`claude-md-boundary-uncited-imperatives`).
#
# THE SPELLING, one grammar for every surface -- the catalogue, a step name, a
# step comment, a `# Check` home marker, the roster, a table member, a
# `scope_banner` argument, a `CHECK_ID` constant:
#
#   #<id>   where <id> is a LEGACY ORDINAL  -- digits plus at most one
#                                              lowercase suffix: `64`, `15b`
#                        or a SLUG          -- lowercase kebab-case that opens
#                                              with a LETTER: `skill-script-render`
#
# The two alternatives are disjoint by their FIRST character (a digit or a
# letter), so no token is ever both, and every `#`-anchored reader that already
# found `#64` extends to `#skill-script-render` without guessing. Only integer
# endpoints form a RANGE (`#1-#3`); a slug never does.
LEGACY_ORDINAL_PATTERN = r"\d+[a-z]?"
CHECK_SLUG_PATTERN = r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*"
#: Either spelling, un-anchored and un-bounded -- a caller that embeds it
#: supplies its own boundary, because what may follow an id differs by surface.
CHECK_ID_PATTERN = rf"(?:{LEGACY_ORDINAL_PATTERN}|{CHECK_SLUG_PATTERN})"
LEGACY_ORDINAL_RE = re.compile(rf"\A{LEGACY_ORDINAL_PATTERN}\Z")
CHECK_SLUG_RE = re.compile(rf"\A{CHECK_SLUG_PATTERN}\Z")

#: slug -> the integer the check carried before slugs existed.
#:
#: THE PERMANENT ORDINAL <-> SLUG RESOLVER. Every `#64` already written into a
#: coord finding, a plan, a commit message or a bundled command body resolves
#: through this map forever, so a row is FROZEN once written: neither its slug
#: nor its ordinal ever changes, because a rename or a re-point is
#: indistinguishable from handing a historical `#73` to a different check.
#:
#: APPEND-TOLERANT FOR NOW, SHRINK-ONLY LATER. The plan lands in phases with
#: enforcement LAST, so integer checks still landing on main must never make
#: this map's own PRs unlandable. Until the enforcement phase:
#:   * check #47 rule (E) (scripts/lint-detector-reach.py) compares this map
#:     against the same map at the base ref and refuses removing, renaming or
#:     re-pointing a BASE row; it accepts a NEW row only for an ordinal the
#:     tree's workflow catalogue (or a step there) carries, so a row can never
#:     invent an id nothing allocates;
#:   * an integer the catalogue carries with no row here is NOT refused yet --
#:     it simply has no slug, and `canonical_check_id` reads it as itself.
#: The enforcement phase flips both: every ordinal main carries then gets a
#: row, a new integer id is refused everywhere, and the map only ever loses a
#: row again (when a check is retired and nothing cites its ordinal). New
#: checks from then on get NO ordinal -- with no row ever written, there is no
#: counter left for two branches to race on.
#:
#: WHAT IS GUARANTEED, stated exactly. This is a BOOKKEEPING control against
#: ACCIDENTAL drift by well-meaning branches, not a defence against a
#: deliberate in-process monkeypatch -- the linter executes the tree it checks,
#: so an author who rewrites the linter can always defeat it.
#:   * The map every reader FOLDS through is the literal below, parsed out of
#:     this file's source on disk by `legacy_check_ordinals_literal` -- the
#:     allocation guard and the id readers through
#:     `legacy_check_ordinals_on_disk`, check #47 at base and now -- never the
#:     runtime `LEGACY_CHECK_ORDINALS` object. What
#:     `legacy_check_ordinals_on_disk` returns is a read-only
#:     `MappingProxyType` built fresh on every call, so no caller can mutate
#:     what the next caller reads.
#:   * #47 refuses any change to a base row of that literal.
#:   * #47 also flags, as a TRIPWIRE over this file and every tracked
#:     scripts/**/*.py, the named shapes that would make the runtime disagree
#:     with the literal: a write after the literal; a subscript / augmented /
#:     mutating-method / `del` write to `LEGACY_CHECK_ORDINALS` or to
#:     `legacy_check_ordinals_on_disk()`'s result; a rebinding of the map in a
#:     file that imports it (`as` aliases resolved); a rebinding, attribute
#:     store or `setattr` of `LEGACY_CHECK_ORDINALS`,
#:     `legacy_check_ordinals_on_disk`, `legacy_check_ordinals_literal` or
#:     `_legacy_rows_on_disk`; and a `.cache_clear()` of the reader.
#:   * RESIDUE, named rather than chased: arbitrary local aliasing and any
#:     other deliberate monkeypatch of the linter's own code.
#:
#: WHY FROZEN RATHER THAN RENDERED from declaration order: an ordinal derived
#: from position renumbers every check after an insertion or a retirement, and
#: every `#64` already cited then points at a DIFFERENT check. Frozen, a
#: historical `#64` resolves forever -- which is also why RETIRED checks keep
#: their row here (#11): a retired id is still a legacy alias somebody's prose
#: cites.
#:
#: Written complete for every id the workflow catalogue allocated when Phase 1
#: landed (#1-#81, ranges and suffixed ids expanded as
#: `catalogue_allocation_sites` expands them, so #15b, #15c and the #12/#13 pair
#: are rows) PLUS the three ids documented by a workflow step alone (#16, #21,
#: #72), then appended for integer ids main allocated afterwards. Until the
#: enforcement phase nothing refuses a catalogue integer with no row, so
#: completeness at any later moment is measured, not assumed. #68 is absent
#: because no check ever carried it.
#:
#: THE SLUG of a check is the thing git already refuses to merge twice: an
#: own-script check's script STEM minus `lint-`; a check inside
#: lint-command-frontmatter.py the name of its home function, kebab-cased and
#: without the `selftest_` prefix; a shared script hosting two checks, its stem
#: plus the implementing function's name (#12/#13).
LEGACY_CHECK_ORDINALS: dict[str, str] = {
    # lint-command-frontmatter.py, `lint_file()`: the three frontmatter arms.
    "frontmatter-yaml": "1",
    "frontmatter-terminated": "2",
    "frontmatter-description": "3",
    # lint-command-frontmatter.py, dispatched from `main()`.
    "operator-paths": "4",
    "argv-credentials": "5",
    "worktree-safety": "6",
    "skill-frontmatter-schema": "7",
    "user-profile-paths": "8",
    "msys-paths": "9",
    "ascii-only": "10",
    # RETIRED 2026-08-09 (PR #249); kept so a historical `#11` still resolves.
    "coord-cache-exclusion": "11",
    # scripts/lint-claude-md-boundary.py hosts two checks, so each carries the
    # stem plus the name of the function that implements it.
    "claude-md-boundary-uncited-imperatives": "12",
    "claude-md-boundary-floating-clause-ids": "13",
    "runner-localhost": "14",
    "gate-spec-propagation": "15",
    "gate-spec-bundle": "15b",
    "command-bundle-bytes": "15c",
    # scripts/lint-doc-paths.py, documented by a workflow step alone.
    "doc-paths": "16",
    "self-test-roster": "17",
    "harness-positionals": "18",
    "loop-spec-propagation": "19",
    "absence-default": "20",
    # scripts/lint-gate-route-tier.py, documented by a workflow step alone.
    "gate-route-tier": "21",
    "hook-inventory": "22",
    "jq-null-iteration": "23",
    "dangling-spec-citations": "24",
    "latency-roster": "25",
    "skill-self-paths": "26",
    "supervisor-curl": "27",
    "plan-corpus-propagation": "28",
    "credential-doors": "29",
    "git-scope": "30",
    "registration-warnings-honesty": "31",
    "coord-door-parity": "32",
    "skill-bundle-drift": "33",
    "plan-status": "34",
    "shared-door-classifier": "35",
    "shell-fences": "36",
    "step-citation-parity": "37",
    "workflow-catalogue": "38",
    "workflow-check-home": "39",
    "workflow-exhibit": "40",
    "probe-first": "41",
    "console-encoding": "42",
    "gate-predicate-kind-parity": "43",
    "door-liveness-binding": "44",
    "born-cleared-qualified": "45",
    "guard-roster-cost-figures": "46",
    "detector-reach": "47",
    "envelope-reads": "48",
    "pr-review-gate": "49",
    "unregistered-seams": "50",
    "agent-report-tree-identity": "51",
    "pinned-read": "52",
    "mutation-discharge": "53",
    "cargo-verification-form": "54",
    "doc-citations": "55",
    "workflow-cron-citation": "56",
    "oscillating-cause-substitution": "57",
    "reachability-axes": "58",
    "coord-mcp-shim-cascade-parity": "59",
    "capability-floor-stamp": "60",
    "plan-stamp-vs-coord": "61",
    "commit-message-congruence": "62",
    "heartbeat-add-ttl": "63",
    "skill-script-render": "64",
    "role-command-roster": "65",
    "status-writer-roster": "66",
    "gate-predicate-table-row-parity": "67",
    "storage-state-replay-floor": "69",
    "jwt-cascade-parity": "70",
    "command-portability": "71",
    # scripts/lint-command-door-spelling.py, documented by a workflow step alone.
    "command-door-spelling": "72",
    "unconditional-verdict": "73",
    "pr-arming-gate": "74",
    "plan-arming": "75",
    "total-read-is-differenced": "76",
    "restricted-actions": "77",
    "hook-pcre": "78",
    # lint-command-frontmatter.py, `selftest_plan_stamp_pushes`.
    "plan-stamp-pushes": "79",
    "session-finish-bind-step": "80",
    "check-id-claims": "81",
    # Allocated on main after Phase 1 landed (ccfg#1718), added while the map
    # is still append-tolerant. #82 was allocated on main by 3f85d21cd and
    # renumbered to #89 by 7762610b7, so no check holds it now; #86 and #88
    # are allocated by no check on main.
    "brief-version": "83",
    "recon-tenant-pin": "84",
    "next-move-freeze": "85",
    "coord-refusal-remedies": "87",
    "coord-transport-declaration": "89",
    # lint-command-frontmatter.py, `selftest_plan_row_currency` (ccfg#2101).
    "plan-row-currency": "90",
    "hook-spawn-patterns": "91",
    "pwsh-provisioned": "93",
}


LEGACY_MAP_NAME = "LEGACY_CHECK_ORDINALS"


class LegacyMapLiteral(NamedTuple):
    """`LEGACY_CHECK_ORDINALS` as the SOURCE spells it: the FIRST module-level
    binding, which must be a dict literal of string pairs. `present` False =
    the name is not bound at module level at all."""

    present: bool
    rows: tuple[tuple[str, str], ...]
    duplicate_slugs: tuple[str, ...]


def legacy_check_ordinals_literal(text: str) -> LegacyMapLiteral | None:
    """Parse the legacy map LITERAL out of one revision of this file's source.

    The one parser both enforcement points share -- the allocation guard reads
    this tree's copy through it, check #47 reads this tree's and the base's --
    so what is compared at base and what is enforced now are the same bytes.
    None when the text does not parse or the first binding is not a dict
    literal of string pairs: UNREADABLE, never an empty map. The FIRST binding,
    because any later one is a write #47 refuses; reading the last would let
    that write decide what is enforced. The AST keeps a duplicate key that the
    built dict would already have dropped.
    """
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    value: ast.AST | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == LEGACY_MAP_NAME for t in node.targets
        ):
            value = node.value
            break
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == LEGACY_MAP_NAME
            and node.value is not None
        ):
            value = node.value
            break
    if value is None:
        return LegacyMapLiteral(False, (), ())
    if not isinstance(value, ast.Dict):
        return None
    rows: list[tuple[str, str]] = []
    for k, v in zip(value.keys, value.values):
        if not (
            isinstance(k, ast.Constant) and isinstance(k.value, str)
            and isinstance(v, ast.Constant) and isinstance(v.value, str)
        ):
            return None
        rows.append((k.value, v.value))
    slugs = [slug for slug, _ordinal in rows]
    duplicates = tuple(sorted({slug for slug in slugs if slugs.count(slug) > 1}))
    return LegacyMapLiteral(True, tuple(rows), duplicates)


@functools.lru_cache(maxsize=1)
def _legacy_rows_on_disk() -> tuple[tuple[str, str], ...] | None:
    """This file's literal rows, parsed from disk once per process. A TUPLE of
    pairs: the cache holds nothing a caller can mutate."""
    try:
        text = Path(__file__).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    parsed = legacy_check_ordinals_literal(text)
    if parsed is None or not parsed.present:
        return None
    return parsed.rows


def legacy_check_ordinals_on_disk() -> Mapping[str, str] | None:
    """The map the allocation guard ENFORCES: this file's literal, read from
    disk -- not `LEGACY_CHECK_ORDINALS`, which any importer can rebind or
    mutate. A read-only `MappingProxyType` built fresh on every call, so
    `legacy_check_ordinals_on_disk()["x"] = "991"` raises instead of editing
    what the next caller reads. None when the file cannot be read or the
    literal cannot be parsed (or is absent): the caller reports UNREADABLE."""
    rows = _legacy_rows_on_disk()
    return None if rows is None else MappingProxyType(dict(rows))


def legacy_ordinal_map_problems(mapping: Mapping[str, str]) -> list[str]:
    """What is wrong with a slug -> legacy-ordinal map, as sentences.

    Pure and tree-local: every slug must be a slug, every ordinal an ordinal,
    and no ordinal may be claimed by two slugs (one integer denoting two checks
    is the collision this map exists to end). A duplicate KEY cannot be seen
    here -- the built dict has already dropped it -- so check #47 reads the map
    through the AST for that half.
    """
    problems: list[str] = []
    by_ordinal: dict[str, list[str]] = {}
    for slug, ordinal in mapping.items():
        if not isinstance(slug, str) or not CHECK_SLUG_RE.match(slug):
            problems.append(f"{slug!r} is not a check slug (lowercase kebab-case opening with a letter)")
        if not isinstance(ordinal, str) or not LEGACY_ORDINAL_RE.match(ordinal):
            problems.append(f"{slug!r} maps to {ordinal!r}, which is not a legacy ordinal (digits plus at most one lowercase letter)")
            continue
        by_ordinal.setdefault(ordinal, []).append(slug)
    for ordinal, slugs in by_ordinal.items():
        if len(slugs) > 1:
            problems.append(f"ordinal #{ordinal} is claimed by {len(slugs)} slugs ({', '.join(sorted(slugs))}) -- one integer, one check")
    return problems


def resolve_check_id(token: str, mapping: Mapping[str, str] | None = None) -> str | None:
    """The SLUG a check id names, from either spelling, or None.

    Accepts `skill-script-render`, `#skill-script-render`, `64` or `#64`. A
    legacy ordinal resolves through `mapping` (default: the literal on disk);
    a well-formed slug resolves to itself whether or not it has an ordinal,
    because a new check has none. An integer with no row and any malformed
    token resolve to None: an unresolved id is UNKNOWN, never a guess at the
    nearest one.
    """
    table = (legacy_check_ordinals_on_disk() or {}) if mapping is None else mapping
    bare = str(token).strip().lstrip("#")
    if CHECK_SLUG_RE.match(bare):
        return bare
    if LEGACY_ORDINAL_RE.match(bare):
        for slug, ordinal in table.items():
            if ordinal == bare:
                return slug
    return None


def render_check_id(token: str, mapping: Mapping[str, str] | None = None) -> str:
    """A check id for a human: `#64 skill-script-render` for a legacy check,
    `#<slug>` for a check with no ordinal, and the token as given (with its
    `#`) when it resolves to nothing -- rendered, never dropped, so an
    unresolvable id stays visible in the output that names it."""
    table = (legacy_check_ordinals_on_disk() or {}) if mapping is None else mapping
    slug = resolve_check_id(token, table)
    if slug is None:
        return "#" + str(token).strip().lstrip("#")
    ordinal = table.get(slug)
    return f"#{ordinal} {slug}" if ordinal is not None else f"#{slug}"


def canonical_check_id(check_id: str, mapping: Mapping[str, str] | None = None) -> str:
    """One KEY per check while both spellings are legal: a slug that has a
    legacy ordinal reads as that ordinal, and every other id -- an ordinal, a
    slug with no row, an integer with no row -- reads as itself.

    Keyed on the ORDINAL, not the slug, for as long as the tree's tables,
    markers and step names are still spelled in integers: every finding a
    reader prints about a legacy check is then worded exactly as before, while
    `#skill-script-render` written anywhere is recognised as the SAME check as
    `#64` rather than as a second, undefined one. A leading `#` is dropped.
    `mapping` defaults to the literal on disk; unreadable folds nothing (the
    allocation guard reports that UNREADABLE itself).
    """
    table = (legacy_check_ordinals_on_disk() or {}) if mapping is None else mapping
    bare = str(check_id).strip().lstrip("#")
    return table.get(bare, bare)


def display_check_id(check_id: int | str, mapping: Mapping[str, str] | None = None) -> str:
    """The id a check PRINTS in its own output: its legacy ordinal whenever it
    has one, its slug otherwise -- `"skill-script-render"` -> `"64"`,
    `"public-repo-runner-exposure"` -> itself, `64` -> `"64"`.

    The machine key may be a slug (a `CHECK_ID` constant, a table member, a
    `scope_banner` argument); what a human or a CI grep already reads is the
    number every historical finding, plan and bundled body cites. Folding at
    the point of printing is what lets a slug re-key change no output line.
    """
    return canonical_check_id(str(check_id), mapping)


# -- The detector self-test contract (Phase 3) -------------------------------

_Fixture = TypeVar("_Fixture")


def scope_banner(check_id: int | str, reads: Sequence[str], universe: Sequence[str]) -> str:
    """The ONE scope line a compliant detector prints, generated from `reads`.

    `universe` is the full key set the comparator's input CAN carry (for an
    `on:` block, every documented filter key and event name); what it holds and
    `reads` does not is printed as NOT read, so a green run says what it did not
    look at. A key in `reads` that the universe does not name is a declaration
    error and is refused here rather than printed -- a banner that claims to
    read an input the universe cannot supply is the prose-drift this function
    exists to make impossible.
    """
    reads_t = tuple(reads)
    universe_t = tuple(universe)
    if not reads_t:
        raise ValueError("scope_banner: READS is empty -- a detector that reads nothing has no reach to declare")
    unknown = [k for k in reads_t if k not in universe_t]
    if unknown:
        raise ValueError(
            f"scope_banner: READS names {unknown} which the declared UNIVERSE does not carry"
        )
    not_read = [k for k in universe_t if k not in reads_t]
    cid = str(check_id).lstrip("#")
    line = f"Check #{cid} reads: {', '.join(reads_t)}."
    if not_read:
        line += f" Does NOT read: {', '.join(not_read)} (of the declared universe)."
    else:
        line += " Does NOT read: nothing -- every key of the declared universe is read."
    return line + " Prose that names any other input is a lint failure."


def mutation_selftest(
    reads: Sequence[str],
    base_fixture: _Fixture,
    mutate: Callable[[_Fixture, str], _Fixture | None],
    verdict: Callable[[_Fixture], bool],
) -> tuple[list[str], int]:
    """For EACH declared input, one mutation that must turn the verdict red.

    `verdict(fixture)` returns True when the detector would pass the fixture
    (green) and False when it would report it (red). `verdict(base_fixture)`
    must be green; for every key in `reads`, `mutate(base_fixture, key)` must
    yield a fixture on which `verdict` is red. A key whose mutation is None,
    or whose mutated fixture still passes, is a FAILURE: that input is declared
    but nothing proves the comparator reaches it, which is exactly the
    "compares the whole mapping" claim #593 shipped over a `branches`-only
    comparator. Returns `(failures, keys_exercised)` -- the count is part of
    the result so a caller prints how many of its declared keys were actually
    driven, never just "OK".

    A `verdict` that RAISES is a failure too, attributed to the key whose
    fixture it raised on (or to the base fixture), never a traceback out of the
    self-test: a crash names no input, and a comparator that crashes on a
    fixture it should have reported is not proven to reach that input -- the
    scan it guards would crash on the same tree instead of reporting it.
    """
    failures: list[str] = []
    try:
        base_green = verdict(base_fixture)
    except Exception as exc:  # noqa: BLE001 -- a crashing verdict is a failure, not a crash
        failures.append(f"the verdict raised {type(exc).__name__} on the base fixture: {exc}")
        return failures, 0
    if not base_green:
        failures.append("the base fixture is not green -- every mutation below would be vacuous")
        return failures, 0
    exercised = 0
    for key in reads:
        try:
            mutated = mutate(base_fixture, key)
        except Exception as exc:  # noqa: BLE001 -- a broken mutator is a failure, not a crash
            failures.append(f"{key}: the mutator raised {type(exc).__name__}: {exc}")
            continue
        if mutated is None:
            failures.append(f"{key}: no mutation produced -- this declared input has no failing branch")
            continue
        exercised += 1
        try:
            still_green = verdict(mutated)
        except Exception as exc:  # noqa: BLE001 -- see the docstring
            failures.append(
                f"{key}: the verdict raised {type(exc).__name__} on the mutated fixture: {exc} -- "
                "the comparator crashes instead of reporting this declared input"
            )
            continue
        if still_green:
            failures.append(
                f"{key}: the mutated fixture still passes -- the comparator does not reach this declared input"
            )
    return failures, exercised


def parse_reach_line(line: str) -> dict[str, str] | None:
    """Return the reach line's fields, or None when `line` is not one."""
    m = REACH_LINE_RE.match(line.rstrip("\r\n"))
    return m.groupdict() if m else None


def parse_census_trailer(line: str) -> dict[str, str] | None:
    """Return the census trailer's fields, or None when `line` is not one."""
    m = CENSUS_TRAILER_RE.match(line.rstrip("\r\n"))
    return m.groupdict() if m else None


def parse_floor_claim_line(line: str) -> dict[str, str] | None:
    """Return `{"verdict": ...}` for a FLOOR-CLAIM line, or None when not one."""
    m = FLOOR_CLAIM_LINE_RE.match(line.rstrip("\r\n"))
    return {"verdict": m.group(1)} if m else None


def parse_refusal_read_line(line: str) -> dict[str, str] | None:
    """Return the refusal-read line's fields, or None when `line` is not one."""
    m = REFUSAL_READ_LINE_RE.match(line.rstrip("\r\n"))
    return m.groupdict() if m else None


def parse_tree_identity(line: str) -> dict[str, str] | None:
    """Return the tree-identity line's fields, or None when `line` is not one."""
    m = TREE_IDENTITY_RE.match(line.rstrip("\r\n"))
    return m.groupdict() if m else None


def parse_pin_line(line: str) -> dict[str, str] | None:
    """Return the pinned-read line's fields, or None when `line` is not one.

    `path` is decoded from the percent-encoding the producer applies to
    whitespace and `%`, so the caller gets the path back byte-for-byte. `%25`
    is decoded LAST, which is what makes the round-trip injective: the producer
    encodes it FIRST, so no `%20` produced by decoding can be re-decoded.
    """
    m = PIN_LINE_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    fields = m.groupdict()
    for key in ("ref", "path"):
        fields[key] = (
            fields[key].replace("%20", " ").replace("%09", "\t").replace("%25", "%")
        )
    return fields


def pin_line_unresolved(value: str) -> bool:
    """Is this `pin:` field the UNKNOWN sentinel rather than a measurement?

    ⚠️ Call this BEFORE string-comparing any two `pin:` fields. `UNKNOWN ==
    UNKNOWN` is True, so two reads that both failed compare EQUAL -- the #778
    shape, and the live empty-blob instance documented on `PIN_LINE_FORMAT`
    above. "Either side unresolved" resolves to UNKNOWN, never to SAME.
    """
    return value in ("UNKNOWN", PIN_EMPTY_BLOB, PIN_EMPTY_SHA256)


def parse_pin_recheck_line(line: str) -> dict[str, str] | None:
    """Return the pinned-copy recheck line's fields, or None.

    None also for a line that matches the shape but is internally inconsistent:
    a `reason` its state cannot carry, or blob ids that contradict the state
    (see `PIN_RECHECK_LINE_FORMAT`). Every state but UNKNOWN is a COMPARISON,
    so each of them requires the ids it compared to be resolved. `file`, `ref`,
    `path` and `root` are percent-decoded, `%25` last (see `parse_pin_line`).
    """
    m = PIN_RECHECK_LINE_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    fields = m.groupdict()
    state = fields["state"]
    if fields["reason"] not in PIN_RECHECK_REASONS[state]:
        return None
    if state != "UNKNOWN":
        for key in ("saved_sha", "as_of", "saved_blob", "local_blob"):
            if pin_line_unresolved(fields[key]):
                return None
        saved, local, current = (
            fields["saved_blob"],
            fields["local_blob"],
            fields["current_blob"],
        )
        if state == "CURRENT" and not (local == saved == current):
            return None
        if state == "STALE" and not (local == saved and current != saved):
            return None
        if state == "STALE" and (current == "none") != (
            fields["reason"] != "ref_moved_blob"
        ):
            return None
        if state == "EDITED" and local == saved:
            return None
    for key in ("file", "ref", "path", "root"):
        fields[key] = _probe_decode(fields[key])
    return fields


def _probe_decode(value: str) -> str:
    return value.replace("%20", " ").replace("%09", "\t").replace("%25", "%")


def parse_probe_line(line: str) -> dict[str, str] | None:
    """Return the typed-probe line's fields (core + extras), or None.

    None -- not a probe line -- also for a line that matches the shape but
    breaks a field rule: an unregistered verb, a state that verb cannot
    produce, an extra key repeated or shadowing a core field, or an UNKNOWN
    with no `reason`. Values are percent-decoded, `%25` last (see
    `parse_pin_line`).
    """
    m = PROBE_LINE_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    verb, state = m.group("verb"), m.group("state")
    if state not in PROBE_STATES.get(verb, ()):
        return None
    fields: dict[str, str] = {
        "verb": verb,
        "state": state,
        "reach": _probe_decode(m.group("reach")),
        "measured": m.group("measured"),
    }
    for token in m.group("extras").split():
        key, _, value = token.partition("=")
        if key in _PROBE_CORE_FIELDS or key in fields:
            return None
        fields[key] = _probe_decode(value)
    if state == "UNKNOWN" and not fields.get("reason"):
        return None
    return fields


__all__ = [
    "CENSUS_TRAILER_FORMAT",
    "CENSUS_TRAILER_RE",
    "FLOOR_CLAIM_LINE_RE",
    "PIN_EMPTY_BLOB",
    "PIN_EMPTY_SHA256",
    "PIN_LINE_FORMAT",
    "PIN_LINE_RE",
    "PIN_RECHECK_LINE_FORMAT",
    "PIN_RECHECK_LINE_RE",
    "PIN_RECHECK_REASONS",
    "PROBE_LINE_FORMAT",
    "PROBE_LINE_RE",
    "PROBE_STATES",
    "REFUSAL_READ_LINE_FORMAT",
    "REFUSAL_READ_LINE_RE",
    "REFUSAL_READ_STATES",
    "REACH_LINE_FORMAT",
    "REACH_LINE_RE",
    "Reads",
    "TREE_IDENTITY_FORMAT",
    "TREE_IDENTITY_RE",
    "MUTANT_LABEL_FIXTURE_MARKER",
    "MutantLabelScan",
    "mutant_label_collisions",
    "mutant_label_key",
    "mutation_selftest",
    "parse_census_trailer",
    "parse_floor_claim_line",
    "parse_pin_line",
    "parse_pin_recheck_line",
    "parse_probe_line",
    "parse_reach_line",
    "parse_refusal_read_line",
    "parse_tree_identity",
    "pin_line_unresolved",
    "scan_mutant_labels",
    "scope_banner",
]
