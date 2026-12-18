#!/usr/bin/env python3
"""Check #public-repo-runner-exposure - a public qontinui repo reaches the shared self-hosted pool only behind approval, never on a privileged trigger.

Plan: 2026-09-29-ci-lanes-routing-and-merge-train-speed, Phase 6 (the CI lint), as
amended by the operator's decision `decision_record/self-hosted-runners-on-public-repos`
(v4: the 2026-10-03 decision, its 2026-10-04 amendment, the 2026-10-05 correction
and the 2026-11-04 amendment, finding 9ff8a791).

THE RULE (2026-10-04 amendment, standing in v4)
-----------------------------------------------
Self-hosted runners MAY serve a PUBLIC qontinui repo, in the ONE capability-
labelled pool every repo shares, when both hold:

  (1) the repo's fork-PR approval policy is `all_external_contributors`;
  (3) no `pull_request_target`, `issue_comment` or `workflow_run` workflow
      ever runs on a self-hosted label.

Condition (2) of the 2026-10-03 decision -- public jobs under a separate
`runner-public` user, on runners labelled `public-pool` and never `qontinui` --
was WITHDRAWN by the 2026-10-04 amendment, whose enforcement clause says this
lint "must check conditions 1 and 3 only; it must NOT require `public-pool` or
forbid `qontinui`/capability labels on public repos". The numbering is the
decision record's, kept so a row's citation still names the clause it enforces.
(The 2026-10-05 correction -- no CI job may run where GitHub BILLS it -- is out
of this lint's scope: it checks conditions 1 and 3 only, so a hosted label is a
clean row here whether or not GitHub bills it.)

The 2026-11-04 amendment (v4) says a public repo's `pull_request` runs, and
their re-runs, may use the self-hosted pool on the same terms as push: repo
visibility is never a reason to route a job to hosted. Nothing here fought
that, and nothing here changes for it. A `pull_request` job on a self-hosted
label is a POOL row like any other, never EXPOSED, because condition 1's
approval gate is what makes it safe, and an optional fork guard in a router
(`github.event.pull_request.head.repo.full_name != github.repository` ->
hosted) is free extra protection the lint neither requires nor penalises.
What still fails is unchanged: a `pull_request_target`, `issue_comment` or
`workflow_run` workflow with any job that could land self-hosted (condition
3), and a pool-reachable public repo below `all_external_contributors`
(condition 1).

This lint enforces what a workflow file and the API can show of that: a job
that could land on a self-hosted runner is a POOL row -- it passes, and it makes
the repo pool-REACHABLE for condition 1; a privileged-trigger workflow with any
job that could land on a self-hosted runner is EXPOSED (condition 3); and every
public repo has its approval policy read (condition 1): a repo the pool can
reach -- its workflows use it, any runner is registered to it, or an org runner
group admitting public repos serves it, since a fork PR need only retarget
`runs-on` -- is EXPOSED on anything but `all_external_contributors`; a repo none
of those reach needs no particular policy; when any of that reach is unreadable
a weaker policy is WARN, and an unreadable policy is always WARN.

Before 2026-10-03 the rule was blanket -- no self-hosted runner on a public
repo at all -- and the history below explains why that was the starting point.

WHY THIS EXISTS
---------------
The shared self-hosted hosts (merytshost, spaceship-wsl, msi-wsl) are
PERSISTENT: a job that lands on one leaves its workspace, its tool cache and
anything it planted behind for the next job. qontinui-web and qontinui-runner
are PUBLIC, their fork-PR approval setting is `all_external_contributors`, and
on 2026-09-29 both still had those hosts registered. So a fork PR that edits a
workflow to target the pool is stopped by ONE approval click and nothing else.
The exposure was closed by configuration, never by design -- and nothing
noticed when the configuration moved.

A job whose runner could be SELF-HOSTED -- a `self-hosted` label, any label
that is not an ENUMERATED GitHub-hosted image label (a self-hosted runner
carrying that custom label takes the job -- `self-hosted` itself is optional),
a runner `group`, or an expression the lint cannot enumerate -- is a POOL row:
allowed, because condition 1's click gates it, and the reason the repo's
approval policy must then be `all_external_contributors`. Two job shapes turn a
PR into code execution on a shared host, or into the base repo's secrets in a
stranger's hands, WITHOUT that click, and this lint fails on each:

  * a job in a `pull_request_target` / `issue_comment` / `workflow_run`
    workflow (or a local reusable workflow one calls) whose runner could be
    self-hosted at all, since condition 1's click does not gate those triggers;
  * a `pull_request_target` or `issue_comment` job that checks out PR code
    (its head, its head repo, or its merge commit). Both run the BASE repo's
    workflow with its token and secrets, need no approval, and are fired by
    anyone who can open a PR or comment, so checking out and running PR code
    under them is the classic pwn-request. (`pull_request_review*` are NOT in
    this class: like `pull_request` they run the merge ref with a read-only,
    secret-less token for a fork.) A checkout whose ref or repository is an
    expression over `steps.` / `needs.` / `env.` -- the PR head resolved by an
    earlier step -- cannot be shown NOT to be PR code, so it is UNKNOWN.

WHERE IT RUNS, AND WHY NOT IN EACH PUBLIC REPO
----------------------------------------------
It runs HERE, on a schedule, reading every public org repo through the GitHub
API (`.github/workflows/public-repo-runner-exposure.yml`). The per-repo
alternative -- a small workflow in each public repo -- was rejected on three
measured grounds:

  1. It cannot stop the threat it is for. On a fork PR the per-repo lint is
     itself gated by the SAME approval click, and a `pull_request` workflow
     runs from the PR's own tree, so the PR under test can edit or delete the
     lint that would judge it.
  2. It cannot read this script. This repo is PRIVATE and a public repo's
     GITHUB_TOKEN reads only its own repo, so every copy would be a vendored
     fork of the detector, free to drift.
  3. It covers only the repos someone remembered to wire. The census here
     lists the org's public repos on every run, so a private repo made public
     is scanned from its first hour.

"Closest to the author" is recovered by the OPEN-PR scan: every open PR in a
public repo that touches `.github/workflows/` is re-analysed with its workflow
files overlaid on the default branch, and a finding the PR would INTRODUCE is
reported with the PR number -- before the approval click, where the approver
can see it. A PR row is compared with the base on (key, verdict, note), so a PR
that turns a base ALLOWED or UNKNOWN row into its own worse verdict reports it.
A rate-limited read (403/429 with Retry-After or an exhausted x-ratelimit) is
waited out once when the reset is near; otherwise it is UNKNOWN. The residual, recorded rather than hidden: the scheduled job holds
no write token for the other repos, so it cannot comment on the PR; the red
run and its step summary are the signal, at up to the cron interval of delay.

THE ALLOWLIST
-------------
`ALLOWLIST` holds known, accepted findings, each keyed by (repo, workflow path,
job id, kind) and each carrying a REASON, a POINTER to the work that retires
it, and the trigger PREMISE the reason rests on (required: the triggers the
workflow may carry). An allowlisted finding whose workflow still satisfies the
premise prints as ALLOWED and does not fail; one whose workflow gained any other
trigger stays EXPOSED, because the key alone would let a new trigger ride an
exemption written for a narrower workflow. A row that matches nothing in a repo the run
scanned prints as STALE and FAILS, so the list can only shrink when its reason
goes away. A census that returns zero repos, or (from the org listing) omits a
repo the ALLOWLIST names, is UNKNOWN -- a scan that saw nothing is not a pass.

`LARGER_HOSTED_LABELS` / `LARGER_HOSTED_GROUPS` are a different list: GitHub's
larger hosted runners are addressed by CUSTOM labels and groups, which this
lint otherwise treats as self-hosted. A label goes there only when it names a
GitHub-hosted larger runner, verified in the org's runner settings.

Verdicts, one row per finding:
    EXPOSED  a privileged-trigger job that could land on any self-hosted
             runner; a pull_request_target job that checks out the PR head; or
             a pool-reachable public repo whose approval policy is not
             all_external_contributors
    POOL     a job that could land on a self-hosted runner -- passes; it makes
             the repo pool-reachable, so condition 1 must hold
    WARN     a public repo whose approval policy (or, for a weaker policy,
             whose pool reach) this token cannot read:
             UNKNOWN, reported as a warning (never a silent pass)
    ALLOWED  an EXPOSED finding an ALLOWLIST row accepts (reason printed)
    STALE    an ALLOWLIST row that matched nothing in a scanned repo
    UNKNOWN  an unreadable repo or workflow, unparseable YAML, a job whose
             runner is chosen in another repo or in a local reusable workflow
             that does not exist, an empty census -- never a pass

Exit codes: 0 = no EXPOSED/STALE and no UNKNOWN (WARN rows print
`RESULT: WARN`, still exit 0); 1 = at least one EXPOSED or
STALE; 3 = UNKNOWN (and no EXPOSED/STALE), including any crash; 2 = a usage
error or a failed self-test (nothing was scanned).

SOURCES
-------
    --source github   (default) every non-archived PUBLIC repo of the org at
                      its default branch, plus its open PRs (`--no-prs` skips
                      them). GH_TOKEN / GITHUB_TOKEN if set; the approval
                      policy, runner registrations and org runner groups are
                      read with FORK_APPROVAL_READ_TOKEN when set (repository
                      Administration: read + org Self-hosted runners: read).
    --source git      LOCAL checkouts under --root at origin/HEAD (or
                      origin/main); `--repos` is required and every named repo
                      is treated as public -- you named it. No PR scan.
    --source dir      plain directories under --root (fixtures, or a vendored
                      run over one checkout). Every repo dir is treated as
                      public unless `<root>/visibility.json` says otherwise;
                      `<root>/approval.json` ({repo: policy}) supplies
                      approval policies, an absent repo reading as unreadable.
"""

from __future__ import annotations

import argparse
import http.client
import itertools
import json
import math
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detector_reach import mutation_selftest, scope_banner  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
try:
    from git_scope import git_scope_strip  # noqa: E402  (path set up just above)
except ImportError:  # pragma: no cover - only when copied out without lib/
    _GIT_SCOPE_DANGER = ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")

    def git_scope_strip() -> bool:
        removed = False
        for name in _GIT_SCOPE_DANGER:
            if name in os.environ:
                del os.environ[name]
                removed = True
        return removed


git_scope_strip()

try:
    import yaml  # PyYAML
except ImportError:  # pragma: no cover - reported as UNKNOWN at use
    yaml = None

# Check #47's reach contract: the inputs a VERDICT turns on.
READS = (
    "runs-on-string",  # `runs-on: self-hosted` / a custom label as a scalar
    "runs-on-list",  # `runs-on: [self-hosted, qontinui]`
    "runs-on-group",  # `runs-on: {group: ..., labels: ...}`
    "runs-on-matrix",  # `${{ matrix.x }}` enumerated over strategy.matrix
    "runs-on-fromjson",  # `${{ fromJSON('...') }}` -- a literal is parsed, anything else is EXPOSED
    "runs-on-expression",  # any other `${{ }}` -- enumerable forms resolved, the rest EXPOSED
    "prt-checkout-ref",  # actions/checkout under pull_request_target with a PR-head ref/repository
    "prt-run-checkout",  # a run: step under pull_request_target that fetches/checks out the PR head
    "prt-reusable-callee",  # a local reusable workflow called from a pull_request_target workflow
    "merge-commit-ref",  # `github.event.pull_request.merge_commit_sha` is PR code too
    "comment-trigger-checkout",  # issue_comment jobs checking out the PR
    "indirect-checkout-ref",  # a privileged checkout ref/repository from steps./needs./env. -> UNKNOWN
    "hosted-label-set",  # only enumerated GitHub-hosted labels pass; any other suffix is custom
    "reusable-local-missing",  # a `./` reusable workflow that does not exist -> UNKNOWN
    "allowlist-premise",  # an allowlisted workflow must still have only its allowed triggers
    "census-completeness",  # an empty census, or one missing an ALLOWLIST repo -> UNKNOWN
    "reusable-remote",  # a job whose runner is chosen by another repo's workflow -> UNKNOWN
    "workflow-parse",  # an unparseable workflow -> UNKNOWN
    "repo-visibility",  # only PUBLIC repos are in scope
    "allowlist",  # an accepted finding is ALLOWED; removing its row reddens
    "allowlist-stale",  # a row matching nothing in a scanned repo reddens
    "open-pr-overlay",  # an open PR's workflow files, overlaid on the default branch
    "privileged-trigger-self-hosted",  # prt / issue_comment on any self-hosted label
    "workflow-run-self-hosted",  # workflow_run on a self-hosted label
    "privileged-reusable-runner",  # a local reusable callee of a privileged workflow choosing a self-hosted runner
    "fork-approval-setting",  # a pool-reachable repo's fork-PR approval policy must be all_external_contributors
    "fork-approval-registered-runner",  # a registered runner makes the repo pool-reachable for condition 1
    "org-runner-group-reach",  # an org runner group admitting public repos makes them pool-reachable
    "runs-on-mapping-labels",  # `{group, labels}` labels resolved like the list form; an expression group is POOL
)
UNIVERSE = READS + (
    "org-runner-labels",  # labels of runners in an org group: only the group's reach is read
    "runner-registration-labels",  # a registered runner's LABELS: condition 2 (public-pool / never qontinui) is withdrawn
    "runs-on-nested-expression",  # a value holding `${{` is unresolvable -> POOL; read literally it is a custom
    # label -> POOL too, so under v3/v4 no verdict turns on it (only the row's note does)
    "matrix-exclude",  # excludes are ignored -- an over-approximation, never a miss
    "head-ref-via-env-indirection",  # a PR-head ref laundered through an env var into a run: step
    "workflow-run-trigger",  # workflow_run's own untrusted-artifact / PR-checkout class (its runner IS read)
    "pr-number-via-env-indirection",  # a comment-trigger PR number laundered through env into `git fetch`
    "composite-action-bodies",  # a composite action cannot choose a runner
    "private-repo-workflows",  # out of scope by design; the token here cannot list them anyway
)
CHECK_ID = "public-repo-runner-exposure"

# The self-test declaration (scripts/detector_reach/self_tests.py). Check #17
# derives SELF_TESTING_CHECKS from these and refuses a declared id that no
# workflow step runs, and a self-test step that names an undeclared one.
#
# #public-repo-runner-exposure (`lint-public-repo-runner-exposure.py`). A
# public repo's fork-PR approval policy and its privileged-trigger workflows are
# read over the network; a reader that silently stopped matching one of them would
# print what a compliant fleet prints, so the self-test drives every declared
# input red over in-memory fixtures.
SELF_TESTS = ("public-repo-runner-exposure",)

ORG = "qontinui"
WORKFLOW_DIR = ".github/workflows"

# GitHub-hosted image labels, ENUMERATED: the standard images plus exactly the
# suffixes GitHub itself ships (`-arm` on ubuntu, `-arm` on windows 11, and
# `-intel` / `-large` / `-xlarge` on macOS). Any other suffix --
# `ubuntu-24.04-qontinui` -- is a CUSTOM label and routes to self-hosted runners.
# Labels are matched case-insensitively, as GitHub matches them.
HOSTED_LABEL_RE = re.compile(
    r"^(?:ubuntu-(?:latest|slim|\d{2}\.\d{2}(?:-arm)?)"
    r"|windows-(?:latest|\d{4}|11-arm)"
    r"|macos-(?:latest|\d{2})(?:-(?:intel|large|xlarge))?)$"
)

# GitHub LARGER hosted runners are addressed by custom labels / groups. Add a
# row ONLY for one verified in the org's runner settings as GitHub-hosted.
LARGER_HOSTED_LABELS: frozenset[str] = frozenset()
LARGER_HOSTED_GROUPS: frozenset[str] = frozenset()

KIND_RUNS_ON = "runs-on"
KIND_PRT = "prt-checkout"
KIND_PRIV_SH = "privileged-self-hosted"
KIND_APPROVAL = "fork-approval"

# decision_record/self-hosted-runners-on-public-repos (v4; conditions 1 and 3).
DECISION = "decision_record/self-hosted-runners-on-public-repos"
REQUIRED_APPROVAL_POLICY = "all_external_contributors"
# Condition 3: these triggers run the BASE repo's workflow with its token and
# secrets and need no approval click, so no job under them may run self-hosted.
SELF_HOSTED_FORBIDDEN_TRIGGERS = frozenset({"pull_request_target", "issue_comment", "workflow_run"})


@dataclass(frozen=True)
class Allow:
    repo: str
    path: str
    job: str
    kind: str
    reason: str
    # The PREMISE the reason rests on: the workflow may carry these triggers and
    # no others. A row is keyed on (repo, path, job, kind) only, so without this
    # an edit adding `pull_request` to an allowlisted workflow stayed ALLOWED.
    # A finding whose workflow carries any other trigger is EXPOSED. Required:
    # the old `workflow_dispatch` default excused a runs-on finding, and every
    # finding left to excuse runs under a privileged trigger or none at all.
    triggers: frozenset[str]


# Empty since 2026-10-03, when the one row (qontinui-runner toolcache-probe.yml,
# `[self-hosted, qontinui]`, dispatch-only) was retired with the probe itself.
# Such a job is a passing POOL row since condition 2 was withdrawn (2026-10-04),
# so a row can now only excuse a condition-3, PR-checkout or fork-approval finding
# (the last carries no triggers, so its premise is `frozenset()`).
ALLOWLIST: tuple[Allow, ...] = ()

# A ref/repository spelling that names the PR head (or its merge ref).
HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref|repo)"
    r"|github\.event\.pull_request\.merge_commit_sha"
    r"|github\.head_ref"
    r"|refs/pull/"
    r"|\bpull/\$\{\{"
)
RUN_CHECKOUT_RE = re.compile(
    r"\bgh\s+pr\s+checkout\b"
    r"|\bgit\s+(fetch|checkout|switch|pull|worktree\s+add|reset)\b[^\n]*"
    r"(refs/pull/|\bpull/\S*/(head|merge)\b|\bpull/\$\{\{|github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref"
    r"|github\.event\.pull_request\.merge_commit_sha"
    r")"
)

# Triggers under which checking out PR code is judged. pull_request_target and
# issue_comment both run the BASE repo's workflow with its token and secrets,
# need no approval, and are fired by anyone able to open a PR or comment; they
# reach PR code only by checking it out. pull_request_review / _comment are
# deliberately absent: like pull_request they run the merge ref, and a fork's
# run gets a read-only token and no secrets.
PRIVILEGED_PR_TRIGGERS = frozenset({"pull_request_target", "issue_comment"})

# A checkout ref/repository that is an expression over a prior step's output, a
# job output or an env value: the PR head is commonly resolved that way
# (`gh pr view --json headRefOid >> $GITHUB_OUTPUT`, a comment-branch action),
# and nothing here can prove the value is NOT PR code.
INDIRECT_REF_RE = re.compile(r"\$\{\{[^}]*\b(steps|needs|env)\.")


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------


class SourceError(Exception):
    """A read that could not be answered -- UNKNOWN, never absence."""


@dataclass
class OpenPR:
    number: int
    head_sha: str
    changed: dict[str, str | None]  # workflow path -> text, None when the PR removes it


class Source:
    # True when public_repos() is the ORG's own listing, so a repo named in the
    # ALLOWLIST that it omits is a census gap. False for sources that list only
    # what the caller put in front of them (fixtures, local checkouts).
    org_census = False

    def label(self, repo: str) -> str:
        raise NotImplementedError

    def public_repos(self) -> list[str]:
        raise NotImplementedError

    def workflows(self, repo: str) -> dict[str, str]:
        """{path: text} of `.github/workflows/*.y*ml` at the default branch."""
        raise NotImplementedError

    def open_prs(self, repo: str) -> list[OpenPR]:
        return []

    def fork_approval(self, repo: str) -> str:
        """The repo's fork-PR contributor approval policy, or SourceError."""
        raise SourceError(f"{type(self).__name__} cannot read a repo's fork-PR approval policy")

    def runners(self, repo: str) -> list[tuple[str, list[str]]]:
        """[(name, labels)] of the self-hosted runners registered to the repo, or SourceError."""
        raise SourceError(f"{type(self).__name__} cannot read a repo's runner registrations")

    def org_public_group_repos(self) -> frozenset[str] | None:
        """The public repos an ORG runner group admitting public repositories can
        serve: None when such a group covers all repos, a set otherwise (empty:
        no org group reaches a public repo), SourceError when unreadable."""
        raise SourceError(f"{type(self).__name__} cannot read the org's runner groups")


def _is_workflow(path: str) -> bool:
    return path.startswith(WORKFLOW_DIR + "/") and path.count("/") == 2 and path.endswith((".yml", ".yaml"))


class MemSource(Source):
    """{repo: {path: text}} plus a visibility map -- the self-test's fixture."""

    def __init__(self, tree: dict[str, dict[str, str]], public: dict[str, bool],
                 prs: dict[str, list[OpenPR]] | None = None, org_census: bool = False,
                 approval: dict[str, str] | None = None,
                 runners: dict[str, list[tuple[str, list[str]]]] | None = None,
                 org_groups: frozenset[str] | None | str = "unreadable") -> None:
        self.tree, self.public, self.prs = tree, public, prs or {}
        self.org_census = org_census
        self.approval = approval or {}
        self.registered = runners or {}
        self.org_groups = org_groups

    def label(self, repo: str) -> str:
        return f"mem:{repo}"

    def public_repos(self) -> list[str]:
        return sorted(r for r in self.tree if self.public.get(r, True))

    def workflows(self, repo: str) -> dict[str, str]:
        if repo not in self.tree:
            raise SourceError(f"no fixture repo {repo}")
        return {p: t for p, t in self.tree[repo].items() if _is_workflow(p)}

    def open_prs(self, repo: str) -> list[OpenPR]:
        return self.prs.get(repo, [])

    def fork_approval(self, repo: str) -> str:
        if repo not in self.approval:
            raise SourceError(f"no approval policy supplied for {repo}")
        return self.approval[repo]

    def runners(self, repo: str) -> list[tuple[str, list[str]]]:
        if repo not in self.registered:
            raise SourceError(f"no runner registrations supplied for {repo}")
        return self.registered[repo]

    def org_public_group_repos(self) -> frozenset[str] | None:
        if self.org_groups == "unreadable":
            raise SourceError("no org runner groups supplied")
        return self.org_groups  # type: ignore[return-value]


class DirSource(MemSource):
    def __init__(self, root: Path) -> None:
        self.root = root
        vis_file = root / "visibility.json"
        public: dict[str, bool] = {}
        if vis_file.is_file():
            public = {k: v == "public" for k, v in json.loads(vis_file.read_text()).items()}
        appr_file = root / "approval.json"
        approval = json.loads(appr_file.read_text()) if appr_file.is_file() else {}
        run_file = root / "runners.json"  # {repo: [{"name": ..., "labels": [...]}]}
        runners = ({k: [(r["name"], r["labels"]) for r in v] for k, v in json.loads(run_file.read_text()).items()}
                   if run_file.is_file() else {})
        tree: dict[str, dict[str, str]] = {}
        for d in sorted(p for p in root.iterdir() if p.is_dir()):
            wf = d / WORKFLOW_DIR
            tree[d.name] = {
                f"{WORKFLOW_DIR}/{f.name}": f.read_text(encoding="utf-8", errors="replace")
                for f in (sorted(wf.iterdir()) if wf.is_dir() else [])
                if f.is_file()
            }
        # {"all": true} or {"repos": [...]}: what ORG runner groups admitting
        # public repositories can serve; absent = unreadable.
        grp_file = root / "org-runner-groups.json"
        org_groups: frozenset[str] | None | str = "unreadable"
        if grp_file.is_file():
            g = json.loads(grp_file.read_text())
            org_groups = None if g.get("all") else frozenset(g.get("repos", []))
        super().__init__(tree, public, approval=approval, runners=runners, org_groups=org_groups)

    def label(self, repo: str) -> str:
        return f"dir:{self.root / repo}"


class GitSource(Source):
    def __init__(self, root: Path, repos: list[str], refs: dict[str, str]) -> None:
        self.root, self.repos, self.refs = root, repos, refs
        self._resolved: dict[str, str] = {}

    def _git(self, repo: str, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(self.root / repo), *args], capture_output=True)

    def _rev(self, repo: str) -> str:
        if repo not in self._resolved:
            wanted = [self.refs[repo]] if repo in self.refs else ["origin/HEAD", "origin/main", "origin/master"]
            for ref in wanted:
                r = self._git(repo, "rev-parse", "--verify", "-q", f"{ref}^{{commit}}")
                if r.returncode == 0:
                    self._resolved[repo] = r.stdout.decode().strip()
                    break
            else:
                raise SourceError(f"{self.root / repo}: none of {wanted} resolves")
        return self._resolved[repo]

    def label(self, repo: str) -> str:
        try:
            return f"git:{repo}@{self._rev(repo)[:10]}"
        except SourceError:
            return f"git:{repo}@?"

    def public_repos(self) -> list[str]:
        return list(self.repos)

    def workflows(self, repo: str) -> dict[str, str]:
        rev = self._rev(repo)
        r = self._git(repo, "ls-tree", "--name-only", f"{rev}:{WORKFLOW_DIR}")
        if r.returncode != 0:
            if self._git(repo, "cat-file", "-e", f"{rev}:{WORKFLOW_DIR}").returncode != 0:
                return {}
            raise SourceError(f"ls-tree failed for {repo}: {r.stderr.decode().strip()}")
        out = {}
        for name in r.stdout.decode().splitlines():
            path = f"{WORKFLOW_DIR}/{name}"
            if not _is_workflow(path):
                continue
            b = self._git(repo, "cat-file", "blob", f"{rev}:{path}")
            if b.returncode != 0:
                raise SourceError(f"cat-file failed for {repo}:{path}")
            out[path] = b.stdout.decode("utf-8", errors="replace")
        return out


class GitHubSource(Source):
    API = "https://api.github.com"
    ATTEMPTS = 3
    BACKOFF_S = 2.0
    RATE_WAIT_MAX_S = 180.0  # a rate-limit reset further away than this is UNKNOWN
    org_census = True

    def __init__(self, refs: dict[str, str]) -> None:
        self.token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        # The approval-policy read needs repository-administration read, which
        # a default GITHUB_TOKEN from ANOTHER repo does not carry. An empty
        # secret arrives as "", so `or` falls back to the scan token.
        self.approval_token = os.environ.get("FORK_APPROVAL_READ_TOKEN") or self.token
        self.refs = refs
        self._ref: dict[str, str] = {}

    def _get(self, url: str, raw: bool = False, token: str | None = None) -> bytes | None:
        req = urllib.request.Request(url)
        req.add_header("Accept", "application/vnd.github.raw" if raw else "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        token = token or self.token
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        # A dropped connection or a 5xx is retried a bounded number of times;
        # a rate limit (403/429 carrying Retry-After, or x-ratelimit-remaining 0
        # with a reset) is WAITED OUT ONCE when the wait is bounded. Anything
        # that survives is UNKNOWN, never a crash or a pass.
        last: Exception | None = None
        waited = False
        attempt = 0
        while attempt < self.ATTEMPTS:
            if attempt:
                time.sleep(self.BACKOFF_S * attempt)
            attempt += 1
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    return resp.read()
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                if e.code >= 500:
                    last = e
                    continue
                delay = self._rate_limit_delay(e)
                if delay is not None and not waited:
                    waited = True
                    time.sleep(delay)
                    attempt -= 1  # the wait is not a failed attempt
                    last = e
                    continue
                raise SourceError(f"GET {url} -> HTTP {e.code}") from e
            except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
                last = e
        raise SourceError(f"GET {url} -> {type(last).__name__}: {last} (after {self.ATTEMPTS} attempts)") from last

    def _rate_limit_delay(self, e: urllib.error.HTTPError) -> float | None:
        """Seconds to wait out a rate limit, or None when this is no rate limit
        or its reset is further away than RATE_WAIT_MAX_S."""
        if e.code not in (403, 429):
            return None
        hdrs = e.headers or {}
        delay: float | None = None
        retry_after = hdrs.get("Retry-After")
        if retry_after is not None:
            try:
                delay = float(retry_after)
            except ValueError:
                return None
            # Clamp to a finite 0..RATE_WAIT_MAX_S: `nan` would make sleep()
            # raise, `inf` would never return, a negative is "now".
            if not math.isfinite(delay):
                return None
            delay = max(0.0, delay)
        elif hdrs.get("x-ratelimit-remaining") == "0" and hdrs.get("x-ratelimit-reset"):
            try:
                delay = max(0.0, float(hdrs["x-ratelimit-reset"]) - time.time()) + 1.0
            except ValueError:
                return None
        if delay is None or delay > self.RATE_WAIT_MAX_S:
            return None
        return delay

    def _json(self, url: str):
        body = self._get(url)
        if body is None:
            raise SourceError(f"GET {url} -> 404")
        try:
            return json.loads(body)
        except json.JSONDecodeError as e:
            raise SourceError(f"GET {url} -> unparseable JSON: {e}") from e

    def _pages(self, url: str) -> list:
        out: list = []
        sep = "&" if "?" in url else "?"
        for page in itertools.count(1):
            batch = self._json(f"{url}{sep}per_page=100&page={page}")
            if not isinstance(batch, list):
                raise SourceError(f"GET {url} -> not a list")
            out += batch
            if len(batch) < 100:
                return out

    def _rev(self, repo: str) -> str:
        if repo not in self._ref:
            if repo in self.refs:
                self._ref[repo] = self.refs[repo]
            else:
                meta = self._json(f"{self.API}/repos/{ORG}/{repo}")
                branch = meta.get("default_branch") if isinstance(meta, dict) else None
                if not branch:
                    raise SourceError(f"{repo}: the API named no default_branch")
                commit = self._json(f"{self.API}/repos/{ORG}/{repo}/commits/{branch}")
                sha = commit.get("sha") if isinstance(commit, dict) else None
                if not sha:
                    raise SourceError(f"{repo}: {branch} resolved to no commit sha")
                self._ref[repo] = sha
        return self._ref[repo]

    def label(self, repo: str) -> str:
        try:
            return f"github:{ORG}/{repo}@{self._rev(repo)[:10]}"
        except SourceError:
            return f"github:{ORG}/{repo}@?"

    def public_repos(self) -> list[str]:
        repos = self._pages(f"{self.API}/orgs/{ORG}/repos?type=public")
        # Archived repos run no workflows. `private` is re-checked rather than
        # trusted to the type filter.
        return sorted(r["name"] for r in repos if not r.get("archived") and not r.get("private"))

    def _read(self, repo: str, path: str, ref: str) -> str | None:
        q = urllib.parse.quote(ref, safe="")
        body = self._get(f"{self.API}/repos/{ORG}/{repo}/contents/{path}?ref={q}", raw=True)
        return None if body is None else body.decode("utf-8", errors="replace")

    def workflows(self, repo: str) -> dict[str, str]:
        rev = self._rev(repo)
        listing = self._get(f"{self.API}/repos/{ORG}/{repo}/contents/{WORKFLOW_DIR}?ref={rev}")
        if listing is None:
            return {}  # no .github/workflows at all: nothing can run
        try:
            entries = json.loads(listing)
        except json.JSONDecodeError as e:
            raise SourceError(f"{repo}: unparseable workflow listing: {e}") from e
        out = {}
        for ent in entries:
            path = ent.get("path", "")
            if ent.get("type") != "file" or not _is_workflow(path):
                continue
            text = self._read(repo, path, rev)
            if text is None:
                raise SourceError(f"{repo}:{path} listed but 404 on read")
            out[path] = text
        return out

    def open_prs(self, repo: str) -> list[OpenPR]:
        out = []
        for pr in self._pages(f"{self.API}/repos/{ORG}/{repo}/pulls?state=open"):
            n = pr["number"]
            files = self._pages(f"{self.API}/repos/{ORG}/{repo}/pulls/{n}/files")
            changed: dict[str, str | None] = {}
            for f in files:
                for key in ("filename", "previous_filename"):
                    path = f.get(key)
                    if not path or not _is_workflow(path):
                        continue
                    if key == "previous_filename" or f.get("status") == "removed":
                        changed.setdefault(path, None)
                        continue
                    # refs/pull/<n>/head lives in the BASE repo for fork PRs too.
                    text = self._read(repo, path, f"refs/pull/{n}/head")
                    if text is None:
                        raise SourceError(f"{repo} PR #{n}: {path} changed but 404 at refs/pull/{n}/head")
                    changed[path] = text
            if changed:
                out.append(OpenPR(n, pr.get("head", {}).get("sha", "?"), changed))
        return out

    def fork_approval(self, repo: str) -> str:
        url = f"{self.API}/repos/{ORG}/{repo}/actions/permissions/fork-pr-contributor-approval"
        body = self._get(url, token=self.approval_token)
        if body is None:
            raise SourceError(f"GET {url} -> 404 (this token cannot see the setting)")
        try:
            policy = json.loads(body).get("approval_policy")
        except (json.JSONDecodeError, AttributeError) as e:
            raise SourceError(f"GET {url} -> unparseable body: {e}") from e
        if not isinstance(policy, str) or not policy:
            raise SourceError(f"GET {url} -> no approval_policy in the body")
        return policy

    def runners(self, repo: str) -> list[tuple[str, list[str]]]:
        # Repository-administration read, like the approval policy; a default
        # token from another repo gets 403/404, which is SourceError.
        out: list[tuple[str, list[str]]] = []
        for page in itertools.count(1):
            url = f"{self.API}/repos/{ORG}/{repo}/actions/runners?per_page=100&page={page}"
            body = self._get(url, token=self.approval_token)
            if body is None:
                raise SourceError(f"GET {url} -> 404 (this token cannot see runner registrations)")
            try:
                batch = json.loads(body)["runners"]
                out += [(str(r["name"]), [str(lab["name"]) for lab in r.get("labels", [])]) for r in batch]
            except (json.JSONDecodeError, KeyError, TypeError) as e:
                raise SourceError(f"GET {url} -> unparseable body: {e}") from e
            if len(batch) < 100:
                return out

    def org_public_group_repos(self) -> frozenset[str] | None:
        url = f"{self.API}/orgs/{ORG}/actions/runner-groups?per_page=100"
        body = self._get(url, token=self.approval_token)
        if body is None:
            raise SourceError(f"GET {url} -> 404 (this token cannot see the org's runner groups)")
        try:
            groups = json.loads(body)["runner_groups"]
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            raise SourceError(f"GET {url} -> unparseable body: {e}") from e
        if len(groups) >= 100:
            raise SourceError(f"GET {url} -> 100+ runner groups; pagination is not implemented")
        repos: set[str] = set()
        for g in groups:
            if not g.get("allows_public_repositories"):
                continue
            vis = g.get("visibility")
            if vis == "all":
                return None
            if vis == "private":
                continue  # private repos only
            if vis != "selected":
                # A missing or new visibility must not read as "reaches nothing".
                raise SourceError(f"runner group {g.get('name')!r} has unrecognised visibility {vis!r}")
            gurl = f"{self.API}/orgs/{ORG}/actions/runner-groups/{g['id']}/repositories?per_page=100"
            gb = self._get(gurl, token=self.approval_token)
            if gb is None:
                raise SourceError(f"GET {gurl} -> 404")
            try:
                gj = json.loads(gb)
                listed = [r["name"] for r in gj["repositories"]]
            except (json.JSONDecodeError, KeyError, TypeError) as e:
                raise SourceError(f"GET {gurl} -> unparseable body: {e}") from e
            if gj.get("total_count", 0) > len(listed):
                raise SourceError(f"GET {gurl} -> {gj.get('total_count')} repos; pagination is not implemented")
            repos.update(listed)
        return frozenset(repos)


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------


@dataclass
class Row:
    verdict: str
    repo: str
    path: str
    job: str
    kind: str
    note: str
    pr: int | None = None
    triggers: tuple[str, ...] = ()

    def key(self) -> tuple[str, str, str, str]:
        return (self.repo, self.path, self.job, self.kind)


@dataclass
class Report:
    rows: list[Row] = field(default_factory=list)
    census: list[str] = field(default_factory=list)


class Unresolvable(Exception):
    """An expression whose values this lint cannot enumerate."""


def _triggers(wf: dict) -> set[str]:
    # PyYAML (YAML 1.1) parses a bare `on:` key as the boolean True.
    on = wf.get("on", wf.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _dispatch_choices(wf: dict, name: str) -> list[str] | None:
    """A workflow_dispatch `choice` input's options -- when no other trigger
    (workflow_call) could hand the input an arbitrary value."""
    on = wf.get("on", wf.get(True))
    if not isinstance(on, dict) or "workflow_call" in on:
        return None
    wd = on.get("workflow_dispatch")
    inp = (wd or {}).get("inputs", {}) if isinstance(wd, dict) else {}
    spec = inp.get(name) if isinstance(inp, dict) else None
    if isinstance(spec, dict) and spec.get("type") == "choice" and isinstance(spec.get("options"), list):
        return [str(o) for o in spec["options"]]
    return None


def _matrix_values(job: dict, path: list[str]) -> list:
    """Every value `matrix.<path>` can take -- a union over the base axes and
    every include entry (excludes ignored: an over-approximation)."""
    strategy = job.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    if not isinstance(matrix, dict):
        raise Unresolvable("strategy.matrix is an expression or absent")
    head, rest = path[0], path[1:]
    candidates: list = []
    if head in matrix and head not in ("include", "exclude"):
        axis = matrix[head]
        if not isinstance(axis, list):
            raise Unresolvable(f"matrix axis `{head}` is not a literal list")
        candidates += axis
    inc = matrix.get("include", [])
    if isinstance(inc, str):
        raise Unresolvable("matrix.include is an expression")
    for entry in inc or []:
        if isinstance(entry, dict) and head in entry:
            candidates.append(entry[head])
    out = []
    for c in candidates:
        for key in rest:
            if not isinstance(c, dict) or key not in c:
                raise Unresolvable(f"matrix.{'.'.join(path)} does not resolve through every value")
            c = c[key]
        out.append(c)
    if not out:
        raise Unresolvable(f"matrix.{'.'.join(path)} has no literal value")
    return out


_LIT = r"'((?:[^']|'')*)'"


def _eval_expr(expr: str, wf: dict, job: dict) -> list:
    """The values one `${{ expr }}` can take, or Unresolvable."""
    e = expr.strip()
    m = re.fullmatch(_LIT, e)
    if m:
        return [m.group(1).replace("''", "'")]
    m = re.fullmatch(r"matrix((?:\.[A-Za-z_][\w-]*)+)", e)
    if m:
        return _matrix_values(job, m.group(1).lstrip(".").split("."))
    m = re.fullmatch(r"(?i:fromjson)\(\s*" + _LIT + r"\s*\)", e)
    if m:
        try:
            return [json.loads(m.group(1).replace("''", "'"))]
        except json.JSONDecodeError as err:
            raise Unresolvable(f"fromJSON literal does not parse: {err}") from err
    m = re.fullmatch(r"(?i:fromjson)\(\s*(matrix(?:\.[A-Za-z_][\w-]*)+)\s*\)", e)
    if m:
        vals = []
        for v in _eval_expr(m.group(1), wf, job):
            try:
                vals.append(json.loads(v) if isinstance(v, str) else v)
            except json.JSONDecodeError as err:
                raise Unresolvable(f"fromJSON(matrix value) does not parse: {err}") from err
        return vals
    m = re.fullmatch(r"(?:github\.event\.)?inputs\.([A-Za-z_][\w-]*)", e)
    if m:
        opts = _dispatch_choices(wf, m.group(1))
        if opts is not None:
            return opts
        raise Unresolvable(f"input `{m.group(1)}` is free-form (not a workflow_dispatch choice)")
    # `<condition> && '<a>' || '<b>'` -- only the two literals can be the
    # value, PROVIDED the condition holds no `||` of its own: `x || c && 'a'
    # || 'b'` parses as `x || (c && 'a') || 'b'` and can yield x itself.
    m = re.fullmatch(r"(.+?)&&\s*" + _LIT + r"\s*\|\|\s*" + _LIT, e)
    if m and "||" not in m.group(1):
        return [m.group(2).replace("''", "'"), m.group(3).replace("''", "'")]
    raise Unresolvable(f"expression `{e}` is not an enumerable form")


def _no_nested_expr(values: list) -> list:
    """A resolved value (a matrix entry, say) that itself holds `${{` is still
    an expression -- GitHub evaluates it -- so it cannot be read as literal
    labels; reading it literally would hide a `qontinui` behind it."""
    for v in values:
        if "${{" in json.dumps(v, default=str):
            raise Unresolvable(f"resolved value {v!r} is itself an expression")
    return values


def _runs_on_values(value, wf: dict, job: dict) -> list:
    """Every literal runs-on value (str | list | dict) the job can take."""
    if isinstance(value, str) and "${{" in value:
        parts = re.split(r"\$\{\{(.*?)\}\}", value)
        literal_only = [p for i, p in enumerate(parts) if i % 2 == 0]
        exprs = [p for i, p in enumerate(parts) if i % 2 == 1]
        if len(exprs) == 1 and not "".join(literal_only).strip():
            return _no_nested_expr(_eval_expr(exprs[0], wf, job))  # the whole value is one expression
        combos = [_no_nested_expr(_eval_expr(x, wf, job)) for x in exprs]
        out = []
        for pick in itertools.product(*combos):
            if not all(isinstance(p, (str, int, float)) for p in pick):
                raise Unresolvable("a structured value is interpolated into a string")
            s = literal_only[0]
            for p, lit in zip(pick, literal_only[1:]):
                s += str(p) + lit
            out.append(s)
        return out
    if isinstance(value, dict):
        # The mapping form: its labels are resolved exactly like the list form
        # (an unenumerable one is Unresolvable, never waved through as a POOL
        # target), and a group named by an expression cannot be judged.
        group = value.get("group")
        if isinstance(group, str) and "${{" in group:
            raise Unresolvable(f"runner group `{group}` is an expression")
        labels = value.get("labels")
        if labels is None:
            return [value]
        return [{**value, "labels": v} for v in _runs_on_values(labels, wf, job)]
    if isinstance(value, list):
        # A list element may itself be an expression; expand the product.
        per = []
        for el in value:
            vals = _runs_on_values(el, wf, job) if isinstance(el, str) else [el]
            per.append([v for x in vals for v in (x if isinstance(x, list) else [x])])
        return [list(p) for p in itertools.product(*per)]
    return [value]


def _exposure(value) -> str | None:
    """Why this literal runs-on value could land on a self-hosted runner, or None."""
    if isinstance(value, dict):
        group = value.get("group")
        if group is not None:
            if isinstance(group, str) and group in LARGER_HOSTED_GROUPS:
                return _exposure(value.get("labels")) if value.get("labels") is not None else None
            return f"runner group `{group}` can hold self-hosted runners"
        if value.get("labels") is not None:
            return _exposure(value["labels"])
        return f"runs-on mapping {value!r} names no hosted image"
    labels = value if isinstance(value, list) else [value]
    for lab in labels:
        if not isinstance(lab, str):
            return f"runs-on label {lab!r} is not a string"
        s = lab.strip()
        if s.lower() == "self-hosted":
            return f"`self-hosted` label (runs-on {value!r})"
        if HOSTED_LABEL_RE.match(s.lower()) or s in LARGER_HOSTED_LABELS:
            continue
        return (f"custom label `{s}` is not a GitHub-hosted image label -- a self-hosted runner "
                f"carrying it takes the job (runs-on {value!r})")
    return None


def _reach(parsed: dict[str, dict], triggers: frozenset[str]) -> dict[str, set[str]]:
    """{workflow path: the `triggers` that run it} -- directly, or as a local
    reusable workflow called (transitively) from such a workflow, which runs in
    the CALLER's event context."""
    out: dict[str, set[str]] = {}
    for p, wf in parsed.items():
        hit = _triggers(wf) & triggers
        if hit:
            out[p] = set(hit)
    frontier = list(out)
    while frontier:
        caller = frontier.pop()
        for job in parsed[caller]["jobs"].values():
            uses = job.get("uses") if isinstance(job, dict) else None
            if isinstance(uses, str) and uses.startswith("./"):
                callee = uses[2:].split("@", 1)[0]
                if callee in parsed and not out[caller] <= out.get(callee, set()):
                    out.setdefault(callee, set()).update(out[caller])
                    frontier.append(callee)
    return out


def _prt_checkout(job: dict) -> tuple[str, str] | None:
    """(verdict, why) for the job's worst PR-code checkout, or None.
    EXPOSED for a head/merge ref named outright; UNKNOWN for a ref resolved
    through steps./needs./env., which cannot be shown not to be PR code."""
    unknown: str | None = None
    for step in job.get("steps") or []:
        if not isinstance(step, dict):
            continue
        uses = str(step.get("uses", ""))
        if uses.startswith("actions/checkout"):
            w = step.get("with") or {}
            for k in ("ref", "repository"):
                v = w.get(k) if isinstance(w, dict) else None
                if not isinstance(v, str):
                    continue
                if HEAD_REF_RE.search(v):
                    return "EXPOSED", f"actions/checkout with {k}: {v.strip()}"
                if unknown is None and INDIRECT_REF_RE.search(v):
                    unknown = (f"actions/checkout with {k}: {v.strip()} -- resolved by an earlier step, "
                               "job output or env value; cannot prove it is not PR code")
        run = step.get("run")
        if isinstance(run, str):
            m = RUN_CHECKOUT_RE.search(run)
            if m:
                return "EXPOSED", f"run: step checks out the PR head (`{m.group(0).strip()[:100]}`)"
    return ("UNKNOWN", unknown) if unknown else None


def analyse_repo(repo: str, workflows: dict[str, str]) -> list[Row]:
    rows: list[Row] = []
    parsed: dict[str, dict] = {}
    for path, text in sorted(workflows.items()):
        if yaml is None:
            rows.append(Row("UNKNOWN", repo, path, "-", "-", "PyYAML is not installed"))
            continue
        try:
            wf = yaml.safe_load(text)
        except yaml.YAMLError as e:
            rows.append(Row("UNKNOWN", repo, path, "-", "-", f"unparseable YAML: {str(e)[:160]}"))
            continue
        if not isinstance(wf, dict) or not isinstance(wf.get("jobs"), dict):
            rows.append(Row("UNKNOWN", repo, path, "-", "-", "not a workflow mapping with `jobs:`"))
            continue
        parsed[path] = wf

    # Local reusable workflows called from a privileged-trigger workflow run in
    # THAT event's context, so their checkouts (and, for condition 3, their
    # runners) are judged under it too. Each path maps to the privileged
    # trigger(s) that reach it.
    prt_paths = _reach(parsed, PRIVILEGED_PR_TRIGGERS)
    sh_forbidden = _reach(parsed, SELF_HOSTED_FORBIDDEN_TRIGGERS)

    for path, wf in parsed.items():
        trig = tuple(sorted(_triggers(wf)))
        for jid, job in wf["jobs"].items():
            jid = str(jid)
            if not isinstance(job, dict):
                rows.append(Row("UNKNOWN", repo, path, jid, "-", "job is not a mapping"))
                continue
            uses = job.get("uses")
            # Why this job could land on a self-hosted runner -- conditions 1
            # (reach) and 3 read this -- or None.
            sh_why: str | None = None
            if "runs-on" in job:
                try:
                    values = _runs_on_values(job["runs-on"], wf, job)
                    sh_why = next((w for w in map(_exposure, values) if w), None)
                except Unresolvable as e:
                    sh_why = f"runs-on {job['runs-on']!r} could resolve to a self-hosted label: {e}"
                if sh_why:
                    rows.append(Row("POOL", repo, path, jid, KIND_RUNS_ON,
                                    f"can run on the self-hosted pool: {sh_why} -- allowed while {DECISION} "
                                    f"conditions 1 and 3 hold", triggers=trig))
            elif isinstance(uses, str):
                if not uses.startswith("./"):
                    rows.append(Row("UNKNOWN", repo, path, jid, KIND_RUNS_ON,
                                    f"reusable workflow `{uses}` chooses its runner in another repo"))
                elif uses[2:].split("@", 1)[0] not in workflows:
                    rows.append(Row("UNKNOWN", repo, path, jid, KIND_RUNS_ON,
                                    f"local reusable workflow `{uses}` does not exist in this tree -- "
                                    "its runner is unestablished"))
                # an existing local callee is itself one of `workflows` and is judged there
            else:
                rows.append(Row("UNKNOWN", repo, path, jid, KIND_RUNS_ON, "job has neither runs-on nor uses"))
            if sh_why and path in sh_forbidden:
                via = "/".join(sorted(sh_forbidden[path]))
                ctx = "" if _triggers(wf) & SELF_HOSTED_FORBIDDEN_TRIGGERS else f" (called from a {via} workflow)"
                rows.append(Row("EXPOSED", repo, path, jid, KIND_PRIV_SH,
                                f"{via} job could run on a self-hosted runner{ctx}: {sh_why} -- these triggers "
                                f"run the base repo's workflow with its secrets and no approval click "
                                f"({DECISION} condition 3)", triggers=trig))
            if path in prt_paths:
                hit = _prt_checkout(job)
                if hit:
                    verdict, why = hit
                    via = "/".join(sorted(prt_paths[path]))
                    own = _triggers(wf) & PRIVILEGED_PR_TRIGGERS
                    ctx = "" if own else f" (called from a {via} workflow)"
                    what = "checks out the PR head" if verdict == "EXPOSED" else "checks out an unestablished ref"
                    rows.append(Row(verdict, repo, path, jid, KIND_PRT,
                                    f"{via} job {what}{ctx}: {why}", triggers=trig))
    return rows


def _apply_allowlist(rows: list[Row], allowlist: tuple[Allow, ...]) -> set[tuple[str, str, str, str]]:
    keys = {(a.repo, a.path, a.job, a.kind): a for a in allowlist}
    used = set()
    for r in rows:
        a = keys.get(r.key())
        if r.verdict != "EXPOSED" or not a:
            continue
        used.add(r.key())  # matched: the row is not STALE, whatever its premise says
        extra = sorted(set(r.triggers) - a.triggers)
        if extra:
            # The row's reason rests on its trigger premise; a workflow that has
            # gained another trigger is no longer the thing that was accepted.
            r.note += (f" -- allowlist row does NOT apply: its premise is triggers within "
                       f"{sorted(a.triggers)}, and this workflow also has {extra}")
            continue
        r.verdict = "ALLOWED"
        r.note += f" -- allowlisted: {a.reason}"
    return used


def _uses_pool(rows: list[Row]) -> bool:
    """True when some default-branch job could land on a self-hosted runner."""
    return any(r.kind == KIND_RUNS_ON and r.verdict == "POOL" for r in rows)


def _settings_rows(src: Source, repo: str, census: list[str], uses_pool: bool,
                   org_reach: bool | None, org_err: str = "") -> list[Row]:
    """Condition 1 as the repo's SETTINGS show it.

    Runner registrations are read for REACH only: their labels are not judged,
    since condition 2 (`public-pool`, never `qontinui`) is withdrawn.

    The approval policy (condition 1) matters wherever the pool can be reached:
    a repo whose workflows use it, one with ANY self-hosted runner registered, or
    one an org runner group admitting public repositories serves -- a fork PR
    need only retarget runs-on. A weaker policy there is EXPOSED; on a repo none
    of those reach it is not required (GitHub's default `first_time_contributors`
    is fine there); and when reach is unreadable (registrations or org groups)
    that question is UNKNOWN, so a weaker policy is WARN. An unreadable policy is
    always WARN -- UNKNOWN as a warning, never a silent pass.
    """
    path = "<settings>"
    rows: list[Row] = []
    registered: list[tuple[str, list[str]]] | None
    reg_err = ""
    try:
        registered = src.runners(repo)
    except Exception as e:  # noqa: BLE001 -- unreadable registration is UNKNOWN reach, carried below
        registered, reg_err = None, f"{type(e).__name__}: {e}"
        census.append(f"{repo}: self-hosted runners registered: UNKNOWN ({reg_err})")
    if registered is not None:
        census.append(f"{repo}: self-hosted runners registered: "
                      + (", ".join(f"{n} [{','.join(ls)}]" for n, ls in registered) or "none"))
    # Reachable by the pool: a workflow uses it, a runner is registered to the
    # repo, or an ORG runner group admitting public repos serves it. True /
    # False / None (= UNKNOWN: nothing shows it reachable and some source of
    # reach is unreadable).
    reachable: bool | None
    if uses_pool or registered or org_reach:
        reachable = True
    elif registered is not None and org_reach is False:
        reachable = False
    else:
        reachable = None
        reach_err = "; ".join(x for x in (
            "" if registered is not None else f"repo runners: {reg_err}",
            "" if org_reach is not None else f"org runner groups: {org_err}") if x)
    try:
        policy = src.fork_approval(repo)
    except Exception as e:  # noqa: BLE001 -- an unreadable policy is one WARN row
        rows.append(Row("WARN", repo, path, "-", KIND_APPROVAL,
                        f"UNKNOWN fork-PR approval policy: {type(e).__name__}: {e} -- condition 1 of "
                        f"{DECISION} is unverified; give the job FORK_APPROVAL_READ_TOKEN to settle it"))
        return rows
    census.append(f"{repo}: fork-PR approval policy: {policy}")
    if policy == REQUIRED_APPROVAL_POLICY or reachable is False:
        return rows
    if reachable:
        why = ("its workflows use the self-hosted pool" if uses_pool else
               "self-hosted runners are registered to it" if registered else
               "an org runner group admitting public repositories serves it")
        rows.append(Row("EXPOSED", repo, path, "-", KIND_APPROVAL,
                        f"fork-PR approval policy is `{policy}`, not `{REQUIRED_APPROVAL_POLICY}`, and {why} -- "
                        f"a fork PR that retargets runs-on at the pool would need no approval "
                        f"({DECISION} condition 1)"))
    else:
        rows.append(Row("WARN", repo, path, "-", KIND_APPROVAL,
                        f"fork-PR approval policy is `{policy}`, not `{REQUIRED_APPROVAL_POLICY}`; no workflow "
                        f"uses the pool, but whether a runner can reach it is UNKNOWN ({reach_err}) -- "
                        f"{DECISION} condition 1 is unverified"))
    return rows


def run(src: Source, repos: list[str] | None, allowlist: tuple[Allow, ...] = ALLOWLIST,
        scan_prs: bool = True) -> Report:
    rep = Report()
    try:
        public = src.public_repos()
    except SourceError as e:
        rep.rows.append(Row("UNKNOWN", "<census>", "-", "-", "-", f"could not list public repos: {e}"))
        return rep
    universe = [r for r in public if not repos or r in repos]
    if repos:
        for r in repos:
            if r not in public:
                rep.census.append(f"{r}: not a public repo here -- out of scope")
    rep.census.append(f"public repos examined: {len(universe)}")
    if not universe:
        # Zero repos is a census that saw nothing, never a clean fleet.
        rep.rows.append(Row("UNKNOWN", "<census>", "-", "-", "-",
                            "0 public repos examined -- the census saw nothing, which is not a pass"))
    if src.org_census:
        for a in allowlist:
            if (not repos or a.repo in repos) and a.repo not in public:
                rep.rows.append(Row("UNKNOWN", a.repo, a.path, a.job, a.kind,
                                    "ALLOWLIST names this repo but the org census did not return it "
                                    "-- either the listing is incomplete or the repo left scope; "
                                    "remove the row if it went private or was archived"))
    scanned: set[str] = set()
    used: set = set()
    org_err = ""
    org_groups: frozenset[str] | None = frozenset()
    org_unreadable = False
    try:
        org_groups = src.org_public_group_repos()
        rep.census.append("org runner groups admitting public repos serve: "
                          + ("ALL repos" if org_groups is None else (", ".join(sorted(org_groups)) or "none")))
    except Exception as e:  # noqa: BLE001 -- unreadable org groups are UNKNOWN reach, carried per repo
        org_err, org_unreadable = f"{type(e).__name__}: {e}", True
    for repo in universe:
        try:
            wfs = src.workflows(repo)
        except Exception as e:  # noqa: BLE001 -- one unreadable repo is one UNKNOWN row
            rep.rows.append(Row("UNKNOWN", repo, "-", "-", "-", f"[{src.label(repo)}] {type(e).__name__}: {e}"))
            continue
        scanned.add(repo)
        rep.census.append(f"{repo}: {len(wfs)} workflow(s) [{src.label(repo)}]")
        base_rows = analyse_repo(repo, wfs)
        used |= _apply_allowlist(base_rows, allowlist)
        rep.rows += base_rows
        org_reach = None if org_unreadable else (org_groups is None or repo in org_groups)
        rep.rows += _settings_rows(src, repo, rep.census, _uses_pool(base_rows), org_reach, org_err)
        if not scan_prs:
            continue
        try:
            prs = src.open_prs(repo)
        except Exception as e:  # noqa: BLE001
            rep.rows.append(Row("UNKNOWN", repo, "-", "-", "-", f"open-PR scan failed: {type(e).__name__}: {e}"))
            continue
        rep.census.append(f"{repo}: open PRs touching workflows: "
                          + (", ".join(f"#{p.number}" for p in prs) or "none"))
        # A PR row is judged against the base on (key, verdict, note), not the
        # key alone: a PR that turns a base ALLOWED or UNKNOWN row into its own
        # worse verdict must still report it.
        base_seen = {(r.key(), r.verdict, r.note) for r in base_rows}
        base_verdict = {r.key(): r.verdict for r in base_rows}
        for pr in prs:
            overlay = dict(wfs)
            for p, t in pr.changed.items():
                if t is None:
                    overlay.pop(p, None)
                else:
                    overlay[p] = t
            pr_rows = analyse_repo(repo, overlay)
            _apply_allowlist(pr_rows, allowlist)
            for r in pr_rows:
                # Only what the PR INTRODUCES: a finding already on the default
                # branch is reported once, there. NOT filtered to the files the
                # PR changed -- a PR that adds a pull_request_target caller
                # makes an UNCHANGED local callee's head checkout a finding.
                if (r.key(), r.verdict, r.note) in base_seen or r.verdict == "ALLOWED":
                    continue
                r.pr = pr.number
                # A key already carrying this verdict on the base is not new --
                # the PR changes its detail, so it "would still carry" it.
                verb = "would still carry" if base_verdict.get(r.key()) == r.verdict else "would introduce"
                r.note = f"open PR #{pr.number} (head {pr.head_sha[:10]}) {verb}: {r.note}"
                rep.rows.append(r)
    for a in allowlist:
        if a.repo in scanned and (a.repo, a.path, a.job, a.kind) not in used:
            rep.rows.append(Row("STALE", a.repo, a.path, a.job, a.kind,
                                "allowlist row matches no finding -- the exposure it excused is gone; "
                                "remove the row"))
    return rep


def render(rep: Report) -> str:
    lines = [f"census: {c}" for c in rep.census]
    for r in rep.rows:
        lines.append(f"{r.verdict:8} {r.repo}:{r.path} job={r.job} kind={r.kind} -- {r.note}")
    return "\n".join(lines)


def exit_code(rep: Report) -> int:
    verdicts = {r.verdict for r in rep.rows}
    if verdicts & {"EXPOSED", "STALE"}:
        return 1
    if "UNKNOWN" in verdicts:
        return 3
    return 0


# --------------------------------------------------------------------------
# Self-test (check #47): one mutation per READS key, each driven red
# --------------------------------------------------------------------------

_BASE_WF = """\
on:
  push:
  workflow_dispatch:
    inputs:
      os:
        type: choice
        options: [ubuntu-latest, windows-latest]
jobs:
  s:
    runs-on: ubuntu-latest
    steps: [{run: echo}]
  l:
    runs-on: [ubuntu-24.04]
    steps: [{run: echo}]
  m:
    strategy:
      matrix:
        platform: [ubuntu-latest, macos-latest]
        include:
          - platform: windows-latest
    runs-on: ${{ matrix.platform }}
    steps: [{run: echo}]
  j:
    runs-on: ${{ fromJSON('["ubuntu-latest"]') }}
    steps: [{run: echo}]
  c:
    runs-on: ${{ github.ref == 'refs/heads/main' && 'ubuntu-latest' || 'windows-latest' }}
    steps: [{run: echo}]
  i:
    runs-on: ${{ inputs.os }}
    steps: [{run: echo}]
  g:
    runs-on: ubuntu-latest
    steps: [{run: echo}]
  ml:
    strategy:
      matrix:
        r: [ubuntu-latest]
    runs-on: {labels: '${{ matrix.r }}'}
    steps: [{run: echo}]
  call:
    uses: ./.github/workflows/callee.yml
"""
_PRT_WF = """\
on:
  pull_request_target:
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.head.sha }}"
  call:
    uses: ./.github/workflows/callee.yml
"""
_CALLEE_WF = """\
on: workflow_call
jobs:
  inner:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
_HOSTED_CALLEE_WF = """\
on: workflow_call
jobs:
  inner:
    runs-on: ubuntu-latest
    steps: [{run: echo}]
"""
# A condition-3 finding the fixture ALLOWLIST accepts: workflow_run on the pool.
_PROBE_WF = """\
on:
  workflow_run:
    workflows: [ci]
    types: [completed]
jobs:
  probe:
    runs-on: [self-hosted, qontinui]
    steps: [{run: echo}]
"""
# A public repo's ordinary job on the shared pool's `qontinui` label: a passing
# POOL row since condition 2 was withdrawn.
_POOL_WF = """\
on: pull_request
jobs:
  pool:
    runs-on: [self-hosted, qontinui]
    steps: [{run: echo}]
"""
_WORKFLOW_RUN_WF = """\
on:
  workflow_run:
    workflows: [ci]
    types: [completed]
jobs:
  w:
    runs-on: ubuntu-latest
    steps: [{run: echo}]
"""
_FIXTURE_ALLOW = (Allow("pub", ".github/workflows/probe.yml", "probe", KIND_PRIV_SH, "fixture",
                        triggers=frozenset({"workflow_run"})),)


def _fixture():
    # `pub` meets condition 1 and uses the pool; `pub2` has a WEAKER approval
    # policy and nothing reaching it, so any runs-on read that newly finds a
    # self-hosted runner there makes it reachable and reddens condition 1.
    tree = {
        "pub": {
            ".github/workflows/prt.yml": _PRT_WF,
            ".github/workflows/callee.yml": _CALLEE_WF,
            ".github/workflows/probe.yml": _PROBE_WF,
            ".github/workflows/pool.yml": _POOL_WF,
            ".github/workflows/wr.yml": _WORKFLOW_RUN_WF,
        },
        "pub2": {
            ".github/workflows/ci.yml": _BASE_WF,
            ".github/workflows/callee.yml": _HOSTED_CALLEE_WF,
        },
        "priv": {".github/workflows/sh.yml": _PROBE_WF},
    }
    settings = ({"pub": REQUIRED_APPROVAL_POLICY, "pub2": "first_time_contributors"},
                {"pub": [("pub-wsl", ["self-hosted", "Linux", "qontinui"])], "pub2": []},
                frozenset())
    return (tree, {"pub": True, "pub2": True, "priv": False}, _FIXTURE_ALLOW, {}, settings)


def _green(fx) -> bool:
    tree, public, allow, prs, (approval, runners, org_groups) = fx
    src = MemSource(tree, public, prs, org_census=True, approval=approval, runners=runners,
                    org_groups=org_groups)
    return exit_code(run(src, None, allow)) == 0


def _sub(fx, path: str, old: str, new: str, repo: str = "pub"):
    tree, public, allow, prs, approval = fx
    t = {r: dict(f) for r, f in tree.items()}
    assert old in t[repo][path], f"fixture drift: {old!r} not in {repo}:{path}"
    t[repo][path] = t[repo][path].replace(old, new, 1)
    return (t, dict(public), allow, prs, approval)


def _mutate(fx, key: str):
    ci = ".github/workflows/ci.yml"
    tree, public, allow, prs, approval = fx

    def ci_sub(old: str, new: str):
        return _sub(fx, ci, old, new, repo="pub2")

    if key == "runs-on-string":
        return ci_sub("  s:\n    runs-on: ubuntu-latest", "  s:\n    runs-on: qontinui")
    if key == "runs-on-list":
        return ci_sub("runs-on: [ubuntu-24.04]", "runs-on: [self-hosted, ubuntu-24.04]")
    if key == "runs-on-group":
        return ci_sub("  g:\n    runs-on: ubuntu-latest", "  g:\n    runs-on: {group: pool}")
    if key == "runs-on-matrix":
        return ci_sub("- platform: windows-latest", "- platform: [self-hosted, qontinui]")
    if key == "runs-on-fromjson":
        return ci_sub("""fromJSON('["ubuntu-latest"]')""", """fromJSON('["self-hosted"]')""")
    if key == "runs-on-expression":
        return ci_sub("|| 'windows-latest' }}", "|| github.event.inputs.runner }}")
    if key == "prt-checkout-ref":
        return _sub(fx, ".github/workflows/prt.yml", "- uses: actions/checkout@v4",
                    "- uses: actions/checkout@v4\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}")
    if key == "prt-run-checkout":
        return _sub(fx, ".github/workflows/prt.yml", """run: echo "${{""", """run: gh pr checkout 1; echo "${{""")
    if key == "prt-reusable-callee":
        return _sub(fx, ".github/workflows/callee.yml", "- uses: actions/checkout@v4",
                    "- uses: actions/checkout@v4\n        with: {ref: '${{ github.event.pull_request.head.ref }}'}")
    if key == "merge-commit-ref":
        return _sub(fx, ".github/workflows/prt.yml", "- uses: actions/checkout@v4",
                    "- uses: actions/checkout@v4\n        with: {ref: '${{ github.event.pull_request.merge_commit_sha }}'}")
    if key == "comment-trigger-checkout":
        t = {r: dict(f) for r, f in tree.items()}
        t["pub"][".github/workflows/cmd.yml"] = (
            "on: issue_comment\njobs:\n  c:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: gh pr checkout ${{ github.event.issue.number }}\n")
        return (t, public, allow, prs, approval)
    if key == "indirect-checkout-ref":
        return _sub(fx, ".github/workflows/prt.yml", "- uses: actions/checkout@v4",
                    "- uses: actions/checkout@v4\n        with: {ref: '${{ steps.pr.outputs.sha }}'}")
    if key == "hosted-label-set":
        return ci_sub("runs-on: [ubuntu-24.04]", "runs-on: [ubuntu-24.04-qontinui]")
    if key == "reusable-local-missing":
        return ci_sub("uses: ./.github/workflows/callee.yml", "uses: ./.github/workflows/missing.yml")
    if key == "allowlist-premise":
        return _sub(fx, ".github/workflows/probe.yml", "on:\n  workflow_run:", "on:\n  pull_request:\n  workflow_run:")
    if key == "census-completeness":
        return (tree, public, allow + (Allow("ghost", ".github/workflows/x.yml", "x", KIND_RUNS_ON, "f", frozenset()),), prs, approval)
    if key == "reusable-remote":
        return ci_sub("uses: ./.github/workflows/callee.yml", "uses: qontinui/other/.github/workflows/x.yml@main")
    if key == "workflow-parse":
        return ci_sub("jobs:\n", "jobs: [unclosed\n")
    if key == "repo-visibility":
        return (tree, {**public, "priv": True}, allow, prs, approval)
    if key == "allowlist":
        return (tree, public, (), prs, approval)
    if key == "allowlist-stale":
        return (tree, public, allow + (Allow("pub", ".github/workflows/gone.yml", "x", KIND_RUNS_ON, "f", frozenset()),), prs, approval)
    if key == "open-pr-overlay":
        return (tree, public, allow, {"pub": [OpenPR(7, "deadbeef00", {
            ".github/workflows/new.yml": "on: workflow_run\njobs:\n  x:\n    runs-on: [self-hosted]\n"})]}, approval)
    if key == "privileged-trigger-self-hosted":
        return _sub(fx, ".github/workflows/prt.yml", "runs-on: ubuntu-latest", "runs-on: [self-hosted, qontinui]")
    if key == "workflow-run-self-hosted":
        return _sub(fx, ".github/workflows/wr.yml", "runs-on: ubuntu-latest", "runs-on: [self-hosted, qontinui]")
    if key == "privileged-reusable-runner":
        return _sub(fx, ".github/workflows/callee.yml", "runs-on: ubuntu-latest", "runs-on: [self-hosted, qontinui]")
    if key == "runs-on-mapping-labels":
        # The baseline is green only because the mapping's labels expression is
        # RESOLVED over a hosted matrix; read literally it is a custom label.
        return ci_sub("        r: [ubuntu-latest]\n", "        r: [ubuntu-latest, self-hosted]\n")
    if key == "fork-approval-setting":
        return (tree, public, allow, prs, ({**approval[0], "pub": "first_time_contributors"}, approval[1], approval[2]))
    if key == "org-runner-group-reach":
        return (tree, public, allow, prs, (approval[0], approval[1], None))
    if key == "fork-approval-registered-runner":
        # No pub2 workflow uses the pool; only the registration makes it reachable.
        return (tree, public, allow, prs, (approval[0], {**approval[1], "pub2": [("x", ["self-hosted", "Linux"])]},
                                           approval[2]))
    return None


_KEYS_EXERCISED = 0


def self_test() -> list[str]:
    global _KEYS_EXERCISED
    failures, _KEYS_EXERCISED = mutation_selftest(READS, _fixture(), _mutate, _green)
    if _KEYS_EXERCISED != len(READS):
        failures.append(f"keys_exercised={_KEYS_EXERCISED} of {len(READS)} declared")
    return failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--source", choices=("github", "git", "dir"), default="github")
    ap.add_argument("--root", type=Path, help="workspace root (git) or fixture root (dir)")
    ap.add_argument("--ref", action="append", default=[], metavar="REPO=REV",
                    help="pin one repo to a rev (git, github sources)")
    ap.add_argument("--repos", help="comma-separated repo list (default: every public repo)")
    ap.add_argument("--no-prs", action="store_true", help="skip the open-PR scan (github source)")
    ap.add_argument("--json", action="store_true", help="emit the rows as JSON")
    ap.add_argument("--selftest", action="store_true", help="run the self-test only, then exit")
    args = ap.parse_args(argv)

    # The self-test runs before every scan: a detector that no longer reddens
    # on its own declared inputs must not be asked about the fleet.
    st = self_test()
    banner = scope_banner(CHECK_ID, READS, UNIVERSE)
    if st:
        print("SELF-TEST FAILED -- nothing was scanned:", file=sys.stderr)
        for line in st:
            print(f"  {line}", file=sys.stderr)
        print(banner)
        return 2
    if args.selftest:
        print(f"self-test OK: mutation loop keys_exercised={_KEYS_EXERCISED} of {len(READS)} "
              "declared inputs, each driven to a red verdict")
        print(banner)
        return 0

    refs = {}
    for spec in args.ref:
        if "=" not in spec:
            ap.error(f"--ref wants REPO=REV, got {spec!r}")
        k, v = spec.split("=", 1)
        refs[k] = v
    repos = [r for r in args.repos.split(",") if r] if args.repos else None
    if args.source in ("git", "dir") and not args.root:
        ap.error(f"--source {args.source} needs --root")
    if args.source == "git" and not repos:
        ap.error("--source git needs --repos (each named repo is treated as public)")
    if args.source == "dir":
        src: Source = DirSource(args.root)
    elif args.source == "git":
        src = GitSource(args.root, repos or [], refs)
    else:
        src = GitHubSource(refs)

    rep = run(src, repos, ALLOWLIST, scan_prs=not args.no_prs)
    if args.json:
        print(json.dumps([r.__dict__ for r in rep.rows] + [{"census": c} for c in rep.census], indent=1))
    else:
        print(render(rep))
    print(banner)
    code = exit_code(rep)
    count = {v: sum(r.verdict == v for r in rep.rows) for v in ("EXPOSED", "STALE", "UNKNOWN", "WARN", "ALLOWED", "POOL")}
    # WARN does not fail the run, but an OK that hides it would be a silent pass.
    summary = {0: "WARN" if count["WARN"] else "OK", 1: "FAIL", 3: "UNKNOWN"}[code]
    print(f"RESULT: {summary} ({count['EXPOSED']} EXPOSED, {count['STALE']} STALE, "
          f"{count['UNKNOWN']} UNKNOWN, {count['WARN']} WARN, {count['ALLOWED']} ALLOWED, "
          f"{count['POOL']} POOL, {len(rep.rows)} rows)")
    return code


def _main_guarded() -> int:
    try:
        return main()
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001 -- a crash is UNKNOWN, never a FAIL
        print(f"UNKNOWN  the check crashed: {type(e).__name__}: {e}")
        print("RESULT: UNKNOWN (crashed -- no verdict)")
        return 3


if __name__ == "__main__":
    sys.exit(_main_guarded())
