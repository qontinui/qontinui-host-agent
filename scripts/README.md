# scripts/

Every file here except this README is a **verbatim copy** of a file in the
fleet's configuration repository (qontinui-claude-config, "ccfg"). Do not edit
them here: re-sync by copying the file again and checking that
`git hash-object <file>` equals the blob id below. Provenance lives in this
README, not in the files, so the copies stay byte-identical.

Copied from ccfg `origin/main` at `e89c3dc271f36138736e10433ea9ae5ced85810b`:

| File | ccfg path | Blob |
|------|-----------|------|
| `route-ci-lane.py` | `scripts/route-ci-lane.py` | `c67b16e79f3bfaa9b92cd5e1702aa8e03e818c83` |
| `lint-public-repo-runner-exposure.py` | `scripts/lint-public-repo-runner-exposure.py` | `aa2bba7b370582cf8a6e9192e83e0d1ed5667610` |
| `detector_reach/__init__.py` | `scripts/detector_reach/__init__.py` | `2abfcecbd4a79a2b67ec283dc1f995431e593e7b` |

- `route-ci-lane.py` decides whether a CI leg runs on the self-hosted pool or on
  GitHub's hosted floor. `.github/workflows/ci.yml` (`route` job) calls it.
- `lint-public-repo-runner-exposure.py` is the trust-boundary check for public
  repositories. ccfg runs it hourly across the org; `ci.yml`
  (`runner-exposure` job) runs it against this repository's own workflows with
  `--source dir`. It imports `detector_reach`, which is why that package's
  `__init__.py` is copied too (the lint uses nothing else from it). Its
  optional `lib/git_scope.py` import has an in-file fallback and is not copied.

Run the lint locally from the repository root:

```bash
root="$(mktemp -d)"; ln -s "$PWD" "$root/qontinui-host-agent"
python3 scripts/lint-public-repo-runner-exposure.py --source dir --root "$root"
```

It needs PyYAML. A `WARN` row for the fork-approval policy is expected locally:
that policy needs administration read, which only the hourly scan has.
