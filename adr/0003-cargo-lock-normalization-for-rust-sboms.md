# ADR 0003: Cargo.lock Normalization for Rust Package SBOMs

**Date:** 2026-12-10
**Status:** Accepted
**Relates to:** [PR #299](https://github.com/konflux-ci/rpmbuild-pipeline-environment-container/pull/299),
[rpmbuild-pipeline#360](https://github.com/konflux-ci/rpmbuild-pipeline/issues/360),
[rpmbuild-pipeline#361](https://github.com/konflux-ci/rpmbuild-pipeline/pull/361)
**Follow-up:** [#303](https://github.com/konflux-ci/rpmbuild-pipeline-environment-container/issues/303)

## Context

The pipeline generates per-RPM SBOMs by extracting the built RPMs and the SRPM
into a tree and running Syft over it (`extract-rpms` → `run-syft`).  Syft's
cargo support reads every `Cargo.lock` it finds.  For Rust packages this
produces an SBOM that does not describe the RPM:

1. **The SRPM's `Cargo.lock` is unpatched.**  The extracted SRPM holds the
   `Source0` tarball contents.  `%prep` is never run and spec patches are never
   applied, so a `Cargo.lock` shipped in `Source0` lists the crate versions
   *before* the package's own patches — including versions the maintainer
   patched away.

2. **Vendored crates carry their own lockfiles.**  `cargo vendor` leaves a
   `Cargo.lock` inside each vendored crate directory.  Cargo itself ignores
   these for consumers, but Syft does not: it reports each one as a separate
   dependency set.

### Evidence

Measured on `rust-rpm-sequoia` 1.10.3-0.4
([rpmbuild-pipeline#360](https://github.com/konflux-ci/rpmbuild-pipeline/issues/360)):

| Metric | Before | After |
|---|---|---|
| Packages in SBOM | 7,796 | 617 |
| Distinct cargo packages | 2,043 | 290 |
| SBOM size | 14.8 MB | 1.1 MB |
| Syft peak memory | 288 MiB | 192 MiB |

Of roughly 7,470 cargo entries, 7,178 came from lockfiles under
`vendor/<crate>/`.  `sequoia-openpgp` appeared as 2.4.0, 2.4.1 **and** 2.5.0
although only 2.5.0 shipped.  An SBOM that claims the RPM contains
`sequoia-openpgp` 2.4.0 is not merely noisy — it produces false positives in
vulnerability scanning and misstates what was actually delivered.

### The authoritative source already exists

Fedora/RHEL Rust packaging makes the built RPMs declare exactly what they
bundle, via `bundled(crate(NAME)) = VERSION` provides generated from the real,
post-patch build.  That data is already in the artifacts the pipeline just
built; nothing needs to be re-resolved or re-downloaded.

## Decision

Add `python_scripts/normalize_cargo_lock.py`, which rewrites the `Cargo.lock`
files **in the extracted source tree** so they list exactly the crates the
built RPMs declare bundling.  A pipeline step runs it between `extract-rpms`
and `run-syft`.

### Derive the crate list from RPM provides, not from the sources

The script runs `rpm -qp --provides` over every binary RPM in the results
directory (skipping `*.src.rpm`), parses `bundled(crate(NAME)) = VERSION`, and
takes the union.  This is the only input that reflects the patched, built
reality.

RPM spells a pre-release with `~` (`0.6.0~rc.8`) where Cargo.lock uses `-`
(`0.6.0-rc.8`), so versions are translated on the way in.

### Replace every lockfile below each `*.src` tree with one generated lockfile

For each `*.src` directory under the extracted root, all `Cargo.lock` files
beneath it are deleted and a single generated `Cargo.lock` is written at the
top.  Deleting the vendored lockfiles — rather than only fixing the top-level
one — is the point: they are the source of ~96% of the bogus entries, and Syft
would otherwise still read them.

Writing is ordered for safety: the new content goes to `Cargo.lock.bundled`
first and is `os.replace()`d into position only after the removals succeed, so
a failure partway through cannot leave the tree with no lockfile at all.

### Recover `source` and `checksum` from the original lockfiles

A lockfile reduced to name and version loses the registry `source` and the
`checksum`, which downstream consumers use for provenance and integrity.  Before
the originals are removed they are parsed with `tomllib`, and for each
`(name, version)` the `source` and `checksum` are carried into the generated
entry.

When the same crate version appears in several lockfiles, an entry **with** a
checksum wins over one without; otherwise the first in sorted path order is
kept.  A lockfile that is not valid TOML is skipped with a warning — the
metadata is a best-effort enrichment and must not block normalization.

On `rust-rpm-sequoia` 1.10.3 this recovers both fields for 284 of the 290
bundled crates.  The remaining 6 are not present at that exact version in any
original lockfile (they were patched to a different version) and are emitted
with name and version only — which is correct: we must not attach a checksum
from a version that is not the one shipped.

### A standalone script in this repo, not an inline pipeline step

The first implementation
([rpmbuild-pipeline#361](https://github.com/konflux-ci/rpmbuild-pipeline/pull/361))
embedded the logic in a Tekton step's shell/Python body.  It was closed in
favour of this script.  Reviewer rationale: a script in the environment
container is unit-testable, lintable, and reviewable on its own, and reduces
the pipeline change to a one-line invocation.  This matches the repository's
existing convention (`python_scripts/` + `tests/`) and `CONTRIBUTING.md`.

### Raise errors; let the caller decide severity

The script does not swallow failures.  A failing `rpm -qp` propagates
(`subprocess.CalledProcessError`) and the extracted sources are left untouched.
The policy question — whether a Rust SBOM problem should fail the build or only
warn — belongs to the pipeline, which wraps the call accordingly, not to the
script.

### No bundled provides means no change

If no binary RPM declares a `bundled(crate(...))` provide, the script logs and
returns without touching anything.  Non-Rust packages, and Rust packages built
without the bundled-provides generator, are therefore unaffected.  This makes
the step safe to run unconditionally for every package.

### Only the extracted copy is modified

The built RPMs and the SRPM are never altered — only the throwaway tree that
exists to feed Syft.  Nothing that is shipped or imported into Koji changes.

## Consequences

- Rust SBOMs describe the crates actually bundled in the RPM.  On the reference
  package, 7,796 reported packages drop to 617 and false entries such as
  `sequoia-openpgp` 2.4.0 disappear.
- Downstream SBOM merging, validation and vulnerability scanning get
  dramatically smaller inputs; Syft's peak memory falls by about a third.
- The dependency *graph* is still flat.  The generated lockfile is a list of
  crates, not a resolved tree with `dependencies` edges — `bundled(crate(...))`
  provides carry no edge information.  This is accepted as a correct-but-coarse
  answer, and is strictly better than the previous incorrect-and-huge one.
- `source`/`checksum` are preserved on a best-effort basis.  A crate whose
  shipped version appears in no original lockfile is listed with name and
  version only.
- The extracted tree no longer reflects the on-disk layout of the SRPM for Rust
  packages.  Anything else reading that tree after this step sees the
  normalized lockfile.  Today only Syft runs after it.
- Rust-only scope.  Other vendoring ecosystems with the same class of problem
  are tracked separately.
- Covered by 13 unit tests in `tests/test_normalize_cargo_lock.py` (parsing,
  TOML escaping, metadata recovery and precedence, binary-vs-source RPM
  selection, no-op paths, and error propagation leaving sources intact).

## Alternatives considered

- **Run `%prep` and read the patched `Cargo.lock`.**  Rejected: it needs the
  full build environment and build dependencies in the SBOM step, is slow, and
  still misses crates injected by the build rather than by the lockfile.
- **Make Syft ignore `vendor/**/Cargo.lock`.**  Rejected: it fixes the vendored
  noise (~96% of entries) but not the unpatched `Source0` lockfile, which is
  the correctness problem rather than the volume problem.
- **Generate the SBOM directly from the provides, bypassing Syft's cargo
  support.**  Rejected: it would duplicate Syft's cargo PURL and component
  construction and diverge from it over time.  Feeding Syft a correct lockfile
  keeps one code path.
- **Wait for Cargo's native SBOM precursor.**  This is the right long-term
  answer and is tracked in
  [#303](https://github.com/konflux-ci/rpmbuild-pipeline-environment-container/issues/303),
  but it requires distributions to adopt an unstable Cargo feature first.  As
  the reviewer put it: not optimal, but worth doing now.
