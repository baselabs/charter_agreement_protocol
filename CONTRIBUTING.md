# Contributing

<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

CAP is a verification protocol, so most changes touch its contract: what a
verifier accepts, what it rejects and what it reports. This guide covers how
to set up, what `mix quality` checks, how the pinned TypeScript verifier
works, how to change the corpus or the specification, and what every change
needs before it lands. Use it to prepare a change or qualify a release.

Contributions are licensed under Apache-2.0, as section 5 of the license describes, and
every commit carries a Developer Certificate of Origin sign-off (`git commit -s`). See
IPR.md.

Qualification CI runs all compiling and testing for this repository.
Maintainers advance the default branch through the landing tool after
qualification. See [Releasing](#releasing) for publication and tags.

## Setup

You need:

- **Runtimes.** See [compatibility](documentation/reference/compatibility.md).
  The repository pins development runtimes in `.tool-versions` and checks
  the running OTP major in `config/config.exs`. The verifier-source gate
  resolves the Node executable behind version-manager shims.
- **Python 3.11 or newer with PyYAML installed**, as `python3` for `mix ci`.
- **git with full history and tags.** `mix historical.check` reads the
  corpora of earlier releases from their tags, so a shallow clone fails.
- **Network access** the first time you run the tests: they fetch the
  pinned TypeScript verifier source from GitHub (see below).

macOS and Linux are supported. On Windows, use WSL2.

Check that your runtime can verify every registered algorithm:

```console
$ mix deps.get
$ mix run --no-start -e 'for r <- CharterAgreementProtocol.capabilities().algorithms, do: IO.puts("#{r.name} #{r.verifiable}")'
EdDSA true
Ed25519 true
ML-DSA-44 true
ML-DSA-65 true
ML-DSA-87 true
```

A `false` row means this runtime could not verify that algorithm's pinned
test vector: the runtime does not offer the algorithm, or it offers it but the
check fails. For ML-DSA, check which crypto library OTP links
(`:crypto.info_lib/0`) and whether its
provider is enabled.

The Elixir range in `mix.exs`, the supported OTP set in `config/config.exs`,
`.tool-versions` and the CI matrix change together, in one commit. The
reasons are in the
[supported-toolchain design record](docs/adr/0006-supported-otp-set.md)
and the
[dependency-currency design record](docs/adr/0005-dependency-currency-gate.md).

## Running the checks

`mix gate` runs before any compilation of CAP. It checks formatting, the
Hex file declaration, locked dependencies, unused locks, Hex and MixAudit
advisories, dependency currency, Credo lint, the toolchain reader, workflow
syntax and Git history for secrets. It compiles only the dependency tools.
The GitHub-hosted gate uses the pinned tools and a full-history checkout.

`mix ci test/path/to/example_test.exs` runs the same gate, prepares the
proof build and runs the selected ExUnit files or directories. For edits
that change a separate proof, add its task using Mix's `do` syntax, such as
`MIX_ENV=test mix do ci test/conformance + conformance.verify`. The covering
command describes the checks for qualification on GitHub-hosted runners.

`mix quality` runs the complete Mix proof battery for one runtime.
Qualification shares the build and pinned verifier source across parallel
jobs in each of the two toolchain lanes declared in `.tool-versions`.
ExUnit exports line coverage, and a separate job checks the 100% floor and
retains the HTML report on failure. Each mutation shard checks its own
scratch baseline before applying the mutation.

| Proof | What it checks |
| --- | --- |
| `proof.setup` | CAP compiles without warnings and the pinned TypeScript verifier is available |
| `test --cover --seed 42` | the suite passes and reaches 100% coverage (test fixtures and the CLI excluded) |
| `conformance.verify` | the corpus passes, regenerates byte for byte, and `spec/requirements.md` matches the requirement map |
| `historical.check` | earlier release corpora produce the certified verdicts except for documented changes |
| `historical.reverse` | the published verifier handles the current corpus according to the compatibility ledger |
| `conformance.mutations` | each named mutation makes an assertion fail after its baseline passes |
| `verifier.agreement` | both verifiers produce byte-identical reports on the repository and packaged corpora |
| `differential.check` | both JSON decoders agree on freshly generated inputs |
| `dialyzer` | the type specs are consistent |
| `docs --warnings-as-errors` | the HexDocs build resolves its references without warnings |
| `release.candidate` | the Hex declaration, archive, release metadata and identity pins agree |

`verifier.agreement` and `differential.check` also run a deliberately broken
copy of the TypeScript source and require the comparison to fail.

Every runtime install refuses version drift. Qualification starts only on
`kci/**` pushes, including documentation changes. `qualified` requires every
job to succeed before the maintainers' landing tool advances the default
branch.

## The pinned TypeScript verifier

The second implementation lives in its own repository,
[charter_agreement_protocol_typescript](https://github.com/baselabs/charter_agreement_protocol_typescript),
and the npm package `@charter-agreement-protocol/verifier` is built from it.
`priv/verifier-source.json` names the repository and the exact commit this
repository's cross-implementation checks run against:

```json
{"commit":"<40-character SHA>","repository":"https://github.com/baselabs/charter_agreement_protocol_typescript.git"}
```

`mix verifier.source` fetches that commit and extracts it into
`_build/verifier-source/`. It refuses the pin unless:

- the commit is on the TypeScript repository's `main` branch as fetched from
  GitHub (a commit only in a local checkout is not enough, because CI cannot
  see it);
- the newest pin change moves forward: the pin descends from the newest
  committed pin, and that one from the pin before it on the first-parent
  history, so a committed backward pin fails in its own CI run and a later
  forward commit repairs it (this needs a full clone);
- every extracted file matches the pinned commit's tree.

`mix verifier.source --cached` skips the fetch and uses the local cache. A
checkout at `../charter_agreement_protocol_typescript` supplies objects
when present. Every check that runs the TypeScript code refuses a tree built
from a different pin.

The file ships in the Hex package, so anyone can tie this release to the
TypeScript source it was checked against. The TypeScript source itself does
not ship.

## Changing the corpus or the specification

Follow [Record the identities](#record-the-identities) for changes to the
corpus, registry, specification or package. Add a specification change to
[the specification changelog](spec/changelog.md).

## Source mutations

`scripts/check_conformance_mutations.exs` holds a list of named mutations.
Each one replaces one exact line in `lib/` with a broken version, in a
scratch copy of the repository, and names the test command that must then
fail. The script first checks that the command passes on the unmodified
copy, so a mutation only counts when the failure comes from the change. The
live tree is never modified.

To add one:

1. Add an entry with `name`, `path`, `from`, `to` and `command`. The `from`
   text must occur exactly once in the file, and `to` must differ from it;
   `scripts/seeded_mutation.exs` enforces both.
2. Add the name to `@mutation_names` in
   `test/architecture/release_gate_test.exs`.
3. Bind it to the requirement it protects in
   `lib/charter_agreement_protocol/requirement_map.ex` and render
   `spec/requirements.md`. `mix conformance.verify` fails if a mutation is
   bound to no requirement.

The [requirements matrix](spec/requirements.md) shows which mutation guards
each requirement.

## What every change needs

- **A test you have seen fail.** Every behavior change and every new check
  arrives with a test that fails without the change, for the reason the
  change addresses.
- **A mutation for new verification behavior.** Add a named mutation that
  breaks the new check and prove a test catches it.
- **Docs in the same change.** New public behavior lands with its guide
  section, its CHANGELOG entry and its API docs. Every technical statement in
  the docs must trace to the code, the corpus or a cited source.
- **Notebooks that still run.** If you change an API a notebook uses, run the
  notebook top to bottom before landing.

## Rules the code keeps, and the tests that hold them

The tests in `test/architecture/` enforce these rules. A change that breaks
one fails `mix test`.

- **CAP never authorizes.** No production identifier uses authorization or
  term-evaluation vocabulary (`non_authorizing_vocabulary_test.exs`,
  `term_evaluation_vocabulary_test.exs`), and every public module states its
  non-authorizing boundary in its docs (`public_contract_coverage_test.exs`).
- **No I/O in verification.** Production code uses only OTP `:crypto`.
  `runtime_purity_test.exs` scans the compiled modules and rejects
  filesystem, clock, calendar, shell and dynamic-dispatch calls everywhere
  except the conformance CLI, which reads corpus files. No module in `lib/`
  uses the network, environment variables or the process dictionary either,
  though no test checks for those. Callers supply time, limits and keys.
- **No production dependencies.** Every Mix dependency is `only: [:dev,
  :test]` with `runtime: false` (`runtime_purity_test.exs`,
  `dependency_direction_test.exs`).
- **No signing custody.** Production code builds signing inputs and
  assembles a signature the caller supplies, and never holds a key
  (`signing_boundary_test.exs`).
- **Every public function has a spec** (`public_contract_coverage_test.exs`).
- **Every facts struct is built through one constructor**, which always
  adds the twelve `not_verified` items (`facts_construction_test.exs`).
- **Errors carry no values.** Every error uses a declared code, and every
  declared code is emitted somewhere; details are fixed, protocol-owned
  literals, never rejected input (`error_vocabulary_test.exs`).
- **No version tokens in identifiers.** No `V2Decoder`, `priv/v1/`,
  `decode_v2`, or similar in any path, module, function, atom, struct key or
  test name. The [versioning design record](docs/adr/0001-no-versioning-rule.md)
  defines the package source identity that `identifier_naming_test.exs` checks.
- **Every normative statement has a requirement ID.** Each sentence in
  `spec/core.md` with an uppercase keyword (MUST, SHOULD, MAY and the rest)
  carries a `CAP-...` identifier bound in the requirement map
  (`normative_spec_test.exs`).

## Package contents

The shipped archive is an explicit list in `mix.exs` (`package: [files:
...]`): the code, the conformance corpus, the release metadata, the verifier
pin and named documents. Tests, scripts and environment files never ship. If
you add a public document, add it to that list and to the docs `extras`;
`mix release.candidate` checks the unpacked archive's exact file list either
way.

## Working against a sibling repository

To try a local change in a dependency such as `agent_blueprint_protocol`,
point it at a local `path:` in your working tree. `mix quality` fails while
it is there: `mix package.check` reads the dependency list from the
working tree and rejects `path:` and `git:` dependencies. Switch it back
before running the full check or committing.

## Commits and pull requests

Changes land on `main` through the maintainers' landing tool after qualification; open a pull
request against `main` for review. Stage explicit
paths (not `git add .` or `-A`), and say what changed and why in the commit
body. `mix quality` passes on the exact tree you push.

## Security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).

## Releasing

Use these steps to qualify the Hex and documentation archives, publish their
exact bytes and verify what the registry serves. The
[release design record](docs/adr/0002-conformance-release-candidate.md)
explains the evidence behind the checks.

### Record the identities

Do this whenever the corpus, the extension registry, the specification, the
shipped file list or any shipped file changes. Run the steps in this order:
the last one hashes every shipped file, so it has to see the final bytes.

1. **Corpus.** Change `scripts/generate_conformance_corpus.exs` (and the
   class floor in `lib/charter_agreement_protocol/conformance/corpus.ex` if a
   surface needs a new class), then run

   ```console
   $ mix run scripts/generate_conformance_corpus.exs
   ```

   It rewrites the case files and `priv/conformance/index.json` and prints the
   corpus digest. The generator is the source of truth: `mix
   conformance.verify` regenerates the corpus in a scratch directory and
   fails if a byte differs. To re-index case files without regenerating them,
   run `mix run --no-start scripts/record_conformance_index.exs`. Print the
   index SHA-256 (the SHA-256 of the exact `index.json` bytes) with:

   ```console
   $ mix run --no-start -e 'IO.puts(CharterAgreementProtocol.Conformance.Report.index_identity(File.read!("priv/conformance/index.json")))'
   ```

2. **Index SHA-256 pins.** Run `mix run --no-start scripts/record_conformance_identity.exs`.
   The script records the new index SHA-256 in
   `@certified_index_sha256_base64url` in
   `lib/charter_agreement_protocol/conformance/cli.ex` and in `@index_sha` in
   `test/architecture/release_metadata_test.exs`. It also updates the
   conformance guide identity table from the live data.

3. **Requirements matrix.** Update the evidence in
   `lib/charter_agreement_protocol/requirement_map.ex` for any new corpus
   cell or mutation, then run `mix run scripts/render_requirements.exs` to
   rewrite `spec/requirements.md`.

4. **Compatibility row.** The live corpus digest is recorded in release
   metadata during development. Qualification compares a released version's
   compatibility row against the corpus at its release tag. For a version
   without a release tag, qualification checks its row against the live corpus.
   For a new package version, update
   `lib/charter_agreement_protocol/release_identity.ex` so the row for the
   new version carries the live corpus digest as `census_digest`.
   - No verdict changed: keep `@verification_semantics`. If the corpus
     changed, open a new row for the release with an empty `transitions`
     list.
   - A verdict changed: raise `@verification_semantics`, open a new row, and
     list each transition with its class and direction. If a case in a
     frozen corpus changes verdict, add it to the allowlist in
     `scripts/check_historical_differential.exs`.

5. **TypeScript verifier pin.** The cross-implementation checks run the
   TypeScript verifier at the commit in `priv/verifier-source.json`. When the
   corpus or registry moves, move the pin:
   1. In the
      [TypeScript repository](https://github.com/baselabs/charter_agreement_protocol_typescript),
      copy `priv/conformance/` into its `conformance/` directory byte for
      byte, set `CERTIFIED_INDEX_SHA256_BASE64URL` and
      `CERTIFIED_REGISTRY_DIGEST` in `core.ts`, and record the canonical
      Elixir corpus commit. Run the native and browser suites on the
      copied bytes through the maintainers' landing tool.
   2. Here, set `commit` in `priv/verifier-source.json` to that commit. It
      must be on the TypeScript repository's `main` as fetched from GitHub,
      and it must descend from the current pin.
   3. Run `mix verifier.source` to rebuild `_build/verifier-source/`.
   4. Run `mix verifier.agreement`. Its certified-index drift mutation derives
      the original digest from the live pin and must fail against the altered copy.

6. **Documentation identity table.** `scripts/check_release_candidate.exs`
   requires the index SHA-256, corpus digest, registry digest and
   specification digest to appear in each page in its `pins` list, starting
   with the identity table in [the conformance reference](documentation/reference/conformance.md).
   Update those pages, the case counts in the identity table and in
   `site/index.html`, and the CHANGELOG entry. Any byte change under `spec/` moves the specification
   digest, so copy it after the last specification edit. Step 8 prints it as
   `spec_digest=`; if you take it from there, run step 8 again once the pages
   carry it.

7. **Version.** `@version` in `mix.exs` is the release version, and the
   compatibility row from step 4 lists it.

8. **Release metadata and content pin.** Run

   ```console
   $ mix run --no-start scripts/record_release_metadata.exs
   ```

   It writes `priv/release-metadata.json`, then builds and unpacks the
   archive and writes the content pin to `.release-archive.sha256`. Any later
   edit to a shipped file, a guide included, means running it again.

`priv/release-metadata.json` holds these members, each computed from the
code and the corpus:

| Member | Value |
| --- | --- |
| `format` | `charter-agreement-protocol-release-metadata` |
| `manifest_version` | the metadata schema version (`ReleaseIdentity.manifest_version/0`) |
| `package` | `charter_agreement_protocol` |
| `package_version` | `@version` from `mix.exs` |
| `verification_semantics_version` | `ReleaseIdentity.verification_semantics/0` |
| `compatibility` | every row of `ReleaseIdentity.compatibility/0` |
| `corpus_digest` | the corpus digest from `index.json` |
| `index_sha256_base64url` | the SHA-256 of the exact `index.json` bytes |
| `registry_digest` | the extension registry digest |
| `signature_algorithms` | every row of the signature algorithm registry |
| `signature_registry_digest` | the signature algorithm registry digest |
| `limits` | `default` and `maximum`, from `Limits.default/0` and `Limits.maximums/0` |
| `spec_digest` | the digest of every file under `spec/` |
| `verifier_runtime` | `node>=24.8` |
| `archive_is_publication_authorization` | `false` |

`mix release.candidate` fails if any member differs from the live value, or
if a member is added or removed.

The content pin in `.release-archive.sha256` is the SHA-256 over the unpacked
archive's files, sorted by path, leaving out `hex_metadata.config` (its file
list follows the filesystem's order). The tarball bytes differ between
operating systems, so the pin covers content instead. `mix
release.candidate` builds the archive twice, requires the two builds to match
byte for byte, and requires the content to match the pin.

### Qualify the commit

The maintainers' landing tool starts qualification CI for the full commit
on `kci/**`. It advances the default branch after `qualified` succeeds.
Every job listed under [running the checks](#running-the-checks) must succeed. Qualification
runs only on `kci/**` pushes, including documentation changes; default-branch
pushes, tags, pull requests and dispatches do not start another qualification.

### Records

- `CHANGELOG.md`: the `[Unreleased]` heading becomes the version and release
  date, in the same form as the earlier entries, and the entry describes
  every user-visible change.
- `spec/changelog.md` records every specification change. A change visible
  on the wire names its `protocol_revision` (see `spec/evolution.md`).
- [Verification errata](documentation/reference/compatibility.md#verification-errata)
  gets an entry if the release corrects a published verdict.

### Land the version commit

Stamp the changelog with the version and release date in the version commit,
and land the exact qualified tree through the maintainers' landing tool. Send one message through
the maintainers' release process with the repository, full commit, version,
what goes out, and the green `qualified` run. This completes release preparation.

`mix release.candidate` builds and inspects the archive and prints its content
pin and archive digest. The docs' `source_ref` names the release tag
`baselabs_charter_agreement_protocol-v<version>`. Source links resolve once
registry read-back succeeds and the release operator tags the commit.

### Publication

CI builds the package and HTML documentation from locked dependencies and
records the package, version and source commit in the docs archive's
`release.json`. The `qualified` check requires that build to pass. Its CI run
retains the two archives and their manifest for seven days.

With release authorization, the release operator dispatches `publish.yml` on
the default branch using the full qualified SHA as `release_commit`. The
upload job verifies the qualification run and archives, requires the package
to exist, and checks the version tag, stamped changelog and registry state.
It checks for an OTP application version collision across Hex repositories.

The upload job alone uses the `publish` environment and exchanges its
workload identity for a short-lived package-scoped token when Hex needs an
upload.

After approval of a held release or docs upload, dispatch again with the same
`release_commit` and the original CI run ID as `qualification_run`. Read-back
checks both served archives against the same qualification and requires
`release.json` to identify the dispatched commit. It exports those archives
and `SHA256SUMS` in `release-assets`. If the qualification has expired, a
fresh run can proceed only if its archives match any bytes Hex already serves.

After read-back, the release operator compares the package archive in
`release-assets` with Hex's checksum and creates the scoped tag and GitHub
release on the commit named by the served `release.json`. Consumers verify the
downloaded archives using `SHA256SUMS` and the registry's package checksum.
Never move a published tag or overwrite a release.

The static hub is a separate publication. The release operator dispatches
`pages.yml` on the default branch to stage and deploy the committed site.

### After publishing

From a clean directory, add the package as a dependency and run:

```console
$ mix run -e 'System.halt(CharterAgreementProtocol.Conformance.Cli.run(["--corpus", "deps/charter_agreement_protocol/priv/conformance"]))'
```

Exit status `0` means the published corpus loads, matches its pinned index
and agrees on every case. `System.halt/1` passes the CLI's status through; a
bare `mix run -e` would drop it. Record the Hex checksum next to the tag.

The signing tutorial and notebooks pin the latest published CAP and signer
pair until a matching signer release is available.

When the matching `charter_agreement_signer` release is on Hex, run [Produce and verify with
the signer](documentation/tutorials/produce-and-verify.md) and both notebooks in a clean
project with the exact dependency lines they show for the published pair. The docs tests
execute both tutorials and both notebooks against the CAP candidate checkout and the
matching signer release.

During coordinated preparation, `CAP_DOCS_SIGNER_PATH` can select the matching signer
source. CAS also executes its quickstart and third Livebook. Repeat with a fresh
`MIX_INSTALL_DIR` and no source overrides after publication to check the original Hex
install lines.

In the next change, add the scoped tag and its case count to the frozen-corpus
lists in `scripts/check_historical_differential.exs`, so later releases are
checked against it. Each older corpus keeps its published tag.

### Released identities never change

Nothing this runbook records is edited after publication: the corpus
identities, the metadata bytes and the content pin describe a released
artifact. A correction is a new release made through this same runbook. The
compatibility table classifies earlier releases; it never rewrites them.
