# Specification changelog

Independent record of revisions to the specification set (`core.md`,
`security-considerations.md`, `privacy-considerations.md`,
`registry-policy.md`, `evolution.md`, `schemas/`, and the generated
`requirements.md`). This record is independent of the package
changelog (`../CHANGELOG.md`): a package release ships a specification
revision, but a specification revision does not require a package
release.

## 2026-12-02 Verification contract and descriptor possession

Receipt verification requires a resolved signature and reports view forks
separately from its named revision's status. Claims decoding has its own
entry point. Signed facts expose compact digests and report issuer-time
ordering when the caller supplies an observation.

Revision 9 adds a proof of possession for every active descriptor key.
Descriptor history keeps common-prefix assent eligible and exposes
post-split branch positions. Callers may pin revision heads, minima, party
identity, and descriptor checkpoints.

## 2026-12-02 — guide locations

Editorial. Pointers to the implementation guides, the errata policy and
the ML-DSA design record name their current locations. No requirement,
schema or verdict changes.

## 2026-12-01 — conformance case file layout

Generated conformance files place one canonical case on each line. Readers
also accept the compact canonical bytes of frozen corpora.

## 2026-12-01 — receipt conflict and signed outcome

Receipt verification reports fork evidence for any receipt verified against a
forked chain view. The outcome preserves the issuer's signed claim verbatim.

## 2026-12-01 — governing queries and finishing recheck retained inputs

Governing queries re-verify the retained artifacts behind supplied chain
facts and return `invalid_type` when the facts disagree. Finishing
reproduces the supplied plan from its retained request before assembly.
The mutation `signing-finish-reproduction-skip` replaces
`signing-finish-profile-skip`, which reproduction makes equivalent to the
unmutated finisher.

## 2026-11-27 — receipt inspection

Inspection preserves a verified receipt's exact signed segments and reports
signature provenance, retained grant digest equality, and agreement with the
governing view. The browser and SDK expose the same inspection record.

## 2026-11-27 — signer scopes

Revision-8 descriptors can declare role and artifact-kind allowlists for
active key thumbprints. Scope follows the pinned descriptor, including the
predecessor for descriptor succession and the named accepted revision for
receipts. Outside acceptances and terminations remain signature facts and
contribute no eligible vote. Checked signing enforces the matching rule.
The 1.3.0 candidate records the cases in its verification semantics 7 row.

## 2026-11-25 — party quorums and assignments

- Revision 8 admits acceptance and termination quorums that count distinct
  eligible roles. Termination votes must agree on the governing revision,
  reason, and effective instant.
- A declared party assignment takes effect through a revision accepted by
  every party, including a marked acceptance from the departing party and
  an ordinary acceptance from the incoming party.
- A successor stays proposed until its immediate predecessor is accepted.
  A narrowed rule can admit predecessor roles, and a signed supersession
  requires a signed target, including in legacy histories.
- Receipt verification checks the issuing role's holder in the verified
  view. A bare revision-8 charter leaves signature and ownership unverified
  and cannot be used to prepare a receipt for signing.
- Chain verification checks descriptor histories in ascending party ID
  order. The TypeScript verifier preserves typed errors from roots, visits
  descendants in the same order as Elixir, validates acceptance compacts
  before checking duplicates, and uses the specified artifact-list check
  order for types and bounds.
- Set verification processes three or more histories before checking revision
  decoding, profile admission and vote validity. Shared cases record the
  typed errors that replace the earlier history count rejection.
- Shared cases pin integer-token precedence for quorum thresholds and the
  signature length, claims, and signature verification errors reached by
  revision-8 votes. Legacy duplicate-vote cases pin the later artifact's
  error across framing, claims, signature verification, profile, and limits.
- Bind the producer algorithm and revision pairs, artifact-list check order,
  and descriptor history order to their requirements.
- Express the legacy and revision-8 acceptance and charter claim shapes as
  closed alternatives in the bounded wire schema dialect. The verifier
  checks quorum role ordering, uniqueness, and bindings.

## 2026-11-25 — descriptor key commitments and publication

Revision 8 binds a successor's complete active key set and defines a bounded,
unsigned publication of the current and next descriptors. The current source
candidate, 1.3.0, records verification semantics 7.

## 2026-11-09 — editorial clarification for package 1.0.0

Clarify redacted display versus retained artifact fields, receipt-only-context
signature omissions, and when resource ceilings are checked. Correct an
evolution prose typo. No wire, corpus or verification-semantics change.

## 2026-10-14: Integer claims and runner inputs

State integer-token handling once under `CAP-JSON-integer-claims`, including
nested revision bindings. The case format defines kind/value type matching,
top-level limits and closed nested chain views. Add corpus cases for each
integer member and runner surface, plus named mutations for
`CAP-JSON-check-order` and `CAP-CHAIN-check-order`.

## 2026-10-14: 0.6.0 corpus and checks

Add 80 cases, for 243 total. The new case groups cover:

- Signing preparation for all four artifacts under Ed25519 and ML-DSA-65;
  exact final-size bounds; invalid algorithms, key lengths, key status,
  bytes and membership; successor descriptors and predecessor context;
  malformed sets and context types; retained context checks; unheld
  successors and termination refusals; revision-only and chain receipts;
  two-key receipt candidates; limits, profile and key check ordering;
  artifact, revision, descriptor and set profile scope; termination
  counterparty, party and revision profiles; strict set and receipt
  limits; unknown limits and profile members; raised string limits.
- Descriptor and signing key admission for both negative-zero encodings,
  non-canonical `y`, a key with no curve point and a mixed-order key;
  descriptor signatures with identity `R` and `R` with no curve point.
- Termination revision-claims mismatch, strict receipt-chain limits and
  unknown JSON limits members. Unknown option members use the constructor
  codes `invalid_limits` and `invalid_profile`. The receipt runner applies
  the supplied limits to its context and artifact.

The new source mutations are:

- `acceptance-lineage-code-revert`
- `ed25519-canonical-y-skip`
- `ed25519-list-only-admission`
- `ed25519-native-power-skip`
- `ed25519-r-check-skip`
- `provider-known-answer-rescue-skip`
- `provider-library-query-rescue-skip`
- `provider-runtime-query-rescue-skip`
- `receipt-caller-limits-skip`
- `retained-revision-fields-skip`
- `runner-option-member-code-revert`
- `signing-build-default-limits`
- `signing-context-type-skip`
- `signing-finish-default-limits`
- `signing-finish-profile-skip`
- `signing-finish-verify-skip`
- `signing-key-shape-skip`
- `signing-limits-order-skip`
- `signing-profile-order-skip`
- `signing-receipt-first-key-only`
- `signing-refusal-skip`
- `signing-retained-envelope-guard-skip`
- `signing-retained-lineage-guard-skip`
- `signing-retained-list-guard-skip`
- `signing-retained-shape-skip`
- `signing-runtime-cache-skip`
- `signing-runtime-support-invert`
- `signing-set-limits-skip`
- `signing-set-profile-narrow`
- `signing-set-profile-skip`
- `signing-shared-prepare-skip`
- `signing-snapshot-match-skip`
- `signing-strict-point-skip`
- `signing-termination-code-collapse`
- `signing-termination-profile-skip`
- `signing-unheld-code-collapse`
- `termination-context-code-revert`
- `termination-lineage-code-revert`

## 2026-10-13: Ed25519 key admission

State one Ed25519 decoding and small-order rejection rule for both the
public key and signature `R` in `core.md`. Mixed-order points remain
admitted. Add descriptor and signing cases for negative-zero encodings,
non-canonical `y`, a key with no curve point and a valid mixed-order key.
Add descriptor cases for identity `R` and `R` with no curve point. Mutations
remove the `R` check, relax canonical `y`, restore list-only admission and
replace native exponentiation with pure exponentiation.

## 2026-10-13: signing profile scope

The retained set check uses the full profile (every registered algorithm
and revision). The caller profile covers exactly the context and artifact
that public verification covers.

## 2026-10-13: pre-sign API

Add the CAP-SIGNING requirements for ordered preparation, caller limits,
key shape and membership, shared context preparation, runtime support,
finishing and malformed retained context handling. Add `signing.prepare`
to the certified corpus. Malformed caller-built contexts use `invalid_type`
consistently; verification semantics moves to 6 with recorded transitions.

## 2026-10-13: profile admission covers re-verified context

- `core.md` section 4: a call that re-verifies caller-supplied context
  applies the caller's profile to every artifact in it, the supplied
  revision first, then the descriptor history or artifact set, then the
  artifact itself; a revision-only receipt context still admits the
  receipt's envelope against the profile,
  [CAP-PROFILE-context-admission].
- The reference before 0.5.0 applied the profile only to the artifact under
  verification in standalone acceptance, termination and receipt calls, so
  a narrowed profile could pass a call whose context it excluded. Only
  calls given a narrowed profile change; under the full profile every
  verdict is unchanged [CAP-PROFILE-narrow-verification].
- The `party_descriptor.verify`, `acceptance.verify`, `termination.verify`
  and `receipt.verify` surfaces take an optional `profile` input,
  `party_descriptor.verify` takes a `predecessor_compacts` history, and
  `receipt.verify` takes a `revision_text` context in place of `chain`; twenty-four cases evidence the rule.
- `requirements.md`: regenerated with the new requirement.

## 2026-10-13: termination closure and artifact-set ceilings stated

- `core.md` section 5: the artifact-set ceilings become a normative
  statement, [CAP-CHAIN-artifact-set-bounds]: each artifact list holds at
  most `max_artifact_set_items` items and all artifacts together at most
  `max_artifact_set_bytes` bytes, checked before any decode or signature
  check.
- `core.md` section 6: a verified termination naming the revision governing
  at its `effective_at` closes the charter from that instant,
  [CAP-CHAIN-termination-closes].
- Both describe behavior the reference already had (`Limits` since 0.3.0,
  termination closure since 0.1.0); a second implementation that lacked
  them passed every previously certified case. No verdict changes.
- `requirements.md`: regenerated with the two new requirements and the
  corpus cells that now evidence the closed claim sets, revision decode
  strictness, and the new cases.

## 2026-10-13: algorithm-prose correction in the considerations

- `security-considerations.md` and `privacy-considerations.md`: the
  forged-signature and public-key passages named Ed25519 as the only
  algorithm; they now name the registered algorithms (Ed25519, or
  ML-DSA-44, ML-DSA-65 and ML-DSA-87 from `protocol_revision` 3) and point
  to core section 4.1. No requirement identifier, schema byte, or verdict
  changes; the specification digest re-records.

## 2026-09-15 — signature-prose generalization correction

- `core.md`: the party-descriptor and receipt signature MUST-clauses state
  the registry row's key algorithm instead of naming Ed25519 — completing
  the revision-3 act's recorded consequence ("`spec/core.md`'s
  Ed25519-specific signature prose generalizes to the registry",
  `docs/adr/ml-dsa-admission.md`), which the 0.3.0 release left unfinished
  in these two clauses. No requirement identifier, schema byte, or verdict
  changes; the specification digest re-records.

## 2026-08-26 — corpus coverage closure revision

- `core.md`: five new normative statements (equivocation pairing, chain
  input non-emptiness, the extension envelope closure ladder, descriptor
  decode shape, compact envelope well-formedness) bound to the five new
  matrix requirements.
- `requirements.md`: regenerated — 45 requirements over 61 applicability
  cells and 85 certified cases.

## 2026-08-26 — initial specification set

- `core.md`: initial normative core. RFC 2119/8174 conformance language
  with BCP 14 boilerplate; every normative statement carries a stable
  requirement identifier bound to evidence in the generated
  requirements matrix (40 requirements, bidirectionally complete).
- `schemas/`: the single normative machine grammar — eleven JSON Schema
  2020-12 bounded-subset documents covering the five artifact claim
  sets, the extension envelope, the compact-JWS protected header, the
  tagged-digest and timestamp grammar, and the corpus index and report
  formats, with per-constraint enforced negatives.
- `security-considerations.md`, `privacy-considerations.md`: initial
  threat model and data-exposure analysis.
- `registry-policy.md`: extension namespace and receipt-profile
  registration policy, fail-closed for unknown critical namespaces.
- `evolution.md`: algorithm agility, ML-DSA (RFC 9964) as the named
  migration target, the post-quantum hybrid note, `protocol_revision`
  as the sole version vehicle, and the revisited spec-technology bets.
- `docs/protocol.md` demoted from normative text to the implementation
  guide, cross-linked to this set.

## Revision 3 record — 2026-09-14

`protocol_revision` 3 (the ML-DSA registry act, ADR `ml-dsa-admission.md`):

- `core.md` §4/§4.1: the registry gains the RFC 9964 names `ML-DSA-44/65/87`
  at revision 3 with exact per-name key and signature byte lengths as
  registry data; the mint set is (Ed25519, 2) and (ML-DSA-65, 3). New
  requirements `CAP-ALG-mldsa-registry-rows`,
  `CAP-PARTY-DESCRIPTOR-key-grammar-gate`, and `CAP-SIGNATURE-mldsa-lengths`.
- `core.md` §4.2: the key grammar is gated on descriptor revision — an
  ML-DSA key in a revision-1/2 descriptor rejects.
- `core.md` §10 and `evolution.md`: RFC 9964 reference added; the migration
  target section becomes the record of the admitted act.
- `security-considerations.md`: unchanged threat model; ML-DSA rows enforce
  exact lengths, no torsion surface exists in lattice schemes.
- `schemas/`: the protected-header `alg` enum, the key `algorithm` enum, the
  key-encoding length window, and the per-artifact `protocol_revision`
  maximums widen to revision 3.
- `requirements.md` regenerated (50 bound requirements).
