# Compatibility

<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

Use this reference when choosing a CAP release or checking whether your
runtime can verify the signatures your application receives. It lists the
supported versions, runtime requirements, and corrections to published
verification results.

## Supported releases and runtimes

| Component | Supported range | Floor | Reason |
|---|---|---|---|
| CAP | 1.3.x receives security fixes | 1.3.0 | Use the latest patch in this line. See the [release history](../../CHANGELOG.md). |
| Elixir | Mix accepts `~> 1.19`. CAP tests 1.19.x and 1.20.x. | 1.19.0 | See the [toolchain decision](../../docs/adr/0006-supported-otp-set.md). |
| Erlang/OTP | 28 and 29 | 28.1 for ML-DSA | OTP's `:crypto` provides signature verification. See the [ML-DSA decision](../../docs/adr/0004-ml-dsa-admission.md). |
| OpenSSL linked by OTP | 3.5 or later for ML-DSA | 3.5.0 for ML-DSA | OTP needs the ML-DSA implementation in linked libcrypto. |
| Node.js for the TypeScript verifier | 24.8 or later | 24.8.0 | Applies to the Node verifier and cross-verifier checks. |

The Elixir package depends at runtime on OTP's `:crypto` only.
Call `CharterAgreementProtocol.capabilities/0` to check which algorithms your
runtime actually verifies. Check the [repository advisories](https://github.com/baselabs/charter_agreement_protocol/security/advisories)
for published reports. Use the [security policy](../../SECURITY.md) to report
an issue privately.

## Verification errata

These corrections change verdicts that published releases returned in error.
`CharterAgreementProtocol.ReleaseIdentity.compatibility/0` lists every
transition between releases, including changes that add support for new
inputs. Follow the [upgrade guide](../how-to/upgrading-verification-identity.md)
to recheck stored results.

### 0.6.0

- **Two Ed25519 public key encodings.** Releases 0.3.0 through 0.5.0
  accepted the public keys
  `0100000000000000000000000000000000000000000000000000000000000080` and
  `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` (x = 0
  with the sign bit set). Under either key, a signature that anyone can
  compute without a private key verifies, so a descriptor carrying such a key,
  and every acceptance, termination notice and receipt checked against it,
  could verify without proving that one holder signed it. 0.1.0 and 0.2.x
  rejected both. 0.6.0 decodes each Ed25519 public key and signature `R` as
  a curve point and rejects a value that is not canonical, is not a curve
  point, or has small order (the rule is in the specification's Ed25519
  section). A rejected key fails with `:signature_invalid`, and
  `prepare_signing/5` returns `:signing_key_invalid`. The 0.6.0
  compatibility row lists it as a green-to-red transition, and the
  verification semantics version moves from 5 to 6. No `protocol_revision`
  changes.

### 0.5.0

- **One party in both roles.** Releases 0.1.0 through 0.4.1 verified a
  charter in which one party held both roles, when an unrelated second key
  history was present in the view. 0.5.0 rejects it: a revision that names one
  descriptor for both roles fails with `:revision_invalid`, and a chain view
  whose revision parties resolve to one key history, or that holds a key
  history no revision names, fails with `:chain_invalid`. Requirement:
  `CAP-CHAIN-distinct-parties`. Cases: `charter-revision-shared-descriptor`
  and `chain-one-party-both-roles`. The 0.5.0
  compatibility row lists it as a green-to-red transition, and the
  verification semantics version moves from 4 to 5. No `protocol_revision`
  changes, because no wire grammar changed.
- **Profile on supplied context.** Releases 0.4.0 and 0.4.1 applied a
  narrowed capability profile passed to `verify_acceptance/5`,
  `verify_termination/5` or `verify_receipt/4` only partly: not to the
  revision, descriptor history or chain view supplied with the artifact,
  and not at all to a receipt checked against a bare revision. 0.5.0
  applies it to all of them, and reports a profile rejection under its own
  code where `verify_descriptor/4` and a receipt with an unknown `kid`
  reported another. Requirement:
  `CAP-PROFILE-context-admission`. The verification semantics version is
  defined without a profile, so this correction does not move it; the
  `profile_*` cases on `party_descriptor.verify`, `acceptance.verify`,
  `termination.verify` and `receipt.verify` test it.

The [changelog](../../CHANGELOG.md) says how to check results you stored under
an earlier release.

## How a correction is made

A correction is a new release. It:

- names the affected requirements by their `CAP-<SURFACE>-<tag>` identifiers
  (see the [requirements matrix](../../spec/requirements.md));
- adds or changes conformance cases so the corrected verdict is tested, and
  re-records the corpus identities;
- advances `protocol_revision` when the change is visible on the wire,
  instead of adding a parallel module, path or media type;
- adds an entry to this page.

## Released identities never change

Digests, conformance corpora and release metadata from a published release
are never edited in place. A correction ships in a new release with its own
identities. The compatibility table describes releases that already shipped;
it does not rewrite their metadata. The
[release identity design record](../../docs/adr/0007-release-identity.md) has the details.
