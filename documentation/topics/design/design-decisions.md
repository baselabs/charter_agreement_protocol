# Design decisions

<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

Read these architecture decision records to understand why CAP verifies
artifacts the way it does and how maintainers qualify changes.

| Decision | What it means for you |
|---|---|
| [No version tokens in identifiers](../../../docs/adr/0001-no-versioning-rule.md) | Versions live in the artifacts (`protocol_revision`) and in the package version, never in module, function or path names, so an upgrade does not rename the API you call. |
| [Conformance and the release candidate](../../../docs/adr/0002-conformance-release-candidate.md) | Each release pins its conformance corpus, extension registry and specification by digest, so you can confirm the corpus you test against is the one that shipped. |
| [Algorithm-name agility](../../../docs/adr/0003-algorithm-name-agility.md) | New artifacts are signed as `Ed25519` at protocol revision 2, older `EdDSA` artifacts at revision 1 keep verifying, and one charter can mix both. |
| [ML-DSA admission](../../../docs/adr/0004-ml-dsa-admission.md) | ML-DSA (post-quantum) signatures verify from protocol revision 3. All three sizes are accepted, producers mint ML-DSA-65, and a party can move from Ed25519 to ML-DSA keys within one descriptor history. |
| [Pre-sign checks](../../../docs/adr/0008-pre-sign-check.md) | `prepare_signing/5` validates claims, context, key membership, limits and profile before custody; `finish_signing/2` verifies the result using that retained plan. |
| [Release identity](../../../docs/adr/0007-release-identity.md) | To check stored results after an upgrade, compare the verification semantics number, your limits and the signature registry digest, not the package version. `capabilities/0` reports what your runtime can verify, and `Capability.Profile` narrows what you accept. |
| [Supported toolchain](../../../docs/adr/0006-supported-otp-set.md) | The [supported runtimes](../../reference/compatibility.md) follow the same toolchain declaration across the repository. |
| [Dependency currency](../../../docs/adr/0005-dependency-currency-gate.md) | CAP has no runtime dependencies. Its development dependencies stay at their latest versions unless pinned with a stated reason. |

The [receipt inspection record](../../../docs/adr/0009-receipt-inspection.md)
explains the evidence the inspection result retains.
