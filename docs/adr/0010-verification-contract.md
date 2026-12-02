# Verification facts and descriptor possession

<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

## Context

Receipt verification needs a resolved signing key. A holder may also need
to read claims while gathering the signed charter artifacts. Descriptor
rotation needs evidence that every active key can sign the final claims,
including an active key carried forward from the preceding descriptor.

## Decision

Separate receipt decoding from verification. Report charter fork evidence,
the named revision's status, deployment binding, and governance at the
signed occurrence time as distinct facts. Allow callers to check a charter
head, an accepted revision minimum, a party identity, or a retained
descriptor checkpoint where each coordinate is established.

Keep the descriptor commitment over the active key thumbprints. At
revision 9, every active key signs a separate transcript based on the
finalized claims digest. Hash the claims without the proofs, then sign the
complete compact payload with the continuity key. This lets the successor
carry a commitment to its own successor while keeping the lineage
coordinates and all finalized claims covered.

Report descriptor fork positions and branch IDs. Retain signed assent
from a contested position and exclude it from assent counts. Preserve
common-prefix assent.

## Consequences

A holder can compare content and exact compact identities separately.
Historical descriptors keep their existing content digests and signature
rules. A retained checkpoint can detect a withheld descriptor history.
A revision-9 successor needs fresh proofs from its full active key set.

Consumers deploy revision-9 verifiers before producers emit revision-9
descriptors. See the [upgrade guide](../../documentation/how-to/upgrading-verification-identity.md)
and [core specification](../../spec/core.md).
