# Charter Agreement Protocol — core specification

Status: initial candidate. This document is the normative specification of the
Charter Agreement Protocol (CAP). The generated requirements matrix
(`requirements.md`) binds every requirement identifier cited here to its
certified evidence; the wire grammar schemas (`schemas/`) are the single
normative machine grammar; the guides under `../documentation/` explain how to
use and implement it.

## 1. Conformance language and requirement identifiers

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

Every normative statement below carries a stable requirement identifier of
the form `CAP-<SURFACE>-<kebab-tag>` in square brackets. An implementation
conforms to a requirement by satisfying its statement and by passing the
corpus, gate, and mutation evidence bound to it in the requirements matrix.
Uppercase normative keywords appear only on statements whose rejection
behavior carries certified corpus evidence; decode-layer rules whose
enforcement is codec-side and unit-proven are stated declaratively
without the keywords. Verdict-changing corrections to a published
revision follow the errata policy at
`../documentation/reference/compatibility.md`: they name the affected
requirement identifiers and re-certify their evidence.

CAP reports evidence; it does not adjudicate, authorize, or decide legal
validity. No statement in this specification grants authority to any party
or host: verification produces structural facts only, and every fact record
carries an explicit floor of what was not verified
[CAP-FACTS-union-complete].

## 2. Encoding layer

### 2.1 JSON

CAP artifacts are JSON text [RFC8259]. A decoder MUST reject duplicate
object names, trailing non-whitespace content, invalid UTF-8, and inputs
above the caller-supplied byte ceiling, and MUST decode exactly one
complete value [CAP-JSON-decoder-closed-grammar]. A decoder MUST treat
numbers as ECMAScript doubles: an integer whose magnitude exceeds the
I-JSON safe range (2^53 − 1) MUST be rejected rather than silently
rounded [CAP-JSON-number-boundaries]. The byte ceiling boundary is exact:
an input at the ceiling accepts, one byte above rejects
[CAP-JSON-number-boundaries].

The decoder checks limits validity before input type, then the byte ceiling,
then parses from left to right. It reads enough syntax to begin a container
before checking that container's depth. Thus a lone `{` returns
`invalid_syntax` even with `max_depth: 0`; `[bad` reaches the array depth
check first and returns `limit_exceeded` at that limit. This is a streaming
check order, without a separate whole-document syntax pass. Invalid limits
with a non-text input return `invalid_limits`; valid limits with a non-text
input return `invalid_type` [CAP-JSON-check-order].

### 2.2 Canonical JSON

Signing and digesting operate on canonical JSON bytes (JCS-inspired,
I-JSON narrowed). An encoder MUST order object members by UTF-16 code unit,
MUST serialize numbers such that they round-trip as ECMAScript doubles —
a whole float MUST NOT collapse to an integer token where the decoded
value would differ — and MUST reject non-character code points
[CAP-CANONICALIZATION-ecmascript-number]. An encoder MUST reject member
order that is not canonical, bytes that are not minimal for their value,
and inputs of the wrong type, so that two implementations producing the
same decoded value also produce identical bytes
[CAP-CANONICALIZATION-noncanonical-rejected].

Every claims member typed as an integer by its schema requires an integer
token. A float token, including a whole-number token such as `1.0`, returns
`signing_input_invalid` during signing construction and the schema's
`invalid_type` code during verification or revision decoding, before
canonical spelling is checked. This includes nested integer members
[CAP-JSON-integer-claims].

### 2.3 base64url

Base64url encodings MUST be unpadded: a decoder MUST reject input
containing `=` padding [CAP-BASE64URL-unpadded-only]. The two-character
input boundary is exact: a two-character final group accepts, an invalid
character or a dangling single character rejects
[CAP-BASE64URL-exact-boundary].

### 2.4 Digests

Every digest is domain-separated: a digest computation MUST prefix the
input with the domain's registered separator so that identical content
under two domains yields different digests
[CAP-DIGEST-domain-separation]. Digest inputs MUST be bytes; a non-binary
input MUST be rejected rather than coerced
[CAP-DIGEST-bytes-only]. Digest comparison on a verification path MUST be
constant-time and MUST compare against the recomputed digest — a declared
digest that does not equal the recomputed value MUST fail verification
[CAP-DIGEST-equality-required]. A tagged digest is the 8-character prefix
`sha-256:` followed by exactly 43 base64url characters; its charset is
enforced by the codec (the schema layer bounds length only).

### 2.5 Timestamps

Instant-valued members are RFC 3339 [RFC3339] timestamps narrowed to
uppercase `T` and a `Z` offset, with optional fractional seconds and
leap-second syntax. A value outside that grammar fails decode; the
enforcement is codec-side (the schema layer bounds length only), and the
corpus exercises timestamps positively in every valid artifact. Timestamp
ordering uses a total order that preserves the leap-second slot. Every
timestamp-valued member — including the party descriptor's
`effective_from` — carries a 1..64 string-byte schema constraint
[CAP-DESCRIPTOR-timestamp-floor]: a codec-parseable spelling longer than
64 bytes is not a legal member value.

## 3. Schema layer

Every artifact claim set is a closed object: an unknown member MUST be
rejected [CAP-SCHEMA-closed-members]. A member of the wrong JSON type
MUST be rejected [CAP-SCHEMA-constraint-closed], as MUST a member that
violates its declared constraint (enumeration, range, length, or
cardinality) [CAP-SCHEMA-constraint-closed]. A value that satisfies its
declared schema decodes successfully
[CAP-SCHEMA-valid-decode]. Conditional member presence, cross-field
ordering, and paired-value rules are codec-enforced and are normative in
this document's artifact sections.

## 4. Artifacts

Four artifacts are attached compact JWS [RFC7515] whose signatures verify
under the algorithm their registry row names. The charter revision and
descriptor publication use canonical unsigned JSON. A verifier MUST verify each attached signature
over the exact compact signing-input bytes with the resolved public key
under the row's key algorithm — Ed25519 [RFC8032] or pure ML-DSA
(FIPS 204, context the empty string) [RFC9964]; a signature that does not
verify under that algorithm and key MUST fail
[CAP-SIGNATURE-ed25519-verification].

An Ed25519 public key and the signature `R` MUST each be exactly 32 bytes
[CAP-SIGNATURE-ed25519-verification]. Decode `y` as the
little-endian integer with the top bit cleared and use that bit as the sign
of `x`. With `p = 2^255 - 19` and `d = -121665/121666 mod p`, a verifier MUST
reject `y >= p`, reject when `(y^2 - 1)/(d*y^2 + 1) mod p` has no square
root, and reject `x = 0` with the sign bit set
[CAP-SIGNATURE-ed25519-verification]. Choose the root whose parity
matches the sign bit to obtain `P = (x, y)`. A verifier MUST reject when
`[8]P` is the identity [CAP-SIGNATURE-ed25519-verification]. Points of mixed order are admitted
[CAP-SIGNATURE-ed25519-verification].

Every attached artifact carries
`protocol_revision`; revisions 1, 2, 3, 8, and 9 are defined (revision 1
closed the `alg` name set to `EdDSA`; revision 2 admits the fully-specified
`Ed25519` name; revision 3 admits the ML-DSA names; revision 8 adds
key commitments and publication for party descriptors, and quorum and
assignment for charters; revision 9 adds proof of possession for party
descriptor keys), and a decoder
encountering an unknown revision MUST fail closed
[CAP-REVISION-fail-closed].

### 4.1 Protected headers

A protected header MUST be closed to exactly `alg`, `kid`, and
`typ`; an unknown header member MUST be rejected
[CAP-COMPACT-JWS-type-isolation]. The `alg` value MUST be one of the
registered names, bound per artifact to the payload's `protocol_revision`
(the algorithm registry): `EdDSA` is accepted at any accepted revision,
`Ed25519` [RFC9864] is accepted from `protocol_revision` 2, and the three
fully-specified JOSE names `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`
[RFC9964] are accepted from `protocol_revision` 3, each verifying with a
key of its own parameterization whose public-key and signature byte
lengths are the registry row's exact values; a name below its row's
minimum revision MUST be rejected — no honest producer could have minted
the pair [CAP-ALG-registry-binding] [CAP-ALG-mldsa-registry-rows].
For legacy artifacts, including receipts, producers MUST mint exactly
(`Ed25519`, `protocol_revision` 2), (`ML-DSA-65`, `protocol_revision` 3),
or (`ML-DSA-87`, `protocol_revision` 3)
[CAP-SIGNING-emission-pairs].
Revision-8 party descriptors, acceptances (including marked assignor
acceptances), and termination notices MUST use one of those algorithm
names with `protocol_revision` 8 [CAP-SIGNING-emission-pairs]. Accepting `EdDSA`
at revisions 2 and 3 keeps artifacts from producers that adopt a revision
before renaming their emission verifiable [CAP-ALG-registry-binding].

Every release reproduces the verdicts of every previously certified
conformance corpus except transitions this specification enumerates
[CAP-RELEASE-historical-certification].

A verifier MAY be supplied a capability profile narrowing the registry
names and `protocol_revision` values it admits, per artifact, applied
before any cryptographic work; an artifact outside the profile's name set
MUST be rejected as out of profile, and an artifact whose
`protocol_revision` is outside the profile's revision range MUST be
rejected as out of profile, on every substrate alike
[CAP-PROFILE-admission-axes].

A call that re-verifies caller-supplied context MUST apply the same profile
to every artifact in that context [CAP-PROFILE-context-admission]. Check
the supplied revision first when present, then the supplied descriptor
history or artifact set, then the artifact under verification.

A profile never widens admission. Verification under the full profile
gives the same result as verification without a profile
[CAP-PROFILE-narrow-verification].

The `typ` value MUST be one of the four registered artifact types
(`cap+party`, `cap+acceptance`, `cap+termination`, `cap+receipt`), and a
verifier MUST NOT accept an artifact whose `typ` differs from the expected
type for the call [CAP-COMPACT-JWS-type-isolation].

The `kid` member is a bounded ASCII lookup hint. Resolving the hint against
the declared key history determines which key verifies the signature.

### 4.2 Party Descriptor (`cap+party`)

A genesis descriptor (no `party_id`, no `prev_descriptor_digest`) that
satisfies its closed member set decodes and verifies as a self-standing
key history [CAP-PARTY-DESCRIPTOR-valid-genesis]. Descriptor claims MUST
satisfy the successor shape — a genesis carrying predecessor fields
rejects, the signing `kid` MUST resolve against a declared active key,
and instant members MUST parse [CAP-PARTY-DESCRIPTOR-decode-shape]. Every attached
descriptor MUST carry a verifiable signature from an active key
declared in the descriptor itself (genesis) or in its predecessor
(successors) — verified under the registry row's key algorithm; a signature that does not verify MUST be rejected
[CAP-PARTY-DESCRIPTOR-signature-required]. A successor MUST name its
exact predecessor by digest, and the lineage so named MUST re-verify —
predecessor lineage supplied as facts is re-verified, never trusted
[CAP-PARTY-DESCRIPTOR-predecessor-binding]. A descriptor superseded by a
later descriptor in its history MUST be reported with its position, not
silently accepted as current
[CAP-PARTY-DESCRIPTOR-superseded-visible]. The Ed25519 point rule in section
4 applies to both the public key and the signature `R` before signature
verification. An ML-DSA key or signature
whose byte length differs from its parameterization's registry row is
rejected before cryptographic work; the exact per-name lengths are
registry data [CAP-SIGNATURE-mldsa-lengths]. A descriptor at a
`protocol_revision` below 3 that declares an ML-DSA verification key MUST
be rejected — the key grammar is gated on the descriptor's revision
exactly as the `alg` name is [CAP-PARTY-DESCRIPTOR-key-grammar-gate].

#### 4.2.1 Successor key commitments

A party descriptor MAY include `next_key_commitment` at revisions 8 and 9
[CAP-DESCRIPTOR-commitment-member]. At revisions 1 through 3 the decoder
MUST reject that member [CAP-DESCRIPTOR-commitment-member]. Producers of
revision-8 and revision-9 descriptors MUST emit an algorithm whose registry
row has issuance `emit`
[CAP-DESCRIPTOR-commitment-emission].

A key thumbprint MUST hash a canonical object containing exactly `algorithm`
and `public_key` under the `signer_key` digest domain
[CAP-DESCRIPTOR-key-thumbprint]. The separator is
`charter-agreement-protocol/signer-key` followed by NUL. The `public_key`
is the key's canonical base64url encoding. Renaming a key leaves its
thumbprint unchanged.

At revisions 8 and 9 active key thumbprints MUST be distinct
[CAP-DESCRIPTOR-distinct-key-material]. A commitment MUST hash the canonical
array of every active tagged thumbprint, sorted bytewise, under the
`descriptor_next_keys` digest domain [CAP-DESCRIPTOR-complete-key-set].
The separator is `charter-agreement-protocol/descriptor-next-keys`
followed by NUL. Retired keys remain subject to key grammar and are
excluded from this array.

After predecessor binding and profile admission, a successor of a committed
descriptor MUST carry revision 8 or 9 [CAP-DESCRIPTOR-opening-revision].
The verifier MUST compare the commitment to the successor's complete active
key set in constant time [CAP-DESCRIPTOR-complete-key-opening]. A failed
opening returns `descriptor_commitment_mismatch` in standalone verification
and `descriptor_chain_invalid` in a descriptor chain. The successor can
omit its own commitment. Valid competing openings remain fork evidence.

#### Signer scopes

A Party Descriptor at revision 8 or 9 MAY carry `signing_scopes`
[CAP-DESCRIPTOR-signer-scopes]. Earlier descriptor grammars MUST reject the
member [CAP-DESCRIPTOR-signer-scopes].
The array holds at most 64 objects with exactly `role` and `signers`.
A role is 1 to 128 UTF-8 bytes. Each `signers` array holds at most 32
objects with exactly `key_thumbprint` and `artifact_kinds`. Each
thumbprint MUST identify an active declared verification key using
the existing `signer_key` digest [CAP-DESCRIPTOR-signer-scopes].
Kinds are `acceptance`, `descriptor`,
`receipt`, and `termination`. Roles, thumbprints in each role, and
kinds in each signer entry MUST be bytewise sorted and distinct
[CAP-DESCRIPTOR-signer-scopes].

An absent member yields `not_required`. A present array permits a match
only for the selected key, role and kind. Empty arrays supply no matches.
For descriptor succession, the predecessor's signing key MUST match
the `descriptor` kind under some role [CAP-DESCRIPTOR-signer-scopes].
After a valid signature, an outside successor MUST return
`descriptor_chain_invalid` [CAP-DESCRIPTOR-signer-scopes]. This rule uses
the predecessor's scope. The successor may declare a disjoint active key
set if any predecessor commitment opens [CAP-DESCRIPTOR-signer-scopes].

An acceptance or termination MUST match against the exact descriptor it
pins [CAP-SCOPE-artifact-facts]. A receipt MUST use the issuing role's
descriptor in the named accepted revision [CAP-SCOPE-artifact-facts].
With a revision outside the accepted view, the receipt MUST report
`scope_status: not_verified` and a null thumbprint [CAP-SCOPE-artifact-facts].
The result of resolved matching is `matched` or `outside`, and its
`signer_thumbprint` identifies the verified key. A later descriptor
preserves scope matches on earlier pins. Receipt scope describes the
evidence [CAP-SCOPE-artifact-facts].

#### Possession proofs

At revision 9, a descriptor MUST contain one proof for each distinct active
key thumbprint, including keys carried forward [CAP-DESCRIPTOR-possession].

The closed `possession_proofs` array has 1 to 32 entries. Each entry holds
exactly `key_thumbprint` and an unpadded base64url `signature`. The schema
bounds the signature string to 1 through 6,170 characters. The codec checks
its base64url encoding and the signature verifier checks the decoded length.
Sort entries by thumbprint in byte order. Omitted, duplicate, extra, and
retired-key proofs fail [CAP-DESCRIPTOR-possession].

The descriptor digest hashes the validated canonical claims with only the
top-level `possession_proofs` member removed. At genesis this digest is the
party ID. Each key signs ASCII `charter-agreement-protocol/descriptor-possession`
followed by NUL and the canonical object containing exactly
`descriptor_digest`, `algorithm`, and `key_thumbprint`. The declaration
supplies the algorithm and public key [CAP-DESCRIPTOR-possession].

Assemble all proofs before signing the outer compact. The outer signature
covers the complete payload, including the proofs. Genesis also needs its
own outer signature. Each descriptor verification path checks all proofs
and the outer signature. Claims decoding checks the proofs as well. Verify
each supplied compact independently before reusing a result or coalescing
observations [CAP-DESCRIPTOR-possession].

A successor to a revision-9 descriptor MUST also carry revision 9
[CAP-DESCRIPTOR-revision-floor]. The floor applies to each link. A valid
legacy sibling and a valid revision-9 sibling of a revision-8 predecessor
remain fork evidence. An 8-to-9 link opens the existing commitment against
the complete active thumbprint set.

Registry rows separately mark issuance as `emit` or `verify_only`. EdDSA
and ML-DSA-44 stay verifiable in historical artifacts. Revision-9 descriptors
MUST use issuance-eligible declaration algorithms [CAP-DESCRIPTOR-possession].
Ed25519, ML-DSA-65, and ML-DSA-87 are issuance-eligible. A verifier applies
its algorithm profile to each possession signature.

An uncommitted predecessor with an eligible continuity key can omit a lost
key or retain its grammar-valid declaration as retired. A promised active
key must appear at opening with a fresh proof. A signer that cannot supply
all proofs produces no descriptor. When continuity cannot be maintained,
the host can establish a new genesis and party ID. In-protocol replacement
still needs the old assignor's assent and can become impossible after its
last eligible key is lost.

#### 4.2.2 Descriptor publication

An unsigned publication MUST be canonical JSON with exactly
`protocol_revision` equal to 8 or 9, `party_id`, `current_descriptor_digest`,
`next_descriptor_digest`, and `descriptors`
[CAP-PUBLICATION-closed-document]. The three digests MUST use canonical
tagged SHA-256 encoding [CAP-PUBLICATION-coordinate-grammar]. The
`descriptors` array MUST carry 2 to 4096 compact strings and satisfy
the caller's JSON and artifact-set ceilings [CAP-PUBLICATION-bounded-history].
A revision-9 publication carries a revision-9 head. Each direct compact
string in that publication may use the descriptor byte ceiling. The normal
JSON string ceiling applies elsewhere, and publication total bytes and
history count keep their existing bounds.
The publication digest MUST hash the canonical publication bytes under
`descriptor_publication_content` [CAP-PUBLICATION-content-digest].
The separator is `charter-agreement-protocol/descriptor-publication-content`
followed by NUL.

The publication MUST supply the unique descriptors in a complete history
from genesis, sorted by descriptor number then digest
[CAP-PUBLICATION-history-order]. Every embedded descriptor and link MUST
verify under the caller's profile and limits [CAP-PUBLICATION-verify-history].
The document itself MUST satisfy the revision axis of the profile
[CAP-PUBLICATION-profile-revision]. The named party MUST match the genesis
digest of the history [CAP-PUBLICATION-party-binding]. The history MUST be
linear [CAP-PUBLICATION-linear-history]. The named next MUST be its sole head
[CAP-PUBLICATION-next-head]. The named current MUST be the direct predecessor
of next [CAP-PUBLICATION-direct-pair]. The parsed effective instant of next
MUST be strictly later than current's [CAP-PUBLICATION-effective-order].
An expected party ID must match the verified genesis. An optional retained
descriptor checkpoint must appear in the verified ancestry of the head
[CAP-DESCRIPTOR-checkpoint].

Shape, canonical encoding, and publication relationship failures return
`descriptor_publication_invalid`. Embedded commitment, signature, profile
and substrate errors retain their codes. Publication facts retain the
canonical bytes, verified pair, coordinates, effective instants, and
whether the current descriptor's commitment opened or was absent. The
publication describes the supplied history. Hosts can combine multiple
publications to check for signed forks.

### 4.3 Charter Revision (unsigned canonical JSON)

A genesis revision (revision number 1, carrying no `charter_id`,
`prev_revision_digest`, or supersession targets) that satisfies its closed
member set decodes as the charter's founding document
[CAP-CHARTER-REVISION-valid-genesis]. The member set of a revision is
closed; an unknown member MUST be rejected
[CAP-CHARTER-REVISION-closed-members]. Each member MUST satisfy its
declared type and constraint — exactly two uniquely named party roles before
revision 8, or the roster defined in Section 6.1 at revision 8,
a non-empty unique reason-code set, a declared precedence, and typed
conditional members; a violation MUST be rejected
[CAP-CHARTER-REVISION-claim-constraints]. The genesis digest under the
`charter_revision_content` domain is the charter identity.

### 4.4 Acceptance (`cap+acceptance`)

An acceptance whose claims equal the revision's chain coordinates and
whose signer is a bound party verifies as a valid pairing
[CAP-ACCEPTANCE-valid-pairing]. The claims MUST match exactly — charter
identity, revision number, revision digest, predecessor digest when
present, party descriptor digest, and role; a mismatch MUST be rejected
[CAP-ACCEPTANCE-exact-claims]. A producer MUST refuse to mint an
acceptance signing input over a descriptor history whose branch state is
stale [CAP-SIGNING-branch-freshness]. Given two verified acceptances by
the same party descriptor and role at the same revision number over
different digests, a verifier MUST report the pair as equivocation
evidence and MUST NOT pick a winner
[CAP-ACCEPTANCE-equivocation-refusal]. A pair that is not same-signer,
same-number, same-role over different digests MUST be rejected as
unpairable evidence [CAP-ACCEPTANCE-EQUIVOCATION-pairing-required].

### 4.4.1 Pre-sign check

The pre-sign API accepts a kind, a closed map containing `kid`, `claims`,
raw `public_key` bytes and an optional emission `algorithm`, a context,
limits, and a profile. It returns a signing plan or a typed error. A plan
exposes the protected and payload segments, the exact signing message and
`key`; the public key, verified context, limits and profile are internal
fields that callers retain unchanged. Existing producer and assembly
arities retain their default limits and exact byte output.

The check MUST apply limits validation, profile validation, kind-specific
context typing, input construction, key shape, set verification and
producer refusals, verification preparation, snapshot membership, and
runtime support in that order [CAP-SIGNING-prepare-order]. Descriptor
context is absent or predecessor facts; acceptance, party replacement and
termination context is an artifact set. Receipt preparation takes chain
facts.

Input construction MUST frame, canonicalize, validate claims and decode a
zero-signature provisional compact under the caller's limits, including
the final signature segment size [CAP-SIGNING-caller-limits]. Limits MUST cover every artifact read in
the whole supplied set, and finishing MUST assemble under those same
limits [CAP-SIGNING-caller-limits]. Construction failures use
`signing_input_invalid`.

Key shape MUST use the registry's exact public-key length and, for
Ed25519, the strict point predicate shared with signature verification;
failure uses `signing_key_invalid` [CAP-SIGNING-key-shape].

The snapshot's kid, public bytes and artifact key algorithm MUST match an
active eligible candidate, or the membership check returns
`signing_key_mismatch` [CAP-SIGNING-snapshot-membership]. The same key id
can identify different keys across descriptor rotations.

A former holder's descriptor key may resolve from the claimed revision
while the issuing role's current owner makes it ineligible. If all
resolved receipt keys are ineligible on that basis, preparation returns
`receipt_claims_mismatch` before membership [CAP-SIGNING-snapshot-membership].

Preparing a receipt requires chain facts and an accepted named revision.
A bare revision, absent revision, or proposed revision returns
`signing_refused`. Other successful plans report `matched`.

Checked producers MUST refuse an outside acceptance, termination, or
receipt with `signing_refused` and subject `["signing_input", "scope"]`
[CAP-SCOPE-producer-refusal].
An outside descriptor successor MUST return `descriptor_chain_invalid`
after snapshot membership and runtime support checks
[CAP-SCOPE-producer-refusal]. The build-only descriptor and receipt
framing functions have no scope context
[CAP-SCOPE-producer-refusal].

Acceptance and termination preparation MUST verify the retained set, apply
the existing R1-R3 producer refusals, and derive the claimed revision and
signing party's descriptor chain using the same lookup as chain
verification [CAP-SIGNING-set-context]. A descriptor absent from every held chain returns
`acceptance_claims_mismatch` or `termination_claims_mismatch`
[CAP-SIGNING-set-context].

The retained set check for producer refusals MUST use the full profile
(every registered algorithm and revision)
[CAP-SIGNING-set-profile]. The caller's profile
MUST apply to the revision, signing party's descriptor history and artifact
for acceptance and termination, the whole retained set for a receipt, and
the predecessor history and artifact for a descriptor, exactly as in public
verification [CAP-SIGNING-set-profile].

Public verification and preparation MUST call the same internal
preparation step through candidate resolution, including context
re-verification, claims matching and profile admission
[CAP-SIGNING-shared-preparation].

Preparation MUST check declared support plus a known-answer verification
before returning a plan for every kind
[CAP-SIGNING-runtime-support].
That answer MUST be cached once per key algorithm
[CAP-SIGNING-runtime-support]. A raising provider call
is reported as unavailable; capability reporting returns normally
[CAP-SIGNING-runtime-support].

Finishing MUST reproduce the supplied plan by repeating preparation from
the retained request, MUST return `invalid_type` for a plan with no
retained request or one that does not match the reproduced plan, and MUST
then assemble the external signature and invoke the public artifact
verifier with the CAP-derived context, plan limits and profile, returning
the compact only on success [CAP-SIGNING-finish-verification].

Malformed retained context field types MUST return `invalid_type` in public
verification and preparation [CAP-SIGNING-retained-input-totality]. Every field of caller-supplied chain facts,
descriptor chains, descriptor facts and revisions MUST be handled without
an exception [CAP-SIGNING-retained-input-totality]. Facts are reconstructed
from retained bytes, so supplied descriptive scalars do not replace the
verified values.

A companion signer accepting a caller-declared public key identity MUST
run CAP preparation for that identity before invoking any handle callback
[CAP-SIGNING-declared-key-preparation].
If preparation returns `signing_key_mismatch`, the signer MUST return a
refusal with that code and zero identity or signing calls
[CAP-SIGNING-declared-key-refusal]. Once preparation
succeeds, the signer MUST take one atomic handle identity snapshot and
refuse with the same code if it differs from the prepared identity
[CAP-SIGNING-declared-key-snapshot]. A
signature returned by custody still requires independent verification
against the prepared key [CAP-SIGNING-shared-preparation].

### 4.5 Termination Notice (`cap+termination`)

A termination notice pinned to a governing revision, a party descriptor,
and a listed reason verifies as a valid notice
[CAP-TERMINATION-valid-notice]. The reason code MUST be present in the
revision's termination declaration; an unlisted reason MUST be rejected
[CAP-TERMINATION-reason-closed]. The notice's effective and issued
instants MUST obey the declared ordering — `issued_at` after
`effective_at` rejects — under the same rejection class as an unlisted
reason [CAP-TERMINATION-reason-closed].

### 4.6 Receipt (`cap+receipt`)

Every receipt MUST carry a verifiable signature — under the registry
row's key algorithm — from an active
charter key of the issuing role; an unverifiable signature MUST be
rejected [CAP-RECEIPT-signature-required]. The receipt's revision number
MUST equal the number of the revision it names; a cross-number mismatch
MUST be rejected [CAP-RECEIPT-revision-number-match]. A receipt inside a
forked charter view MUST report `view_fork: forked`
[CAP-RECEIPT-conflict-visible]. A verifier
MUST report the issuer's signed `outcome` claim verbatim and MUST NOT
present it as an observed effect [CAP-RECEIPT-outcome-indeterminate].
Unknown optional extension bodies MUST be retained byte-exactly through
verification and named as quarantined [CAP-RECEIPT-extension-roundtrip].

Receipt verification requires verified chain facts. A bare revision returns
`signature_unverifiable`. Claims-only decoding checks canonical framing and
the receipt schema. It returns a decoded receipt
[CAP-RECEIPT-claims-decode].

The verifier reports `named_revision` as `accepted`, `proposed`,
`absent_at_or_below_head`, or `absent_above_head`, using the highest accepted
revision number. For a known revision, a deployment mismatch returns
`receipt_claims_mismatch`. Only an accepted revision can yield a matched
deployment fact [CAP-RECEIPT-partial-view].

If the accepted view supplies a valid signing key, the receipt remains
signed evidence. `governing_match` reports `mismatch` for another governing
revision or when no revision governs, and `undetermined` for a contested
instant. A dangling acceptance invalidates the view
[CAP-RECEIPT-conflict-visible].

Key provenance consists of the verified signing key's thumbprint and
every in-view declaration of that algorithm and public key. Each entry
reports the descriptor digest, position and key status. A caller can
supply `observed_at` to compare the issuer's `occurred_at` with its own
observation [CAP-RECEIPT-issuer-time].

#### Receipt inspection

Inspection takes a receipt compact, a retained chain artifact set, and an
optional tagged grant digest. It MUST apply chain verification and the
chain-view receipt signature, claims, and holder checks before returning
inspection evidence [CAP-INSPECTION-provenance].
Its provenance includes the key thumbprint of the verified signing key,
the receipt's charter and revision coordinates and issuing role, and the
scope status for the named accepted revision. Revision status is `verified`
for a named accepted revision and `not_verified` otherwise.

Inspection MUST return the protected, payload, and signature segments
as received, with tagged SHA-256 of the exact protected and payload
segment bytes and the existing receipt content digest
[CAP-INSPECTION-signed-bytes].
Decoded claims preserve the values in the signed payload within the
receipt grammar's bounds.

The grant comparison MUST report `matches` or `differs` when both tagged
digests are supplied, and `not_verified` with `receipt_grant_digest_missing`
or `grant_reference_missing` when a digest is absent
[CAP-INSPECTION-grant-digest].
An absent claim digest takes precedence when both digests are absent.

Inspection MUST report governing agreement separately from receipt
verification [CAP-INSPECTION-governing-agreement].
It compares the receipt at `occurred_at` with the unique governing revision.
The result names the governing revision's digest and number and lists the
differing fields in bytewise order from `agent_party_role`,
`deployment_digest` for that agent role, `issuing_party_role`,
`revision_digest`, and `revision_number`. The result is `matches` for
an empty list and `differs` otherwise. Without a unique governing revision,
it is `not_verified` with `no_governing_revision` or
`contested_governing_revision`, for an absent or contested result respectively.

### 4.7 Extension envelope

The extension envelope MUST be registry-conformant on every
envelope-bearing surface: a namespace of the wrong form, the same
namespace in both regions, a critical namespace that is unknown, reserved,
retired, declared optional, registered for another surface, or without a
bound schema MUST be rejected
[CAP-EXTENSION-envelope-closed]. A compact-JWS envelope MUST be
well-formed at the segment level — a malformed compact rejects
[CAP-COMPACT-JWS-envelope-well-formed].

## 5. Descriptor chains and artifact sets

A descriptor chain MUST verify every descriptor signature in the supplied
history; an unverifiable link invalidates the chain
[CAP-DESCRIPTOR-CHAIN-signature-required]. A forked history reports the
descriptor digest at the first split. Post-split descriptors are contested
and carry the first divergent sibling's digest as their branch ID. Common
prefix descriptors remain superseded and may support assent
[CAP-PARTY-DESCRIPTOR-superseded-visible]. A retained checkpoint must
appear in the verified ancestry of a presented head [CAP-DESCRIPTOR-checkpoint].

A chain view MUST be bounded before any decode or signature check, with
each artifact list holding at most `max_artifact_set_items` items and the
byte lengths of all artifacts across the lists summing to at most
`max_artifact_set_bytes` [CAP-CHAIN-artifact-set-bounds]. A view exactly at
either ceiling remains eligible for verification. Within each list, the
verifier MUST check the item limit and then the item type at each position,
before reporting a byte limit exceeded by the list
[CAP-CHAIN-artifact-set-bounds]. An item that is not
artifact text within the count bound returns `invalid_type`. Exceeding
either bound returns `limit_exceeded` [CAP-CHAIN-artifact-set-bounds].

## 6. Chain verification and governing revision

Governing queries re-verify the retained artifacts before using chain facts.
A supplied view that disagrees with the reconstructed facts returns `invalid_type` at `["chain"]`. An artifact
verification failure returns its verification error.

After validating limits, profile and list types, chain verification checks
artifact set bounds, verifies descriptors, then reads revisions, including
the nonempty revision check. With empty revisions, strict artifact set limits
can therefore return `limit_exceeded`, and a malformed descriptor can return
`compact_invalid`, before `chain_invalid`. Signing preparation uses the same
order when verifying an artifact set context after its earlier signing input
and key checks [CAP-CHAIN-check-order]. After decoding every descriptor, the
verifier MUST verify descriptor histories in ascending byte order of their
tagged party IDs [CAP-CHAIN-check-order]. If more than one history fails,
return the error from the first failing history in that order, regardless
of the number of histories or the order in which they were supplied
[CAP-CHAIN-check-order].
After validating revision links and party histories,
the verifier checks acceptances in input order. It rejects duplicate acceptance
coordinates only after every acceptance verifies. It then checks signed
supersession targets before verifying termination notices in input order
[CAP-CHAIN-check-order].

A set of revisions, acceptances, and descriptors whose acceptances pair
exactly and whose topology is linear verifies as a valid chain
[CAP-CHAIN-valid-topology]. A charter's parties MUST be distinct parties: a
revision MUST NOT name one descriptor for two roles, a revision's parties MUST
resolve to different descriptor histories, and every descriptor history in a
chain view MUST be one that a revision of the view names; any other view
rejects [CAP-CHAIN-distinct-parties]. A chain input MUST carry at least one
revision — an empty revision set rejects [CAP-CHAIN-input-nonempty]. A fork between accepted siblings MUST be
visible in the verified view — the forked topology and the sibling
digests are reported, never collapsed
[CAP-CHAIN-fork-topology]. A governing computation over a contested view
MUST return `contested`; a verifier MUST NOT resolve a tie by digest
ordering, freshness, or any other silent tie-break
[CAP-CHAIN-contested-refusal]. A supersession repair MUST be applied: a
later revision that supersedes contested siblings restores a unique
governing digest while history is retained
[CAP-CHAIN-supersession-applied]. A repair carrying only a
subset of the required party acceptances MUST leave the siblings contested
once both siblings are effective
[CAP-CHAIN-repair-acceptance]. Where a unique governing revision
exists, the revision with the highest precedence among eligible accepted
revisions MUST govern [CAP-CHAIN-highest-precedence], with eligibility
inclusive of the instant boundary. A met termination quorum that names
the revision governing at its `effective_at` MUST close the charter from
that instant: the governing computation at or after it returns `none`, and
a receipt for an effect at or after it does not match a governing revision
[CAP-CHAIN-termination-closes].
Comparisons MUST use UTC instants at their full represented precision
[CAP-CHAIN-termination-time-precision]. At equal instants, the verifier
MUST select the revision eligible at that instant before applying any
termination, then compare it to the notice's named revision
[CAP-CHAIN-termination-equal-instants]. A notice
naming a predecessor that has just lost precedence does not close the
charter. A notice naming the new governing revision closes it from that
instant, including queries and receipts at the same instant.

Charter facts separately report descriptor topology. An acceptance pinned
after a descriptor fork stays in the signed evidence with
`credit_reason: descriptor_contested`. Exclude it from ordinary and
assignment assent counts. Assent pinned to the common prefix remains
eligible [CAP-CHAIN-descriptor-contest].

A caller can pin the unique accepted non-superseded charter head and
supply a minimum accepted charter revision number. Competing heads fail
the head pin. A proposed revision never satisfies the minimum
[CAP-CHAIN-expected-revision].

### 6.1 Party quorums

Revision 8 declares a roster of 2 to 64 distinct roles, each with
`participation` equal to `acceptor` or `arbiter`. The roster and each
rule's `roles` are sorted in UTF-8 byte order. The `acceptance_quorum`
and `termination_rules.quorum` are closed objects with a distinct list
of roster roles and a positive integer `threshold` no greater than
the list length. Only acceptors may appear in the acceptance rule.
A successor preserves roles and participation, and MUST NOT downgrade
a revision-8 predecessor [CAP-QUORUM-roster-and-votes]. Every revision-8 roster binding MUST resolve
to a distinct supplied party history [CAP-QUORUM-roster-and-votes].

Each role contributes at most one vote to each rule. A revision-8 successor's
acceptances MUST meet its own rule and the latest accepted predecessor's
rule [CAP-QUORUM-roster-and-votes]. A vote from a role named by either rule contributes to each rule
that names it. A legacy predecessor contributes its all-party rule.
Verified votes outside both rules contribute no quorum vote. Legacy
revisions retain the all-party acceptance and single-party termination
rules [CAP-QUORUM-roster-and-votes].

An outside acceptance MUST remain in the verified facts and MUST NOT
count toward acceptance quorum or assignment assent [CAP-SCOPE-vote-credit].
Chain verification MUST assign the first applicable uncredited reason in
this order: `arbiter_not_counted`, `role_outside_quorum`, `signer_outside_scope`
[CAP-SCOPE-vote-credit].
An ordinary vote may match either governing acceptance rule. The
assignor's marked vote uses the predecessor's rule. Eligible votes
report `credit: not_required` and a null reason. Single-artifact
acceptance verification reports `credit: not_evaluated` and a null
reason. An outside acceptance still supplies a signature fact for
supersession checks [CAP-SCOPE-vote-credit].

A successor becomes accepted only when its immediate predecessor is
accepted. Proposed revisions convey no quorum rule to
successors. When there is no accepted ancestor, the raw predecessor's
rule may describe signature sufficiency, without making the successor
eligible. A proposal that meets its own and the inherited rule and
has completed any assignment assent MUST NOT supersede an unsigned
target [CAP-CHAIN-accepted-predecessor]. An incomplete proposal does not supersede its targets
[CAP-CHAIN-accepted-predecessor].

Termination votes MUST be grouped by the named revision digest, reason
code, and exact parsed effective instant [CAP-QUORUM-termination-grouping]. Count eligible roles once
per group. A group closes the charter only if its quorum is met and its
revision uniquely governs at the group's instant. Signing preparation
MUST refuse a termination role outside its rule or a revision that
does not govern at that instant [CAP-QUORUM-termination-grouping].
Outside termination notices MUST remain visible and contribute no
termination vote [CAP-SCOPE-vote-credit].

### 6.2 Party assignments

A revision-8 successor MAY declare `party_replacements`, a closed array
of records sorted by distinct role [CAP-ASSIGNMENT-declared-positions]. A record names `role`,
`assignor_party_id`, `assignor_descriptor_digest`,
`assignee_descriptor_digest`, and `assent_quorum`. The descriptor
digests MUST match the predecessor and candidate bindings respectively [CAP-ASSIGNMENT-declared-positions].
Every changed owner MUST have exactly one record [CAP-ASSIGNMENT-declared-positions]. A record MUST change the
owner to a party that held no predecessor role [CAP-ASSIGNMENT-declared-positions]. Genesis cannot declare an
assignment. Descriptor rotation within the same party history preserves
the owner [CAP-ASSIGNMENT-declared-positions].

The record's role and the roles in its assent rule MUST belong to the
candidate acceptance rule [CAP-ASSIGNMENT-declared-positions]. Assent roles MUST be unchanged roles [CAP-ASSIGNMENT-declared-positions]. The
assent threshold is positive except when every role is replaced in
one revision, which uses the empty, zero-threshold assent rule
[CAP-ASSIGNMENT-declared-positions].

An assignment requires an ordinary Acceptance from every candidate party
and a separate Acceptance from every assignor carrying `replacement_role`
equal to its `party_role`. The assignor signs under the predecessor binding.
Both governing quorum rules apply, and an assignee cannot satisfy the
predecessor rule for a replaced role. Incomplete assent leaves the
assignment pending and reports outstanding roles. Competing accepted
revisions remain contested [CAP-ASSIGNMENT-assent].
An ordinary assent from a party outside the acceptance quorum still
satisfies that party's assignment side when its signer scope permits it.
The predecessor rule determines the eligibility of each marked assignor
vote [CAP-SCOPE-vote-credit].

Checked preparation accepts the assignor marker only for kind
`party_replacement`. Both preparation kinds emit `cap+acceptance` artifacts.
Preparation MUST refuse a successor whose immediate predecessor
or supersession target is still proposed [CAP-ASSIGNMENT-signing]. Ordinary quorum preparation MUST
refuse roles outside both acceptance rules, except for parties assenting
to an assignment [CAP-ASSIGNMENT-signing]. Acceptances and notices paired with a revision-8 charter
revision MUST themselves use protocol revision 8, with producers
using an issuance-eligible algorithm [CAP-ASSIGNMENT-signing].

In a view containing an accepted assignment, receipt verification MUST
compare the verified signing descriptor's party identity with the issuing
role's owner in the unique revision governing at `occurred_at`
[CAP-ASSIGNMENT-receipt-owner]. A verified signature from a former holder
returns `receipt_claims_mismatch` during the assignee's governing interval.
A predecessor that resumes supplies its own role binding
[CAP-ASSIGNMENT-receipt-owner].

At a contested instant, the receipt uses its named revision's keys and
ownership is undetermined. If no revision governs and a transfer of the
issuing role already took effect, the verified signer MUST match the
most recent effective transfer's holder, with ownership reported as
undetermined [CAP-ASSIGNMENT-receipt-owner].

## 7. Facts and error surface

Verification results are redacted structural facts, never raw artifacts.
A facts record MUST carry the closed not-verified floor naming everything
the record does not prove, and additions to the floor MUST accumulate
without suppression [CAP-FACTS-union-complete]. Failures are typed and
value-free: error codes are closed and rejected input is never echoed
into an error, so verification failures are safe to log.

Each verified signed-artifact facts record carries `envelope_digest` over
the exact compact bytes. Hash ASCII `charter-agreement-protocol/compact-envelope`
followed by NUL and the compact. Content digests keep their artifact
domains [CAP-FACTS-envelope-digest].

For termination verification, `observed_at` compares the issuer's signed
`effective_at` with a caller observation. Receipt and termination results
can report `before`, `equal`, or `after`. Verification reads no clock
[CAP-RECEIPT-issuer-time].

## 8. Conformance corpus

The certified conformance corpus binds every requirement's verdict to
executed cases: a runner MUST NOT report agreement for a case whose
projected output document differs from the certified expectation, and a
corpus whose declared expectations diverge from recomputed results fails
verification [CAP-CONFORMANCE-expectations-bound].

A corpus runner MUST return a typed outcome for every JSON input, including
malformed options and contexts [CAP-CONFORMANCE-runner-inputs]. A missing profile axis means the full axis;
an explicit null profile or axis is `invalid_profile`. It checks limits
before profile and profile before operation inputs. Case file readers MUST retain the distinction
between integer tokens and tokens with a fraction or exponent, including
whole-number floats such as `2.0` [CAP-CONFORMANCE-number-tokens].

Generated case files use the canonical case document with LF immediately
after the opening `[` of its nonempty `cases` array, after each comma
between cases, before its closing `]`, and at end of file. An empty
`cases` array stays `[]` with only the end-of-file LF. Readers accept
this layout and the compact canonical form used by frozen corpora.
The index authenticates the exact stored bytes.

The Elixir repository owns the canonical corpus. Consumers MUST pin an exact
source commit and the SHA-256 of the raw index bytes, check every case file
against its index digest, and compare the vendored bytes with the blobs at
that commit [CAP-CONFORMANCE-source-identity]. Full-capability
implementations MUST execute every row against `expect`
[CAP-CONFORMANCE-full-corpus]. A substrate without ML-DSA verification
MUST execute the same rows and use `expect_limited` where it is present
[CAP-CONFORMANCE-limited-corpus].
A capability diagnostic is distinct from a signature verdict.

## 9. Security and privacy posture

The threat model, the authorization boundary, and the data-exposure
analysis live in `security-considerations.md` and
`privacy-considerations.md`. In brief: signatures prove key-possession
statements, never real-world authority; equivocation and fork evidence is
retained, never adjudicated; and facts records are redacted so logs do
not expose retained signed artifacts.

## 10. References

- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement
  Levels", BCP 14, RFC 2119, March 1997.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key
  Words", BCP 14, RFC 8174, May 2017.
- [RFC7515] Jones, M., Bradley, J., Sakimura, N., "JSON Web Signature
  (JWS)", RFC 7515, May 2015.
- [RFC8259] Bray, T., "The JavaScript Object Notation (JSON) Data
  Interchange Format", RFC 8259, December 2017.
- [RFC3339] Klyne, G. and C. Newman, "Date and Time on the Internet:
  Timestamps", RFC 3339, July 2002.
- [RFC8032] Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital
  Signature Algorithm (EdDSA)", RFC 8032, January 2017.
- [RFC9864] "Fully-Specified Algorithms for JOSE and COSE", RFC 9864,
  October 2025.
- [RFC9964] "ML-DSA for JSON Object Signing and Encryption (JOSE) and
  CBOR Object Signing and Encryption (COSE)", RFC 9964, May 2026.
