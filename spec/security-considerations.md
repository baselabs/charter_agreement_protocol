# Security considerations

CAP verifies signed, byte-exact evidence and never authorizes anything.
This document is the normative threat model for the core specification
(`core.md`); the repository's implementation-facing security boundary is
documented in `../documentation/topics/verification/security-model.md`.

## Asset and adversary model

The assets are the signed artifacts themselves: party descriptor key
histories, charter revisions, acceptances, termination notices, and
receipts. The adversary is any party able to craft or replay artifact
bytes: a counterparty, a compromised intermediary store, or a malicious
host. The protocol assumes authenticated channels are NOT provided by CAP
itself — distribution is out of scope; what CAP provides is the ability
to verify, byte-exactly and offline, that the artifacts you hold are the
artifacts that were signed, and to see the structural facts (forks,
contested views, supersession) they encode.

## The non-authorizing floor

Verification proves key-possession and structural statements only. Every
facts record carries a closed `not_verified` floor — tenancy, live
policy, authority, effect ownership, execution, billing, evaluation
truth, legal validity, term satisfaction, view completeness,
counterparty view, and wall clock — and omissions only ever accumulate.
No CAP output may be treated as authorization, adjudication, or an
observed effect. This floor is the protocol's primary security property:
a host that acts on CAP evidence does so on its own authority, with the
evidence in hand.

## Signature and key threats

- **Forged signatures.** Every attached artifact carries a signature
  under a registered algorithm (Ed25519, or ML-DSA-44, ML-DSA-65 or
  ML-DSA-87 from `protocol_revision` 3; core section 4.1) over the exact
  RFC 7515 signing-input bytes, under a key resolved from the declared
  descriptor history. Full-context verification checks the signature; a
  receipt checked against only an unsigned revision explicitly reports
  `signature` in `not_verified` because it has no descriptor key. Digest
  comparison is constant-time.
- **Key-confusion and typ confusion.** The protected header is closed to
  `alg`, `kid`, and `typ`; the `typ` value must match the expected
  artifact type for the call, preventing one artifact type from being
  replayed as another. The `kid` is a lookup hint with no authority;
  resolution always passes through the declared key history.
- **Non-canonical encodings.** The single Ed25519 point rule in
  [core section 4](core.md#4-artifacts) applies to both
  public keys and signature `R` before verification.
- **Key compromise.** Compromise of an active key lets the adversary
  sign as that party from the compromise instant. The protocol's answer
  is evidence, not prevention: descriptor succession with re-verified
  predecessor binding makes history append-only-and-checkable; equivoked
  positions (two signatures by the same descriptor and role at one
  revision number over different digests) surface as equivocation
  evidence with no winner selected. Rotating to a successor descriptor
  and countersigning a supersession repair is the recovery path.

## Fork, equivocation, and suppression threats

A verifier must never silently collapse a fork. Forked chain topology,
contested governing views, receipt chain conflicts, and superseded
descriptor positions are all reported as first-class facts; the mutation
battery proves that suppressing any of them turns the corpus red. The
designed non-goal: CAP does not adjudicate which sibling is "real" —
reporting both, with `contested` governance, is the honest answer inside
an unresolved fork, and unilateral host action there is out of model.

## Canonicalization and substitution attacks

All signed bytes are canonical JSON under a fixed, codec-enforced
grammar; member-order tricks, number-representation tricks, duplicate
names, and non-character code points are rejected at decode. Digests are
domain-separated so content cannot be replayed across domains
(`legal_text` content cannot substitute for a descriptor digest, and so
on), and digest-bearing members are cross-checked against recomputed
values rather than trusted.

## Extension surface

Unknown critical extension namespaces fail closed. Unknown optional
namespaces are retained byte-exactly and quarantined — never interpreted,
never entering typed extension facts — so a malicious optional body cannot
affect verification outcomes. Registered critical bodies validate against
the exact schema digest compiled into the registry (see
`registry-policy.md`).

## Resource-exhaustion posture

Every decoder and verifier operates under caller-supplied ceilings
(bytes, nesting, item counts, string lengths). The byte ceiling is checked
before parsing; structural ceilings are enforced during bounded parsing and
validation. Inputs arrive as already-materialized
binaries — CAP never reads streams and never grows a buffer, so the byte
ceiling bounds parse work; bounding transport and materialization is the
caller's side of the boundary. There is no runtime schema-intake
surface: the runtime table-driven validator compiles protocol-owned
definitions only (it never evaluates an untrusted schema document). The
2020-12 bounded-subset validator that checks the wire-grammar schemas in
`schemas/` is development-side tooling with metered complexity and no
regular-expression or network-fetching surface. Verification reads no
clock and performs no I/O.

## Operational notes for implementers

- Never log rejected input: error codes are closed and value-free by
  design; keep it that way in host logging.
- Hosts that assemble compacts from externally produced signatures must
  post-verify the assembled artifact through CAP before use.
- The demo fixtures and corpus vectors are never trust anchors.

A successor opens its predecessor's promise with all active keys, including any
retained overlap keys. A predecessor can sign multiple valid openings. Hosts can
check the union of observed publications for forks. A publication attests only to
the signatures and relationships in its supplied view.
