# Overview

<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

Use this overview to decide which CAP artifacts your application needs.
Companies or their software agents agree on terms. Later they amend them, maybe end
them, and act under them in between. Each party keeps its own records. CAP gives
parties signed, byte-exact artifacts they can exchange and verify without a shared
database.

## The questions CAP answers

- **Which revision is in force right now?** Agreements change. Parties need the
  same answer for the same instant, computed from evidence each can check.
- **Did this exact revision meet its acceptance requirements?** An acceptance
  signs claims naming the revision's digest and coordinates, with a key that
  verifiers can trace to the signer's published key history.
- **What if a party signs two different revisions at the same number?** CAP keeps both
  as evidence and, for an instant at which both compete, reports the charter as
  contested. A new revision that meets its acceptance requirements and descends
  from or supersedes each competing revision repairs the fork. The answer
  is per instant, so a contest also ends at instants after a competing revision's
  effective window closes; the fork evidence stays in the facts either way.
- **Which revision was an action taken under?** A receipt ties a signed action to the
  exact revision and deployment it ran under, so anyone can check it later.

CAP answers these with facts derived from verified signatures and digests. It does not
answer whether the evidence is enough for your purpose. That is your application's
decision.

## How the artifacts fit together

This diagram shows a legacy two-party charter.

```mermaid
flowchart LR
  D1[Party descriptor<br/>party A's keys] --> A1[Acceptance by A]
  D2[Party descriptor<br/>party B's keys] --> A2[Acceptance by B]
  R[Charter revision<br/>the terms] --> A1
  R --> A2
  A1 --> G{Governing<br/>revision}
  A2 --> G
  T[Termination notice] --> G
  G --> RC[Receipt<br/>an action under that revision]
```

- A **party descriptor** is one party's signed key history. Each new descriptor is
  signed by a key from the one before it, so a rotation or a retired key stays
  visible.
- A **charter revision** is the agreed terms as canonical JSON. It names its parties
  (by their descriptor digests), the digest of the legal text, whether the legal text
  or machine-readable terms govern, when it takes effect, and the allowed termination
  reasons. Revisions are unsigned. Assent comes from acceptances.
- An **acceptance** is one party's signed assent naming one exact revision by digest.
  Legacy revisions need both parties' assent. Revision 8 applies current and inherited
  quorums and requires every party's assent for a party assignment.
- A **termination notice** is one party's signed notice for a stated instant and a
  reason the revision lists. One qualifying notice can close a legacy charter.
  Revision 8 requires a quorum for the same reason and instant.
- A **receipt** is a signed record of an action, tied to the revision that governed it.

`verify_chain/5` takes the descriptors, revisions, acceptances and termination
notices as raw bytes, verifies every one, and returns facts about the whole set.
Receipts are verified separately, with `verify_receipt/3` against those facts. `governing_revision/2` then tells you which revision was in
force at a given instant. The [artifacts reference](../../reference/artifacts.md) lists every member,
and [verification semantics](../verification/verification.md) explains how forks, supersession and
termination work.

## What CAP checks and what it leaves to you

CAP checks:

- every signature, against the key the signer's descriptor history says was active;
- that each acceptance names the exact revision bytes and a party the revision lists;
- key-history continuity, and forks in a history;
- which revision governs at an instant, and when the view is contested;
- that every artifact is canonical, well formed, and within the size limits you set.

CAP does not decide, and says so in every result:

- whether a party may take an action;
- whether the terms were met;
- whether an effect actually happened;
- legal validity;
- whether you were shown every artifact that exists;
- what time it is. You pass the instant in.

Each facts record carries this list under `not_verified`, and no option can shorten it.
The [security model](../verification/security-model.md) covers what that means for an application.

## Design choices that matter to you

- **Same bytes, same answer.** Encoding is strict: unpadded base64url, canonical
  JSON, and domain-separated SHA-256 digests. Two implementations (this one, and the
  TypeScript verifier) must produce byte-identical reports on every case in the
  conformance corpus.
- **No silent tie-breaks.** A fork is reported as a fork. Nothing in CAP orders
  digests to pick a winner.
- **No side effects.** Verification reads no clock, file, network or environment. You
  supply the time, the limits and the key material.
- **Errors you can log.** Every failure is a typed error with a fixed code. Errors
  never contain the input that failed.
- **No runtime dependencies.** CAP uses OTP's `:crypto` and nothing else.

## Related protocols

- **Agent Blueprint Protocol (ABP).** A revision can name, for each party, the exact
  agent build and deployment it runs. CAP checks that those digests are byte-exact;
  ABP defines what they mean.
- **Bounded Authority Protocol (BAP).** A receipt's `grant` member can carry the digest
  of a BAP grant. CAP checks the digest bytes; BAP defines what a grant is.

CAP uses neither package at runtime. It shares fixed test vectors with both.

## CAP packages

| Package | Language | Role |
|---|---|---|
| `charter_agreement_protocol` (this package) | Elixir | Reference verifier and the bytes to sign |
| [`charter_agreement_signer`](https://hex.pm/packages/charter_agreement_signer) | Elixir | Signs artifacts with your key handle |
| [`@charter-agreement-protocol/verifier`](https://www.npmjs.com/package/@charter-agreement-protocol/verifier) | TypeScript | Independent verifier |
| [`@charter-agreement-protocol/signer`](https://www.npmjs.com/package/@charter-agreement-protocol/signer) | TypeScript | Signer for Node |

## What CAP is not

- Not an identity provider. A descriptor proves key continuity, not who a company is.
- Not a revocation service. It does not check live revocation or transparency logs.
- Not a policy engine. It does not evaluate terms.
- Not a record of effects. A receipt that says an effect was committed is the issuing
  party's signed claim, not proof the effect happened.
- Not legal advice. Legal validity is outside every result.
