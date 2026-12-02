# Charter Agreement Protocol

<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

[![CI](https://github.com/baselabs/charter_agreement_protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/baselabs/charter_agreement_protocol/actions/workflows/ci.yml)
[![Hex](https://img.shields.io/hexpm/v/charter_agreement_protocol.svg)](https://hex.pm/packages/charter_agreement_protocol)
[![HexDocs](https://img.shields.io/badge/docs-HexDocs-blue.svg)](https://hexdocs.pm/charter_agreement_protocol/)
[![License](https://img.shields.io/hexpm/l/charter_agreement_protocol.svg)](https://www.apache.org/licenses/LICENSE-2.0)

CAP is an Elixir library and a format for verifying agreements between independent
parties. Use it to check the exact bytes each party signed, which revision governed
at a given time, and which revision a signed receipt names. Verification runs offline
and returns evidence for the application to act on.

## Why use CAP with the agents you already run

Your agents already do the work. CAP keeps the agreement they work under: the exact terms each
party signed, which version is in force, and which version an action was taken under. It runs
beside your agents and changes nothing about how they run. When agents from different companies
deal with each other, both sides get the same record of what was agreed.

| | Your agents today | With CAP added |
|---|---|---|
| What did the other party agree to? | A PDF, an email, or a row in your database | The exact bytes each party signed with its own key |
| Which version applied on a given date? | Whatever your records say now | Worked out from the signed versions for any moment you name, by anyone who holds them |
| Terms change, a party is replaced, or the agreement ends | Someone edits the record | Each step is signed: a new version the parties accept, the leaving party's signed consent to its replacement, a notice of termination with a reason and a date |
| More than two parties | One copy per pair of parties | One agreement for any number of parties; a version can require acceptance by a set number of them |
| Two versions are in circulation | Usually found during a dispute | Conflicting signed versions, or one party signing two different versions of the same step, are reported as evidence |
| What did an agent do, and under which terms? | Your logs, which you control and can edit | A signed receipt names the exact version; checking it shows whether that version was in force and whether the record shows conflicting versions |
| Which agent build did it? | Your deployment history | A version can name the exact agent build each party runs; a receipt from another build does not check out against it |
| A party changes or retires a key | Keys are exchanged again by hand | Each party publishes a signed key history and can commit to its next keys in advance |
| Who can check all of this | The operator, from its own systems | Anyone, offline, with no server or shared account; two independent verifiers, in Elixir and TypeScript, must agree on every case in a public test corpus |

**In everyday terms.**

- A buyer's purchasing agent and a supplier's sales agent agree a rate in March. The rate changes
  in May. In June the two companies disagree about which rate applied to an order. Both run the
  same check on the signed versions and the order's receipt and get the same answer. CAP settles
  which version governed; whether the invoice is then paid is your code's call.
- A partner company switches the agent software it uses. The agreement names the old build, so
  receipts from the new one stop checking out until both sides sign a version that names it. CAP
  reports the mismatch; what your systems do with such a receipt is up to you.
- A counterparty's agent sends two different "final" versions to two of your teams. CAP reports
  the conflict instead of letting each team act on its own copy. Which version your teams follow
  stays your decision.

**Where CAP adds little**

If all your agents work for one company and one database is the source of truth, a terms table
with change history, access control and audit logs gives you most of this.

**Where CAP earns its place**

- Another company, an auditor or a regulator has to rely on the record without trusting your systems.
- Agents from different companies work under the same terms and need the same answer about them.
- The other side needs a commitment your party signed, not a copy of your database.
- A record has to be checked years later, offline, by software that shares no code with yours.

**What CAP does not do**

CAP does not stop an agent from acting outside the terms. It checks evidence and reports what it
proves and what it does not. Keep your own checks in code for what an agent may do, and use CAP's
results in them.

**Related open protocols.** Each does one job and can be used without the others. [ABP](https://github.com/baselabs/agent_blueprint_protocol) describes an agent and its declared limits so a host can check them. [CAP](https://github.com/baselabs/charter_agreement_protocol) records what the parties agreed and which version is in force. [BAP](https://github.com/baselabs/bounded_authority_protocol) lets a service check a signed grant for each action an agent attempts. [RequestSeal](https://github.com/baselabs/request_seal) lets a receiver check which key signed each HTTP request or response and that the signed parts arrived unchanged.

## Install

Add the dependency to `mix.exs` and run `mix deps.get`.

```elixir
{:charter_agreement_protocol, "~> 2.0"}
```

## Verify a charter

Load a signed artifact set from the conformance corpus that ships with CAP.

```elixir
alias CharterAgreementProtocol, as: CAP

%{"cases" => cases} =
  :charter_agreement_protocol
  |> Application.app_dir("priv/conformance/cases/chain-verify.json")
  |> File.read!()
  |> JSON.decode!()

%{"input" => artifacts} = Enum.find(cases, &(&1["id"] == "chain-dual-acceptance-valid"))

{:ok, facts} =
  CAP.verify_chain(
    artifacts["revisions"],
    artifacts["acceptances"],
    artifacts["descriptors"],
    artifacts["terminations"],
    CAP.Limits.default()
  )

CAP.governing_revision(facts, ~U[2026-09-01 00:00:00Z])
#=> {:ok, "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o"}
```

## Documentation

- Tutorials: [Verify your first charter](documentation/tutorials/getting-started.md),
  [produce and verify artifacts](documentation/tutorials/produce-and-verify.md),
  [charter tour](documentation/tutorials/charter-tour.livemd), and
  [fork repair](documentation/tutorials/fork-repair.livemd).
- Topics: [Overview](documentation/topics/design/overview.md),
  [verification](documentation/topics/verification/verification.md), and
  [security model](documentation/topics/verification/security-model.md).
- How-to: [Integrate CAP](documentation/how-to/integration.md),
  [recipes](documentation/how-to/recipes.md), and
  [upgrade](documentation/how-to/upgrading-verification-identity.md).
- Reference: [Elixir API](https://hexdocs.pm/charter_agreement_protocol/CharterAgreementProtocol.html),
  [wire specification](spec/core.md), and
  [cheatsheet](documentation/reference/cheatsheet.cheatmd).

## Compatibility

See [compatibility](documentation/reference/compatibility.md) for supported releases,
runtime requirements, and verification errata.

## License

[Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0). See [IPR](IPR.md)
for the contribution terms.
