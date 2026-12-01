# Charter Agreement Protocol

CAP is a format and a verifier for agreements between independent parties.
Each party signs exact bytes, and anyone holding those bytes can check later, with
no server and no shared account, what was agreed, which revision was in force at a
given moment, and which agreement a signed action was taken under.

CAP verifies evidence. It never decides anything for you. Every verification result
says what was proven and lists, by name, what it does not prove (who may act, whether
terms were met, legal validity, and so on). Your application makes those calls.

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

## Descriptor rotation

Use `descriptor_next_key_commitment/2` to commit to a successor’s active keys.
Sign the revision-8 successor with an active predecessor key and pass the signed
history to `encode_descriptor_publication/2` and `verify_descriptor_publication/3`.
The returned facts identify the named pair and the verified opening status.

## When to use it

Use CAP when charter parties need agreement evidence they can exchange as files or
messages and re-check at any time:

- bilateral terms between companies or between their software agents;
- a party's key history, so rotations and retirements stay checkable;
- signed receipts that tie an action to the agreement it was taken under.

Do not use CAP to decide whether an action is allowed, to check live revocation, to
evaluate contract terms, or to settle legal questions. CAP reports evidence for those
decisions. The [security model](docs/guides/security-model.md) lists exactly what is
and is not proven.

## Install

```elixir
def deps do
  [{:charter_agreement_protocol, "~> 1.3"}]
end
```

CAP requires Elixir `~> 1.19` (tested on 1.19 and 1.20) on Erlang/OTP 28 or 29, and has no runtime
dependencies beyond OTP's `:crypto`. To verify ML-DSA (post-quantum) signatures, OTP
must be linked against OpenSSL 3.5 or later. `CharterAgreementProtocol.capabilities/0`
tells you what your runtime can verify.

## Verify a charter

The package ships a two-party charter you can verify right away:

```elixir
alias CharterAgreementProtocol, as: CAP

set =
  :charter_agreement_protocol
  |> Application.app_dir("priv/conformance/cases/chain-verify.json")
  |> File.read!()
  |> JSON.decode!()
  |> Map.fetch!("cases")
  |> Enum.find(&(&1["id"] == "chain-dual-acceptance-valid"))
  |> Map.fetch!("input")

{:ok, facts} =
  CAP.verify_chain(set["revisions"], set["acceptances"], set["descriptors"],
                   set["terminations"], CharterAgreementProtocol.Limits.default())

CAP.governing_revision(facts, ~U[2026-09-01 00:00:00Z])
#=> {:ok, "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o"}
```

`verify_chain/5` checks every signature, key history and acceptance from the raw
bytes. `governing_revision/2` returns the revision in force at that instant, or
`:contested` when two valid revisions compete, or `:none` when nothing is in force.
It never picks a winner silently.

[Your first verified charter](docs/guides/getting-started.md) walks through this and
what the facts mean.

## Produce artifacts

CAP builds the exact bytes to sign and checks the result. Signing happens outside CAP,
with your keys. With your own signing code, call `prepare_signing/5` first: before a
signature exists, it checks the claims, the context, your limits and profile, and that
your key is one your own descriptor names. It checks the key's scope when the
descriptor declares one. Sign `plan.signing_input.message`, then
`finish_signing/2` assembles the compact and verifies it. The companion package
[`charter_agreement_signer`](https://hex.pm/packages/charter_agreement_signer) does all of
this for you: it takes your key handle, refuses before the key is used when the artifact
would not verify, and returns only artifacts that verify.
[Produce and verify with the signer](docs/guides/produce-and-verify.md) shows the whole
flow.

## The artifacts

| Artifact | Form | What it records |
|---|---|---|
| Party descriptor | signed (`cap+party`) | One party's verification keys and their history (Ed25519, and ML-DSA from protocol revision 3) |
| Charter revision | canonical JSON | The agreed terms: parties, legal text digest, which text governs, when it takes effect, termination reasons |
| Acceptance | signed (`cap+acceptance`) | One party's signed assent to exact revision bytes |
| Termination notice | signed (`cap+termination`) | One party's notice for a stated instant and a listed reason |
| Receipt | signed (`cap+receipt`) | A signed action tied to the exact revision it was taken under |

## The family

| Package | Language | Role |
|---|---|---|
| `charter_agreement_protocol` (this package) | Elixir | Reference verifier and the bytes to sign |
| [`charter_agreement_signer`](https://hex.pm/packages/charter_agreement_signer) | Elixir | Signs artifacts with your key handle |
| [`@charter-agreement-protocol/verifier`](https://www.npmjs.com/package/@charter-agreement-protocol/verifier) | TypeScript | Independent second verifier (2.0.1 for CAP 1.3.1) |
| [`@charter-agreement-protocol/signer`](https://www.npmjs.com/package/@charter-agreement-protocol/signer) | TypeScript | Signer for Node |

The two verifiers share no code. Both must give the same answer, byte for byte, on
every case in the conformance corpus that ships with this package.

The Elixir repository owns the canonical fixtures. TypeScript consumers pin
the source commit and raw index SHA-256. The corpus includes full and
capability-limited expectations for Node and browser verification.
Generated case files store one canonical case per line.

## Documentation

- [Overview](docs/guides/overview.md): how the artifacts fit together.
- Tutorials: [your first verified charter](docs/guides/getting-started.md),
  [produce and verify with the signer](docs/guides/produce-and-verify.md), and two
  Livebook notebooks ([charter tour](docs/notebooks/charter-tour.livemd),
  [fork repair](docs/notebooks/fork-repair.livemd)).
- How-to: [integrate CAP into an application](docs/guides/integration.md),
  [recipes](docs/guides/recipes.md), [handle errors](docs/guides/error-codes.md),
  [upgrade](docs/guides/upgrading-verification-identity.md),
  [implement CAP in another language](docs/guides/implementing.md).
- Reference: [cheatsheet](docs/guides/cheatsheet.cheatmd),
  [artifacts](docs/guides/artifacts.md),
  [limits and profiles](docs/guides/limits-and-profiles.md),
  [the conformance corpus](docs/guides/conformance.md),
  [glossary](docs/guides/glossary.md), and the
  [specification](spec/core.md).

## Status

CAP 1.3.1 verifies revision-8 descriptor commitments and publications,
acceptance and termination quorums, and declared party assignments.
Descriptor scopes determine which keys can contribute to those quorums and
to assignment assent. Every charter successor needs an accepted predecessor.
On replay, a signed legacy successor of an unsigned genesis can lose governing
status. Use `inspect_receipt/4` to export the signed segments, key provenance,
and comparisons with your retained grant digest and governing revision.

See the [changelog](CHANGELOG.md) and the
[upgrade guide](docs/guides/upgrading-verification-identity.md).

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) covers setup and the checks every change must pass.
Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0, maintained by BaseLabs Holdings LLC. See LICENSE and NOTICE, and
IPR.md for contributions.
