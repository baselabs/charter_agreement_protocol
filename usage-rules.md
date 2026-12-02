# CAP usage rules

<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

Apply these rules when writing or reviewing code that verifies CAP artifacts.
See [compatibility](documentation/reference/compatibility.md) for supported
releases and runtime requirements.

## Verify the original bytes

Pass the exact bytes you received to `CharterAgreementProtocol.verify_chain/5`.
Keep the bytes with the result so you can verify them again later.

```elixir
alias CharterAgreementProtocol, as: CAP

# Correct: forward the original revision bytes.
CAP.verify_chain(revisions, acceptances, descriptors, terminations, CAP.Limits.default())

# Incorrect: re-encode revisions before verification.
rewritten = Enum.map(revisions, fn bytes -> bytes |> JSON.decode!() |> JSON.encode!() end)
CAP.verify_chain(rewritten, acceptances, descriptors, terminations, CAP.Limits.default())
```

## Handle every verification result

Match the tagged result and handle `:none` and `:contested` separately. Use
the error code from `%CharterAgreementProtocol.Error{}` for a failed check.

```elixir
# Correct: retain each result for the application's policy to handle.
case CAP.governing_revision(facts, at) do
  {:ok, :none} -> :no_governing_revision
  {:ok, :contested} -> :conflicting_revisions
  {:ok, digest} -> {:governing_digest, digest}
  {:error, %CAP.Error{code: code}} -> {:verification_failed, code}
end

# Incorrect: this also matches :none and :contested as if they were digests.
{:ok, digest} = CAP.governing_revision(facts, at)
```

## Keep signing custody in the application

Use `CharterAgreementProtocol.prepare_signing/5` before asking your signer to
sign `plan.signing_input.message`. Pass the signature and the same plan to
`CharterAgreementProtocol.finish_signing/2`.

```elixir
# Correct: sign the exact message from the plan.
with {:ok, plan} <- CAP.prepare_signing(kind, input, context, limits, profile),
     {:ok, signature} <- sign.(plan.signing_input.message) do
  CAP.finish_signing(plan, signature)
end

# Incorrect: a signature over the payload alone omits the protected header.
sign.(plan.signing_input.payload_segment)
```

Use [the integration guide](documentation/how-to/integration.md) for the
application boundary and [the producer tutorial](documentation/tutorials/produce-and-verify.md)
for a complete signing example.
