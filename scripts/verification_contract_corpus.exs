defmodule CharterAgreementProtocol.VerificationContractCorpus do
  @moduledoc false

  alias CharterAgreementProtocol.{Base64Url, Canonicalization, ConformanceFixtureKeys, Digest}

  @different "sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

  def cases do
    {public, private} = ConformanceFixtureKeys.ed25519(1)

    key = %{
      "key_id" => "possession-key",
      "algorithm" => "Ed25519",
      "public_key" => Base64Url.encode(public),
      "status" => "active"
    }

    thumbprint =
      key
      |> Map.take(["algorithm", "public_key"])
      |> digest(:signer_key)

    genesis_claims = %{
      "protocol_revision" => 8,
      "descriptor_number" => 1,
      "verification_keys" => [key],
      "attestation_hints" => [],
      "extensions" => %{"critical" => %{}, "optional" => %{}},
      "effective_from" => "2026-08-25T10:00:00Z",
      "next_key_commitment" => digest([thumbprint], :descriptor_next_keys)
    }

    genesis = digest(genesis_claims, :party_descriptor_content)
    genesis_compact = compact(genesis_claims, private)

    claims = %{
      genesis_claims
      | "protocol_revision" => 9,
        "descriptor_number" => 2,
        "effective_from" => "2026-08-25T10:00:01Z"
    }

    claims =
      claims
      |> Map.delete("next_key_commitment")
      |> Map.put("party_id", genesis)
      |> Map.put("prev_descriptor_digest", genesis)

    next = digest(claims, :party_descriptor_content)
    proof = proof(next, thumbprint, private)
    proven = Map.put(claims, "possession_proofs", [proof])
    successor = compact(proven, private)
    changed = compact(%{proven | "effective_from" => "2026-08-25T10:00:02Z"}, private)
    downgraded = downgraded(claims, next, private)

    publication = %{
      "protocol_revision" => 9,
      "party_id" => genesis,
      "current_descriptor_digest" => genesis,
      "next_descriptor_digest" => next,
      "descriptors" => [genesis_compact, successor]
    }

    publication_text = canonical(publication)

    [
      row(
        "descriptor-possession-opens-promise",
        "party_descriptor.verify",
        "valid",
        %{"compact" => successor, "predecessor_compacts" => [genesis_compact]},
        valid(%{"descriptor_digest" => next, "party_id" => genesis, "descriptor_number" => 2})
      ),
      row(
        "descriptor-possession-binds-claims",
        "party_descriptor.verify",
        "signature_invalid",
        %{"compact" => changed, "predecessor_compacts" => [genesis_compact]},
        invalid("descriptor_possession_invalid")
      ),
      row(
        "descriptor-possession-no-downgrade",
        "descriptor_chain.verify",
        "chain_invalid",
        %{"compacts" => [downgraded, successor, genesis_compact]},
        invalid("descriptor_revision_downgrade")
      ),
      row(
        "descriptor-checkpoint-missing",
        "descriptor_chain.verify",
        "chain_invalid",
        %{"compacts" => [genesis_compact], "descriptor_checkpoint" => next},
        invalid("descriptor_checkpoint_mismatch")
      ),
      row(
        "descriptor-publication-possession-history",
        "descriptor_publication.verify",
        "valid",
        %{"text" => publication_text, "party_id" => genesis, "descriptor_checkpoint" => genesis},
        valid(%{
          "publication_digest" => digest(publication, :descriptor_publication_content),
          "party_id" => genesis,
          "current_descriptor_digest" => genesis,
          "next_descriptor_digest" => next,
          "commitment_status" => "opened"
        })
      ),
      row(
        "descriptor-publication-party-pin-mismatch",
        "descriptor_publication.verify",
        "invalid_constraint",
        %{"text" => publication_text, "party_id" => @different},
        invalid("descriptor_party_mismatch")
      ),
      row(
        "descriptor-publication-legacy-wrapper-refused",
        "descriptor_publication.verify",
        "invalid_constraint",
        %{"text" => canonical(%{publication | "protocol_revision" => 8})},
        invalid("descriptor_publication_invalid")
      )
    ]
  end

  def project(%{"id" => "receipt-legacy-successor-without-accepted-parent"} = row) do
    # Both revisions remain proposed, so the view supplies no receipt verification key.
    %{row | "class" => "signature_invalid", "expect" => invalid("signature_invalid")}
  end

  def project(%{"surface" => "receipt.verify", "input" => %{"revision_text" => text}} = row)
      when is_binary(text) do
    if row["id"] == "receipt-malformed-revision-context",
      do: row,
      else: Map.put(row, "expect", invalid("signature_unverifiable"))
  end

  def project(%{"surface" => "receipt.verify", "expect" => %{"output" => output}} = row) do
    named =
      case row["id"] do
        "receipt-hidden-sibling-conflict" ->
          "absent_at_or_below_head"

        "receipt-partial-view-missing-acceptance" ->
          "proposed"

        _other ->
          if output["deployment_digest_matched"], do: "accepted", else: "absent_above_head"
      end

    fork? =
      output["view_fork"] == "forked" or
        (output["chain_conflict"] == "fork_evidenced" and named != "absent_at_or_below_head")

    output =
      output
      |> Map.delete("chain_conflict")
      |> Map.put("view_fork", if(fork?, do: "forked", else: "none"))
      |> Map.put("named_revision", named)
      |> Map.put("deployment_digest_matched", named == "accepted")

    put_in(row, ["expect", "output"], output)
  end

  def project(
        %{
          "surface" => "descriptor_chain.verify",
          "expect" => %{"output" => %{"topology" => "forked"} = output}
        } = row
      ) do
    [genesis | _successors] = row["input"]["compacts"]
    [_header, payload, _signature] = String.split(genesis, ".")
    {:ok, payload} = Base64Url.decode(payload)
    fork_point = :party_descriptor_content |> Digest.hash(payload) |> Digest.to_tagged()
    siblings = output["sibling_descriptors"]

    output =
      output
      |> put_in(["positions", fork_point], "superseded")
      |> Map.put("fork_point", fork_point)
      |> Map.put("branches", Map.new(siblings, &{&1, &1}))

    put_in(row, ["expect", "output"], output)
  end

  def project(row), do: row

  def receipt_cases(rows) do
    sample = Enum.find(rows, &(&1["id"] == "receipt-signed-governing-match"))
    compact = sample["input"]["compact"]
    output = sample["expect"]["output"]

    observed =
      sample
      |> put_in(["id"], "receipt-observed-after-occurrence")
      |> put_in(["input", "observed_at"], "2026-08-27T00:00:00Z")
      |> put_in(["expect", "output", "issuer_time_ordering"], "before")

    [
      row(
        "receipt-claims-decode",
        "receipt.decode",
        "valid",
        %{"compact" => compact},
        valid(%{
          "receipt_digest" => output["receipt_digest"],
          "revision_digest" => output["revision_digest"],
          "outcome" => output["outcome"],
          "envelope_digest" => :compact_envelope |> Digest.hash(compact) |> Digest.to_tagged()
        })
      ),
      row(
        "receipt-claims-decode-framing",
        "receipt.decode",
        "invalid_encoding",
        %{"compact" => "invalid"},
        invalid("compact_invalid")
      ),
      observed
    ]
  end

  def chain_cases(rows) do
    sample = Enum.find(rows, &(&1["id"] == "chain-dual-acceptance-valid"))

    [
      row(
        "chain-expect-head-mismatch",
        "chain.verify",
        "chain_invalid",
        Map.put(sample["input"], "expect", %{"head_digest" => @different}),
        invalid("chain_head_mismatch")
      ),
      row(
        "chain-expect-minimum-mismatch",
        "chain.verify",
        "chain_invalid",
        Map.put(sample["input"], "expect", %{"min_revision_number" => 2}),
        invalid("chain_revision_below_minimum")
      )
    ]
  end

  defp downgraded(claims, next, private) do
    next_claims = %{
      claims
      | "protocol_revision" => 8,
        "descriptor_number" => 3,
        "effective_from" => "2026-08-25T10:00:02Z",
        "prev_descriptor_digest" => next
    }

    compact(next_claims, private)
  end

  defp proof(digest, thumbprint, private) do
    body = %{
      "descriptor_digest" => digest,
      "key_thumbprint" => thumbprint,
      "algorithm" => "Ed25519"
    }

    transcript = "charter-agreement-protocol/descriptor-possession" <> <<0>> <> canonical(body)
    %{"key_thumbprint" => thumbprint, "signature" => sign(transcript, private)}
  end

  defp compact(claims, private) do
    header = %{"alg" => "Ed25519", "kid" => "possession-key", "typ" => "cap+party"}
    message = Base64Url.encode(canonical(header)) <> "." <> Base64Url.encode(canonical(claims))
    message <> "." <> sign(message, private)
  end

  defp sign(message, private),
    do: Base64Url.encode(:crypto.sign(:eddsa, :none, message, [private, :ed25519]))

  defp canonical(value) do
    {:ok, bytes} = Canonicalization.encode_plain(value)
    bytes
  end

  defp digest(value, domain), do: domain |> Digest.hash(canonical(value)) |> Digest.to_tagged()

  defp row(id, surface, class, input, expect),
    do: %{
      "id" => id,
      "surface" => surface,
      "class" => class,
      "input" => input,
      "expect" => expect
    }

  defp valid(output), do: %{"status" => "valid", "output" => output}
  defp invalid(code), do: %{"status" => "invalid", "error_code" => code}
end
