defmodule CharterAgreementProtocol.VerificationContractTest do
  use ExUnit.Case, async: true

  alias CharterAgreementProtocol, as: CAP

  alias CharterAgreementProtocol.{
    Base64Url,
    Canonicalization,
    Capability,
    Capability.Profile,
    ChainFixture,
    CharterRevision,
    DescriptorFixture,
    Digest,
    Error,
    Limits,
    ReceiptFixture,
    SigningRequest,
    Timestamp
  }

  @limits Limits.default()
  @missing "sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

  test "possession requests bind the canonical claims, and continuity signs the proofs" do
    {key, private} = DescriptorFixture.key(1, "genesis-key")
    claims = claims([key])

    assert {:ok, [%SigningRequest{} = request]} =
             CAP.descriptor_possession_signing_inputs(claims, @limits)

    {:ok, identity} = CAP.signer_thumbprint(key)
    content = digest_claims(claims)

    {:ok, transcript_claims} =
      Canonicalization.encode_plain(%{
        "descriptor_digest" => content,
        "algorithm" => "Ed25519",
        "key_thumbprint" => identity
      })

    assert request == %SigningRequest{
             purpose: :descriptor_possession,
             kind: :party_descriptor,
             protocol_revision: 9,
             kid: "genesis-key",
             alg: "Ed25519",
             transcript:
               "charter-agreement-protocol/descriptor-possession" <>
                 <<0>> <>
                 transcript_claims
           }

    signed_claims = add_proofs(claims, %{"genesis-key" => private})
    {:ok, public} = Base64Url.decode(key["public_key"])
    input = %{"claims" => signed_claims, "kid" => "genesis-key", "public_key" => public}

    assert {:ok, plan} =
             CAP.prepare_signing(:party_descriptor, input, nil, @limits, Profile.full())

    assert plan.request.purpose == :descriptor_continuity
    assert plan.request.transcript == plan.signing_input.message
    assert {:ok, compact} = CAP.finish_signing(plan, sign(plan.request.transcript, private))

    assert {:ok, decoded} = CAP.decode_party_descriptor(compact, @limits)
    assert CAP.descriptor_digest(decoded) == content
    assert {:ok, facts} = CAP.verify_descriptor(compact, nil, @limits)
    assert facts.party_id == content
    assert facts.envelope_digest == envelope_digest(compact)

    alternative =
      DescriptorFixture.compact(signed_claims, "genesis-key", private,
        protected: %{"alg" => "EdDSA", "typ" => "cap+party", "kid" => "genesis-key"}
      )

    assert {:ok, other} = CAP.verify_descriptor(alternative.compact, nil, @limits)
    assert other.descriptor_digest == facts.descriptor_digest
    refute other.envelope_digest == facts.envelope_digest

    {:ok, envelope_only} = Profile.new(algorithms: ["EdDSA"])
    expected = Error.new(:algorithm_outside_profile, ["party_descriptor", "possession_proofs"])

    assert {:error, ^expected} =
             CAP.verify_descriptor(alternative.compact, nil, @limits, envelope_only,
               descriptor_checkpoint: content
             )
  end

  test "proof sets reject omitted, repeated, reordered, foreign and transplanted proofs" do
    {left, left_private} = DescriptorFixture.key(1, "genesis-key")
    {right, right_private} = DescriptorFixture.key(2, "right")
    {retired, retired_private} = DescriptorFixture.key(3, "retired", "retired")
    claims = claims([left, right, retired])

    valid =
      add_proofs(claims, %{"genesis-key" => left_private, "right" => right_private})

    [first, second] = valid["possession_proofs"]
    {:ok, retired_thumbprint} = CAP.signer_thumbprint(retired)

    retired_proof = %{
      "key_thumbprint" => retired_thumbprint,
      "signature" => Base64Url.encode(sign("unrelated", retired_private))
    }

    for invalid <- [
          Map.put(valid, "possession_proofs", [first]),
          Map.put(valid, "possession_proofs", [first, first]),
          Map.put(valid, "possession_proofs", [%{first | "signature" => "="}, second]),
          Map.put(valid, "possession_proofs", [second, first]),
          Map.put(valid, "possession_proofs", [first, second, retired_proof]),
          Map.put(valid, "effective_from", "2026-08-25T11:00:00Z")
        ] do
      compact = DescriptorFixture.compact(invalid, "genesis-key", left_private).compact

      assert {:error, %Error{code: :descriptor_possession_invalid}} =
               CAP.decode_party_descriptor(compact, @limits)

      assert {:error, %Error{code: :descriptor_possession_invalid}} =
               CAP.verify_descriptor(compact, nil, @limits)
    end
  end

  test "possession requests reject malformed claims and invalid Ed25519 public keys" do
    {key, _private} = DescriptorFixture.key(1, "genesis-key")
    claims = claims([key])

    for invalid <- [[], %{claims | "protocol_revision" => 8}] do
      assert {:error, %Error{code: :descriptor_invalid}} =
               CAP.descriptor_possession_signing_inputs(invalid, @limits)
    end

    assert {:error, %Error{code: :missing_required}} =
             CAP.descriptor_possession_signing_inputs(Map.delete(claims, "extensions"), @limits)

    identity = %{key | "public_key" => Base64Url.encode(<<1, 0::248>>)}

    assert {:error, %Error{code: :descriptor_key_invalid}} =
             CAP.descriptor_possession_signing_inputs(claims([identity]), @limits)
  end

  test "revision floors are per link, and a retained checkpoint detects a withheld child" do
    {key, private} = DescriptorFixture.key(1, "genesis-key")
    {:ok, promise} = CAP.descriptor_next_key_commitment([key], @limits)

    genesis =
      DescriptorFixture.genesis(
        claims: %{"protocol_revision" => 8, "next_key_commitment" => promise}
      )

    first =
      DescriptorFixture.successor(genesis, 2,
        key: {key, private},
        claims: %{"protocol_revision" => 8}
      )

    second_claims =
      first.claims
      |> Map.put("protocol_revision", 9)
      |> Map.put("effective_from", "2026-08-25T10:00:02Z")
      |> add_proofs(%{"genesis-key" => private})

    second =
      DescriptorFixture.compact(second_claims, genesis.kid, private, party_id: genesis.party_id)

    for compacts <- [
          [genesis.compact, first.compact, second.compact],
          [second.compact, first.compact, genesis.compact]
        ] do
      assert {:ok, history} = CAP.verify_descriptor_chain(compacts, @limits)
      assert history.fork_point == genesis.digest

      positions = Map.new(history.descriptors, &{&1.descriptor_digest, &1})
      assert positions[genesis.digest].descriptor_position == :superseded
      assert positions[first.digest].branch_id == first.digest
      assert positions[second.digest].branch_id == second.digest
    end

    assert {:ok, root} = CAP.verify_descriptor(genesis.compact, nil, @limits)

    assert {:ok, child} =
             CAP.verify_descriptor(second.compact, root, @limits,
               descriptor_checkpoint: genesis.digest
             )

    assert {:ok, %{topology: :linear, descriptors: [_, head]}} =
             CAP.verify_descriptor_chain([genesis.compact, first.compact], @limits,
               descriptor_checkpoint: genesis.digest
             )

    assert head.descriptor_digest == first.digest

    assert {:error, %Error{code: :descriptor_checkpoint_mismatch}} =
             CAP.verify_descriptor_chain([genesis.compact, first.compact], @limits,
               descriptor_checkpoint: child.descriptor_digest
             )

    downgrade =
      DescriptorFixture.successor(second, 3,
        key: {key, private},
        claims: %{"protocol_revision" => 8}
      )

    assert {:error, %Error{code: :descriptor_revision_downgrade}} =
             CAP.verify_descriptor(downgrade.compact, child, @limits)

    altered =
      DescriptorFixture.compact(
        %{second_claims | "effective_from" => "2026-08-25T10:00:03Z"},
        genesis.kid,
        private
      )

    assert {:error, %Error{code: :descriptor_possession_invalid}} =
             CAP.verify_descriptor_chain(
               [genesis.compact, altered.compact],
               @limits,
               Profile.full(),
               descriptor_checkpoint: genesis.digest
             )
  end

  test "a verify-only key remains readable in historical descriptors" do
    {active, _private} = DescriptorFixture.key(1, "genesis-key")

    retired = %{
      "key_id" => "retired-key",
      "algorithm" => "ML-DSA-44",
      "public_key" => Base64Url.encode(:binary.copy(<<0>>, 1312)),
      "status" => "retired"
    }

    old =
      DescriptorFixture.genesis(
        claims: %{
          "protocol_revision" => 8,
          "verification_keys" => [active, retired]
        }
      )

    assert {:ok, _facts} = CAP.verify_descriptor(old.compact, nil, @limits)

    assert {:error, %Error{code: :descriptor_invalid}} =
             CAP.descriptor_possession_signing_inputs(claims([active, retired]), @limits)
  end

  @tag skip: not Capability.declared?("ML-DSA-87") and "runtime lacks ML-DSA-87"
  test "publication admits a bounded compact larger than the ordinary string limit" do
    genesis = DescriptorFixture.genesis(claims: %{"protocol_revision" => 8})

    holders =
      for index <- 1..8, into: %{} do
        {public, private} = :crypto.generate_key(:mldsa87, [])
        kid = "possession-#{index}"
        {kid, {public, private}}
      end

    keys =
      for {kid, {public, _private}} <- holders do
        %{
          "key_id" => kid,
          "algorithm" => "ML-DSA-87",
          "public_key" => Base64Url.encode(public),
          "status" => "active"
        }
      end

    next_claims =
      keys
      |> claims()
      |> Map.merge(%{
        "descriptor_number" => 2,
        "effective_from" => "2026-08-25T10:00:01Z",
        "party_id" => genesis.party_id,
        "prev_descriptor_digest" => genesis.digest
      })

    {:ok, requests} = CAP.descriptor_possession_signing_inputs(next_claims, @limits)

    proofs =
      for request <- requests do
        key = Enum.find(keys, &(&1["key_id"] == request.kid))
        {:ok, thumbprint} = CAP.signer_thumbprint(key)
        {_public, private} = Map.fetch!(holders, request.kid)
        signature = :crypto.sign(:mldsa87, :none, request.transcript, {:expandedkey, private})
        %{"key_thumbprint" => thumbprint, "signature" => Base64Url.encode(signature)}
      end

    next =
      DescriptorFixture.compact(
        Map.put(next_claims, "possession_proofs", proofs),
        genesis.kid,
        genesis.private
      )

    assert byte_size(next.compact) > @limits.max_string_bytes

    publication = %{
      "protocol_revision" => 9,
      "party_id" => genesis.party_id,
      "current_descriptor_digest" => genesis.digest,
      "next_descriptor_digest" => next.digest,
      "descriptors" => [genesis.compact, next.compact]
    }

    assert {:ok, bytes} = CAP.encode_descriptor_publication(publication, @limits)

    assert {:ok, _facts} =
             CAP.verify_descriptor_publication(bytes, @limits,
               party_id: genesis.party_id,
               descriptor_checkpoint: genesis.digest
             )

    assert {:error, %Error{code: :descriptor_party_mismatch}} =
             CAP.verify_descriptor_publication(bytes, @limits, party_id: @missing)

    assert {:error, %Error{code: :limit_exceeded}} =
             CAP.encode_descriptor_publication(%{publication | "protocol_revision" => 8}, @limits)
  end

  test "chain pins use the accepted head and require an accepted minimum" do
    setup = ChainFixture.base()
    proposed = ChainFixture.successor(setup.genesis, 2)
    compacts = Enum.map(ChainFixture.dual_acceptances(setup.genesis, setup), & &1.compact)
    revisions = [setup.genesis.bytes, proposed.bytes]
    descriptors = ChainFixture.descriptors(setup)

    assert {:ok, chain} =
             CAP.verify_chain(revisions, compacts, descriptors, [], @limits,
               expect: [head_digest: setup.genesis.digest, min_revision_number: 1]
             )

    assert {:ok, ^chain} =
             CAP.verify_chain(revisions, compacts, descriptors, [], @limits,
               expect: [head_digest: setup.genesis.digest]
             )

    assert {:error, %Error{code: :chain_head_mismatch}} =
             CAP.verify_chain(revisions, compacts, descriptors, [], @limits,
               expect: [head_digest: proposed.digest]
             )

    assert {:error, %Error{code: :chain_revision_below_minimum}} =
             CAP.verify_chain(revisions, compacts, descriptors, [], @limits,
               expect: [min_revision_number: 2]
             )

    assert {:error, %Error{code: :chain_head_mismatch}} =
             CAP.verify_chain(revisions, [], descriptors, [], @limits,
               expect: [head_digest: setup.genesis.digest]
             )

    for pins <- [[unknown: 1], [head_digest: "wrong-format"], [min_revision_number: 0]] do
      assert {:error, %Error{code: :invalid_type, subject: ["expect"]}} =
               CAP.verify_chain(revisions, compacts, descriptors, [], @limits, expect: pins)
    end

    compact = ReceiptFixture.compact(ReceiptFixture.claims(proposed), setup.issuer)

    assert {:ok, %{named_revision: :proposed, deployment_digest_matched: false}} =
             CAP.verify_receipt(compact, chain, @limits)

    {:ok, public_key} =
      Base64Url.decode(
        setup.issuer.claims["verification_keys"]
        |> hd()
        |> Map.fetch!("public_key")
      )

    claims = ReceiptFixture.claims(proposed) |> Map.put("protocol_revision", 2)
    input = %{"claims" => claims, "kid" => setup.issuer.kid, "public_key" => public_key}

    assert {:error, %Error{code: :signing_refused}} =
             CAP.prepare_signing(:receipt, input, chain, @limits, Profile.full())
  end

  test "descriptor branch assent remains signed evidence without being counted" do
    setup = ChainFixture.base()
    left = DescriptorFixture.successor(setup.issuer, 2, key: DescriptorFixture.key(7, "left"))
    right = DescriptorFixture.successor(setup.issuer, 2, key: DescriptorFixture.key(8, "right"))

    next =
      ChainFixture.successor(setup.genesis, 2,
        claims: %{
          "parties" => [
            %{"party_descriptor_digest" => left.digest, "role" => "issuer"},
            %{"party_descriptor_digest" => setup.acceptor.digest, "role" => "acceptor"}
          ]
        }
      )

    votes =
      ChainFixture.dual_acceptances(setup.genesis, setup) ++
        ChainFixture.dual_acceptances(next, %{setup | issuer: left})

    assert {:ok, facts} =
             CAP.verify_chain(
               [setup.genesis.bytes, next.bytes],
               Enum.map(votes, & &1.compact),
               [left.compact, right.compact | ChainFixture.descriptors(setup)],
               [],
               @limits
             )

    assert facts.descriptor_topology == :forked
    assert facts.accepted_revision_digests == [setup.genesis.digest]

    assert Enum.any?(facts.acceptance_facts, fn vote ->
             vote.party_descriptor_digest == left.digest and vote.credit == :uncredited and
               vote.credit_reason == :descriptor_contested
           end)
  end

  test "issuer time ordering follows the observation for receipts and termination" do
    setup = ChainFixture.base()
    votes = Enum.map(ChainFixture.dual_acceptances(setup.genesis, setup), & &1.compact)
    descriptors = ChainFixture.descriptors(setup)
    {:ok, chain} = CAP.verify_chain([setup.genesis.bytes], votes, descriptors, [], @limits)
    {:ok, revision} = CharterRevision.decode(setup.genesis.bytes, @limits)
    {:ok, history} = CAP.verify_descriptor_chain([setup.issuer.compact], @limits)

    time = "2026-08-26T13:00:00Z"

    receipt =
      ReceiptFixture.claims(setup.genesis, %{"occurred_at" => time, "recorded_at" => time})
      |> ReceiptFixture.compact(setup.issuer)

    notice =
      ChainFixture.termination(setup.genesis, setup.issuer, "issuer", %{
        "effective_at" => time
      })

    {:ok, parsed} = Timestamp.parse(time)

    assert {:ok, %{issuer_time_ordering: :equal}} =
             CAP.verify_receipt(receipt, chain, @limits, Profile.full(), observed_at: parsed)

    assert {:ok, %{issuer_time_ordering: :equal}} =
             CAP.verify_termination(notice.compact, revision, history, @limits, Profile.full(),
               observed_at: parsed
             )

    for invalid <- ["yesterday", %{parsed | fraction: "x"}] do
      assert {:error, %Error{code: :invalid_type, subject: ["observed_at"]}} =
               CAP.verify_receipt(receipt, chain, @limits, observed_at: invalid)
    end

    for {observed, ordering} <- [
          {"2026-08-26T12:59:59Z", :after},
          {time, :equal},
          {"2026-08-26T13:00:01Z", :before}
        ] do
      assert {:ok, %{issuer_time_ordering: ^ordering}} =
               CAP.verify_receipt(receipt, chain, @limits, observed_at: observed)

      assert {:ok, %{issuer_time_ordering: ^ordering}} =
               CAP.verify_termination(notice.compact, revision, history, @limits,
                 observed_at: observed
               )
    end
  end

  defp claims(keys) do
    %{
      "protocol_revision" => 9,
      "descriptor_number" => 1,
      "verification_keys" => keys,
      "attestation_hints" => [],
      "extensions" => %{"critical" => %{}, "optional" => %{}},
      "effective_from" => "2026-08-25T10:00:00Z"
    }
  end

  defp add_proofs(claims, holders) do
    {:ok, requests} = CAP.descriptor_possession_signing_inputs(claims, @limits)

    proofs =
      Enum.map(requests, fn request ->
        key = Enum.find(claims["verification_keys"], &(&1["key_id"] == request.kid))
        {:ok, thumbprint} = CAP.signer_thumbprint(key)
        signature = sign(request.transcript, Map.fetch!(holders, request.kid))
        %{"key_thumbprint" => thumbprint, "signature" => Base64Url.encode(signature)}
      end)

    Map.put(claims, "possession_proofs", proofs)
  end

  defp digest_claims(claims) do
    {:ok, bytes} = Canonicalization.encode_plain(claims)
    :party_descriptor_content |> Digest.hash(bytes) |> Digest.to_tagged()
  end

  defp envelope_digest(compact),
    do: :compact_envelope |> Digest.hash(compact) |> Digest.to_tagged()

  defp sign(message, private), do: :crypto.sign(:eddsa, :none, message, [private, :ed25519])
end
