Code.require_file("../../scripts/conformance_fixture_keys.exs", __DIR__)

defmodule CharterAgreementProtocol.Conformance.CorpusTest do
  use ExUnit.Case, async: false

  alias CharterAgreementProtocol, as: CAP

  alias CharterAgreementProtocol.Conformance.Corpus
  alias CharterAgreementProtocol.ConformanceTest.{Builder, CorpusAlgorithms}

  alias CharterAgreementProtocol.{
    Acceptance,
    ArtifactSet,
    Capability.Profile,
    Chain,
    CharterRevision,
    ConformanceFixtureKeys,
    DescriptorChain,
    Error,
    Limits,
    PartyDescriptor,
    Receipt,
    TerminationNotice
  }

  defp minimal, do: Builder.build()

  test "the compiled-floor corpus loads with a recomputed identity" do
    assert {:ok, %Corpus{identity: "sha-256:" <> body, cases: cases}} = Corpus.load(minimal())
    assert byte_size(body) == 43
    assert length(cases) == length(Builder.minimal_cases())
  end

  test "non-map, missing, malformed, and non-canonical indexes fail closed" do
    deny(:not_a_map, :corpus_index_invalid)
    deny(Map.delete(minimal(), "index.json"), :corpus_index_invalid)
    deny(Map.put(minimal(), "index.json", "{}"), :corpus_index_invalid)
    deny(Map.put(minimal(), "index.json", "null"), :corpus_index_invalid)

    padded = Map.update!(minimal(), "index.json", &(&1 <> " "))
    deny(padded, :corpus_index_invalid)

    non_list_files = Builder.update_index(minimal(), &Map.put(&1, "files", "not_a_list"))
    deny(non_list_files, :corpus_index_invalid)

    non_map_file = Builder.update_index(minimal(), &Map.put(&1, "files", ["not_a_map"]))
    deny(non_map_file, :corpus_index_invalid)
  end

  test "a stale self-digest fails closed" do
    tampered =
      Builder.update_index(
        minimal(),
        &Map.put(&1, "corpus_digest", "sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        redigest: false
      )

    deny(tampered, :corpus_index_invalid)
  end

  test "declared and observed file sets must be exactly equal" do
    deny(Map.delete(minimal(), "cases/foundation.json"), :corpus_file_set_mismatch)
    deny(Map.put(minimal(), "cases/extra.json", "{}"), :corpus_file_set_mismatch)
  end

  test "case-file bytes are independently hash-bound" do
    tampered = Map.update!(minimal(), "cases/foundation.json", &(&1 <> " "))
    deny(tampered, :corpus_hash_mismatch)
  end

  test "per-file and total counts must equal observed cases" do
    total = Builder.update_index(minimal(), &Map.put(&1, "total_cases", 999))
    deny(total, :corpus_count_mismatch)

    file =
      Builder.update_index(minimal(), fn index ->
        Map.update!(index, "files", fn [entry] -> [%{entry | "cases" => 999}] end)
      end)

    deny(file, :corpus_count_mismatch)
  end

  test "case IDs are non-empty and globally unique" do
    [first | rest] = Builder.minimal_cases()
    duplicate = Builder.build([first, first | rest])
    deny(duplicate, :corpus_case_id_duplicate)

    empty = Builder.build([Map.put(first, "id", "") | rest])
    deny(empty, :corpus_case_invalid)
  end

  test "case shape, known surface, and known class are closed" do
    [first | rest] = Builder.minimal_cases()

    for changed <- [
          Map.delete(first, "input"),
          Map.put(first, "surface", "unknown.surface"),
          Map.put(first, "class", "unknown_class")
        ] do
      deny(Builder.build([changed | rest]), :corpus_case_invalid)
    end

    map = minimal()
    case_file = map |> Map.fetch!("cases/foundation.json") |> Builder.decode!()
    malformed = Map.update!(case_file, "cases", fn [_first | cases] -> [1 | cases] end)
    deny(Builder.replace_case_file(map, malformed), :corpus_case_invalid)

    deny(Builder.replace_case_file(map, %{}), :corpus_case_invalid)
  end

  test "a valid expectation must project an output, not merely say green" do
    cases =
      Enum.map(Builder.minimal_cases(), fn
        %{"class" => "valid"} = one -> Map.put(one, "expect", %{"status" => "valid"})
        one -> one
      end)

    deny(Builder.build(cases), :corpus_case_invalid)
  end

  test "empty and all-not-applicable corpora cannot load" do
    deny(Builder.build([]), :corpus_empty)

    all_not_applicable =
      Builder.update_index(minimal(), fn index ->
        applicability =
          Map.new(Corpus.surfaces(), fn surface ->
            reason = Corpus.floor()[surface].n_a
            {surface, Map.new(Corpus.classes(), &{&1, %{"n_a" => reason}})}
          end)

        Map.put(index, "applicability", applicability)
      end)

    deny(all_not_applicable, :corpus_applicability_incomplete)
  end

  test "required counts equal observations and not-applicable reasons are non-empty" do
    surface = hd(Corpus.surfaces())
    required_class = hd(Corpus.floor()[surface].required)
    optional_class = Enum.find(Corpus.classes(), &(&1 not in Corpus.floor()[surface].required))

    wrong_count =
      Builder.update_index(minimal(), fn index ->
        put_in(index, ["applicability", surface, required_class], 999)
      end)

    deny(wrong_count, :corpus_applicability_incomplete)

    empty_reason =
      Builder.update_index(minimal(), fn index ->
        put_in(index, ["applicability", surface, optional_class], %{"n_a" => ""})
      end)

    deny(empty_reason, :corpus_applicability_incomplete)

    missing_surface =
      Builder.update_index(minimal(), fn index ->
        update_in(index, ["applicability"], &Map.delete(&1, surface))
      end)

    deny(missing_surface, :corpus_applicability_incomplete)

    smuggled_key =
      Builder.update_index(minimal(), fn index ->
        put_in(index, ["applicability", surface, optional_class], %{
          "n_a" => "reason",
          "smuggled" => "note"
        })
      end)

    deny(smuggled_key, :corpus_applicability_incomplete)
  end

  test "unexpected JSON primitive types in the index fail as typed corpus errors" do
    for primitive <- [nil, true, 1.5] do
      tampered =
        Builder.update_index(minimal(), fn index ->
          Map.put(index, "applicability", %{"unexpected" => primitive})
        end)

      deny(tampered, :corpus_applicability_incomplete)
    end
  end

  test "the shipped corpus loads through the pure map interface" do
    assert {:ok, %Corpus{cases: cases}} = Corpus.load(shipped_files())

    assert Enum.any?(cases, fn one ->
             one["surface"] == "party_descriptor.verify" and
               one["expect"]["status"] == "invalid" and
               one["class"] == "signature_invalid"
           end)

    assert Enum.any?(cases, fn one ->
             one["surface"] == "descriptor_chain.verify" and
               one["expect"]["status"] == "invalid" and
               one["class"] in ["signature_invalid", "chain_invalid"]
           end)

    counts = Enum.frequencies_by(cases, & &1["surface"])
    assert counts["party_descriptor.verify"] + counts["descriptor_chain.verify"] == 147
    assert counts["descriptor_publication.verify"] == 29
    assert counts["charter_revision.decode"] == 65
    assert counts["acceptance.verify"] + counts["acceptance.equivocation"] == 75
    assert counts["termination.verify"] == 52
    assert counts["chain.verify"] + counts["governing_revision"] == 163
    assert counts["chain.verify_profile"] == 26
    assert counts["receipt.verify"] == 78
    assert counts["receipt.decode"] == 2
    assert counts["receipt.inspect"] == 44
    assert counts["signing.prepare"] == 147
  end

  for group <- [:ed25519, :ml_dsa] do
    @tag skip:
           group == :ml_dsa and not CharterAgreementProtocol.Capability.declared?("ML-DSA-65") and
             "runtime does not declare ML-DSA-65"
    test "the #{group} corpus cases match independent projections" do
      {:ok, corpus} = Corpus.load(shipped_files())

      cases =
        CorpusAlgorithms.select(
          corpus.cases,
          unquote(group)
        )

      assert cases != []
      assert_verify_surface_expectations(protocol_cases(cases))
      assert_revision_expectations(protocol_cases(cases))
      assert_acceptance_expectations(protocol_cases(cases))
      assert_termination_expectations(protocol_cases(cases))
      assert_chain_expectations(protocol_cases(cases))
      assert_receipt_expectations(protocol_cases(cases))
      assert_inspection_expectations(protocol_cases(cases))
    end

    @tag skip:
           group == :ml_dsa and not CharterAgreementProtocol.Capability.declared?("ML-DSA-65") and
             "runtime does not declare ML-DSA-65"
    test "the #{group} signing cases match independent projections" do
      %{"cases" => cases} =
        JSON.decode!(File.read!("priv/conformance/cases/signing-prepare.json"))

      assert length(cases) >= 50

      cases =
        cases |> CorpusAlgorithms.select(unquote(group)) |> protocol_cases()

      assert cases != []

      for one <- cases do
        input = one["input"]

        result =
          with {:ok, limits} <- signing_limits(input),
               {:ok, profile} <- signing_profile(input) do
            context = signing_context(input["context"])

            value =
              input
              |> Map.take(["kid", "claims", "algorithm"])
              |> Map.put("public_key", Base.url_decode64!(input["public_key"], padding: false))

            CharterAgreementProtocol.prepare_signing(
              String.to_existing_atom(input["kind"]),
              value,
              context,
              limits,
              profile
            )
          end

        output =
          case result do
            {:ok, plan} ->
              if plan.signing_input.alg == "Ed25519" do
                public = Base.url_decode64!(input["public_key"], padding: false)

                signature = signing_signature(plan, public, one)

                assert {:ok, _compact} = CharterAgreementProtocol.finish_signing(plan, signature)

                if plan.key == :matched do
                  assert {:error, %Error{code: :signature_invalid}} =
                           CharterAgreementProtocol.finish_signing(plan, <<0::512>>)
                end

                {:ok, excluded} = Profile.new(algorithms: ["ML-DSA-65"])

                assert {:error, %Error{code: :invalid_type, subject: ["signing_plan"]}} =
                         CharterAgreementProtocol.finish_signing(
                           %{plan | profile: excluded},
                           signature
                         )
              end

              %{
                "status" => "valid",
                "output" => %{
                  "protected_segment" => plan.signing_input.protected_segment,
                  "payload_segment" => plan.signing_input.payload_segment,
                  "key" => Atom.to_string(plan.key)
                }
              }

            {:error, %Error{code: code}} ->
              %{"status" => "invalid", "error_code" => Atom.to_string(code)}
          end

        assert output == one["expect"], one["id"]
      end
    end
  end

  test "the identity R corpus signature verifies in OpenSSL and fails the CAP point rule" do
    %{"cases" => cases} =
      :json.decode(File.read!("priv/conformance/cases/party_descriptor-verify.json"))

    compact = Enum.find(cases, &(&1["id"] == "descriptor-ed25519-r-identity"))["input"]["compact"]
    [protected, payload, signature] = String.split(compact, ".")
    message = protected <> "." <> payload
    claims = payload |> Base.url_decode64!(padding: false) |> JSON.decode!()
    [key] = claims["verification_keys"]
    public = Base.url_decode64!(key["public_key"], padding: false)
    signature = Base.url_decode64!(signature, padding: false)

    assert :crypto.verify(:eddsa, :none, message, signature, [public, :ed25519])

    assert {:error, %Error{code: :signature_invalid}} =
             CharterAgreementProtocol.Signature.verify(message, signature, public, "Ed25519")
  end

  test "termination context lookup names a missing held descriptor" do
    %{"cases" => cases} = JSON.decode!(File.read!("priv/conformance/cases/signing-prepare.json"))
    input = Enum.find(cases, &(&1["id"] == "signing-ed25519-termination"))["input"]
    set = input["context"]["set"]
    {:ok, facts} = verify_chain_input(set)

    {:ok, _input, artifact} =
      CharterAgreementProtocol.SigningInput.build(
        :termination,
        Map.take(input, ["kid", "claims", "algorithm"]),
        Limits.default()
      )

    assert {:error, %Error{code: :termination_claims_mismatch}} =
             Chain.signing_context(:termination, artifact, %{facts | descriptor_chains: []})

    assert {:error, %Error{code: :termination_claims_mismatch}} =
             Chain.signing_context(:termination, artifact, %{facts | revision_facts: []})
  end

  test "malformed retained fields reject through the corpus contexts" do
    %{"cases" => cases} = JSON.decode!(File.read!("priv/conformance/cases/signing-prepare.json"))
    input = Enum.find(cases, &(&1["id"] == "signing-ed25519-receipt"))["input"]
    chain = signing_context(input["context"])
    [first | rest] = chain.acceptance_facts

    value =
      Map.take(input, ["kid", "claims", "algorithm"])
      |> Map.put("public_key", Base.url_decode64!(input["public_key"], padding: false))

    for {field, malformed} <- [signature: :bad, message: 42] do
      changed =
        put_in(first.acceptance.envelope, Map.put(first.acceptance.envelope, field, malformed))

      context = %{chain | acceptance_facts: [changed | rest]}

      assert {:error, %Error{}} =
               CharterAgreementProtocol.prepare_signing(
                 :receipt,
                 value,
                 context,
                 Limits.default(),
                 Profile.full()
               )
    end

    for field <- Map.keys(Map.from_struct(chain)) do
      malformed = Map.put(chain, field, fn -> :malformed end)

      assert {:error, %Error{}} =
               CharterAgreementProtocol.prepare_signing(
                 :receipt,
                 value,
                 malformed,
                 Limits.default(),
                 Profile.full()
               )
    end

    malformed = %{chain | revision_facts: [hd(chain.revision_facts) | :tail]}

    assert {:error, %Error{}} =
             CharterAgreementProtocol.prepare_signing(
               :receipt,
               value,
               malformed,
               Limits.default(),
               Profile.full()
             )

    [descriptor | _] = hd(chain.descriptor_chains).descriptors
    descriptor = %{descriptor | lineage: [hd(descriptor.lineage) | :tail]}
    assert {:error, %Error{}} = PartyDescriptor.verify("bad", descriptor, Limits.default())

    assert is_boolean(
             :persistent_term.get({CharterAgreementProtocol.Capability, "Ed25519"}).verifiable
           )
  end

  test "runtime preparation probes once per key algorithm" do
    alias CharterAgreementProtocol.{Capability, CryptoTrace}

    algorithms =
      Enum.filter(["Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], &Capability.declared?/1)

    Enum.each(algorithms, &:persistent_term.erase({Capability, &1}))

    {_result, calls} =
      CryptoTrace.count(:verify, fn ->
        for _ <- 1..20, algorithm <- algorithms do
          assert Capability.kat_verifies?(algorithm)
          assert Capability.declared?(algorithm)
        end
      end)

    counts = Enum.frequencies_by(calls, &hd/1)

    assert counts ==
             Map.new(algorithms, fn algorithm ->
               crypto =
                 %{
                   "Ed25519" => :eddsa,
                   "ML-DSA-44" => :mldsa44,
                   "ML-DSA-65" => :mldsa65,
                   "ML-DSA-87" => :mldsa87
                 }[algorithm]

               {crypto, 1}
             end)
  end

  defp signing_limits(input) do
    known = Map.new(Limits.fields(), &{Atom.to_string(&1), &1})
    selected = Map.get(input, "limits", %{})

    if Enum.all?(Map.keys(selected), &Map.has_key?(known, &1)) do
      fields = Map.new(selected, fn {key, value} -> {Map.fetch!(known, key), value} end)
      {:ok, struct(Limits.default(), fields)}
    else
      Limits.new(unknown: nil)
    end
  end

  defp signing_profile(input) do
    {:ok, case_profile(input)}
  end

  defp signing_context(%{"set" => set}) do
    struct(CharterAgreementProtocol.ArtifactSet,
      revisions: set["revisions"],
      acceptances: set["acceptances"],
      terminations: set["terminations"],
      descriptors: set["descriptors"]
    )
  end

  defp signing_context(%{"chain" => chain}) do
    {:ok, facts} = verify_chain_input(chain)
    facts
  end

  defp signing_context(%{"revision_text" => text}) do
    {:ok, revision} = CharterRevision.decode(text, Limits.default())
    revision
  end

  defp signing_context(%{"predecessor_compacts" => compacts}) do
    Enum.reduce(compacts, nil, fn compact, predecessor ->
      {:ok, facts} = PartyDescriptor.verify(compact, predecessor, Limits.default())
      facts
    end)
  end

  defp signing_context(:null), do: nil
  defp signing_context(value), do: value

  defp signing_signature(plan, public, %{"id" => "signing-ed25519-mixed-order"}) do
    assert Base.encode16(public, case: :lower) ==
             "9599999999999999999999999999999999999999999999999999999999999999"

    %{"cases" => cases} =
      :json.decode(File.read!("priv/conformance/cases/party_descriptor-verify.json"))

    one = Enum.find(cases, &(&1["id"] == "descriptor-ed25519-mixed-order"))
    [protected, payload, signature] = String.split(one["input"]["compact"], ".")
    assert protected <> "." <> payload == plan.signing_input.message
    Base.url_decode64!(signature, padding: false)
  end

  defp signing_signature(plan, public, %{
         "id" => "signer-scope-" <> _suffix = id,
         "input" => %{"kid" => kid}
       }) do
    {fixture_public, private} = ConformanceFixtureKeys.scope_ed25519(kid)
    assert fixture_public == public, id
    :crypto.sign(:eddsa, :none, plan.signing_input.message, [private, :ed25519])
  end

  defp signing_signature(plan, public, %{"id" => id}) do
    private = ConformanceFixtureKeys.legacy_ed25519_private(public)
    assert is_binary(private), id
    :crypto.sign(:eddsa, :none, plan.signing_input.message, [private, :ed25519])
  end

  defp shipped_files do
    "priv/conformance/**/*"
    |> Path.wildcard()
    |> Enum.reject(&File.dir?/1)
    |> Map.new(fn path -> {Path.relative_to(path, "priv/conformance"), File.read!(path)} end)
  end

  defp protocol_cases(cases) do
    Enum.reject(cases, fn one ->
      Map.has_key?(one["input"], "value") or String.contains?(one["id"], "-chain-view-")
    end)
  end

  defp assert_verify_surface_expectations(cases) do
    verify_cases =
      Enum.filter(
        cases,
        &(&1["surface"] in ["party_descriptor.verify", "descriptor_chain.verify"])
      )

    Enum.each(verify_cases, &assert_verify_case/1)
  end

  defp assert_revision_expectations(cases) do
    revision_cases = Enum.filter(cases, &(&1["surface"] == "charter_revision.decode"))

    Enum.each(revision_cases, fn one ->
      actual =
        with :ok <- Profile.check(case_profile(one["input"])) do
          CharterRevision.decode(one["input"]["text"], Limits.default())
        end

      assert projected_revision_result(actual) == one["expect"]
    end)
  end

  defp projected_revision_result({:ok, revision}) do
    binding = List.first(revision.abp_bindings)

    %{
      "status" => "valid",
      "output" => %{
        "revision_digest" => CharterRevision.digest(revision),
        "revision_number" => revision.revision_number,
        "precedence_declaration" => Atom.to_string(revision.precedence_declaration),
        "abp_binding" =>
          if(binding,
            do:
              Map.take(
                Map.from_struct(binding),
                [:blueprint_id, :release_number, :content_digest, :deployment_digest]
              )
              |> Map.new(fn {key, value} -> {Atom.to_string(key), value} end),
            else: nil
          )
      }
    }
  end

  defp projected_revision_result({:error, %Error{code: code}}),
    do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  defp assert_acceptance_expectations(cases) do
    acceptance_cases = Enum.filter(cases, &String.starts_with?(&1["surface"], "acceptance."))
    Enum.each(acceptance_cases, &assert_acceptance_case/1)
  end

  defp assert_acceptance_case(%{"surface" => "acceptance.verify"} = one) do
    input = one["input"]
    {:ok, revision} = CharterRevision.decode(input["revision_text"], Limits.default())
    {:ok, chain} = DescriptorChain.verify(input["descriptor_compacts"], Limits.default())

    actual =
      Acceptance.verify(input["compact"], revision, chain, Limits.default(), case_profile(input))

    assert projected_acceptance_result(actual) == one["expect"]
  end

  defp assert_acceptance_case(%{"surface" => "acceptance.equivocation"} = one) do
    input = one["input"]
    {:ok, chain} = DescriptorChain.verify(input["descriptor_compacts"], Limits.default())

    facts =
      Enum.map(input["signed_revisions"], fn signed ->
        {:ok, revision} = CharterRevision.decode(signed["revision_text"], Limits.default())
        {:ok, facts} = Acceptance.verify(signed["compact"], revision, chain, Limits.default())
        facts
      end)

    actual =
      with :ok <- Profile.check(case_profile(input)) do
        Acceptance.equivocation(Enum.at(facts, 0), Enum.at(facts, 1))
      end

    assert projected_equivocation_result(actual) == one["expect"]
  end

  defp projected_acceptance_result({:ok, facts}) do
    output = %{
      "acceptance_digest" => facts.acceptance_digest,
      "revision_digest" => facts.revision_digest,
      "party_descriptor_digest" => facts.party_descriptor_digest,
      "descriptor_position" => Atom.to_string(facts.descriptor_position)
    }

    output =
      if facts.issuer_time_ordering,
        do: Map.put(output, "issuer_time_ordering", Atom.to_string(facts.issuer_time_ordering)),
        else: output

    %{"status" => "valid", "output" => Map.merge(output, projected_scope(facts))}
  end

  defp projected_acceptance_result({:error, %Error{code: code}}),
    do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  defp assert_termination_expectations(cases) do
    termination_cases = Enum.filter(cases, &(&1["surface"] == "termination.verify"))

    Enum.each(termination_cases, fn one ->
      input = one["input"]
      {:ok, revision} = CharterRevision.decode(input["revision_text"], Limits.default())
      {:ok, chain} = DescriptorChain.verify(input["descriptor_compacts"], Limits.default())

      actual =
        TerminationNotice.verify(
          input["compact"],
          revision,
          chain,
          Limits.default(),
          case_profile(input)
        )

      assert projected_termination_result(actual) == one["expect"]
    end)
  end

  defp projected_termination_result({:ok, facts}) do
    output = %{
      "termination_digest" => facts.termination_digest,
      "governing_revision_digest" => facts.governing_revision_digest,
      "party_descriptor_digest" => facts.party_descriptor_digest,
      "reason_code" => facts.reason_code,
      "descriptor_position" => Atom.to_string(facts.descriptor_position)
    }

    %{"status" => "valid", "output" => Map.merge(output, projected_scope(facts))}
  end

  defp projected_termination_result({:error, %Error{code: code}}),
    do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  test "assignment facts distinguish incomplete assent and predecessor eligibility" do
    cases = shipped_cases("chain-verify")

    for {id, status, missing} <- [
          {"assignment-proposed-missing-assignor", :pending, ["alpha"]},
          {"assignment-proposed-missing-remaining-party", :pending, ["gamma"]},
          {"assignment-all-parties-assented", :accepted, []}
        ] do
      one = Enum.find(cases, &(&1["id"] == id))
      assert {:ok, facts} = verify_chain_input(one["input"])
      assert [revision] = Enum.filter(facts.revision_facts, &(&1.revision_number == 2))
      assert revision.assignment_status == status
      assert revision.missing_assent_roles == missing
    end

    one = Enum.find(cases, &(&1["id"] == "quorum-unsigned-predecessor-blocks-governance"))
    assert {:ok, facts} = verify_chain_input(one["input"])
    assert [revision] = Enum.filter(facts.revision_facts, &(&1.revision_number == 3))
    assert revision.signature_status == :accepted
    assert revision.acceptance_status == :proposed
  end

  test "quorum thresholds preserve integer token typing before canonical encoding" do
    cases = shipped_cases("charter_revision-decode")
    one = Enum.find(cases, &(&1["id"] == "quorum-three-party-roster"))
    bytes = one["input"]["text"]
    floating = String.replace(bytes, ~s("threshold":2), ~s("threshold":2.0), global: false)

    assert {:error, %Error{code: :invalid_type}} =
             CharterRevision.decode(floating, Limits.default())

    claims = :json.decode(floating)
    assert {:error, %Error{code: :invalid_type}} = CharterRevision.encode(claims)
  end

  test "mixed revisions expose signatures across an unsigned predecessor without governing" do
    input = shipped_input("chain-verify", "quorum-mixed-unsigned-genesis")

    assert {:ok, facts} = verify_chain_input(input)
    assert facts.accepted_revision_digests == []

    assert Enum.map(facts.revision_facts, &{&1.protocol_revision, &1.signature_status}) ==
             [{2, :proposed}, {2, :accepted}, {8, :accepted}]

    assert {:ok, :none} = CAP.governing_revision(facts, ~U[2026-08-25 13:00:00Z])

    signing = shipped_input("signing-prepare", "signing-quorum-legacy-hop-without-predecessor")
    set = signing_context(signing["context"])

    assert {:error, %Error{code: :signing_refused}} =
             CAP.acceptance_signing_input(Map.take(signing, ["kid", "claims"]), set)
  end

  test "ordinary and replacement operations require the corresponding marker on both paths" do
    marked = shipped_input("signing-prepare", "signing-assignment-departing-party")
    ordinary = shipped_input("signing-prepare", "signing-assignment-incoming-party")

    for {input, operation, wrong, producer, wrong_producer} <- [
          {marked, :party_replacement, :acceptance, &CAP.party_replacement_signing_input/2,
           &CAP.acceptance_signing_input/2},
          {ordinary, :acceptance, :party_replacement, &CAP.acceptance_signing_input/2,
           &CAP.party_replacement_signing_input/2}
        ] do
      set = signing_context(input["context"])
      claims = Map.take(input, ["kid", "claims", "algorithm"])
      key = Base.url_decode64!(input["public_key"], padding: false)
      request = Map.put(claims, "public_key", key)
      limits = Limits.default()
      profile = Profile.full()

      assert {:ok, frame} = producer.(claims, set)
      assert frame.kind == operation
      header = frame.protected_segment |> Base.url_decode64!(padding: false) |> :json.decode()
      assert %{"typ" => "cap+acceptance"} = header
      assert {:ok, plan} = CAP.prepare_signing(operation, request, set, limits, profile)
      assert plan.signing_input == frame
      assert {:ok, _compact} = CAP.assemble_compact(frame, <<0::512>>)

      assert {:error, %Error{code: :signing_input_invalid}} =
               CAP.assemble_compact(%{frame | kind: wrong}, <<0::512>>)

      payload = Base.url_encode64("{}", padding: false)
      message = frame.protected_segment <> "." <> payload
      broken = %{frame | payload_segment: payload, message: message}

      assert {:error, %Error{code: :signing_input_invalid}} =
               CAP.assemble_compact(broken, <<0::512>>)

      assert {:error, %Error{code: :signing_refused}} = wrong_producer.(claims, set)

      assert {:error, %Error{code: :signing_refused}} =
               CAP.prepare_signing(wrong, request, set, limits, profile)
    end
  end

  test "set-aware producers require matching coordinates for an otherwise eligible role" do
    acceptance = shipped_input("signing-prepare", "signing-assignment-incoming-party")
    termination = shipped_input("signing-prepare", "signing-quorum-termination-second-role")
    accept_set = signing_context(acceptance["context"])
    terminate_set = signing_context(termination["context"])
    vote = Map.take(acceptance, ["kid", "claims", "algorithm"])
    notice = Map.take(termination, ["kid", "claims", "algorithm"])
    digest = vote["claims"]["revision_digest"]
    assert {:ok, _frame} = CAP.acceptance_signing_input(vote, accept_set)
    assert {:ok, _frame} = CAP.termination_signing_input(notice, terminate_set)

    for {field, value} <- [
          {"charter_id", digest},
          {"revision_number", 3},
          {"prev_revision_digest", digest}
        ] do
      mismatched = put_in(vote, ["claims", field], value)

      assert {:error, %Error{code: :signing_refused}} =
               CAP.acceptance_signing_input(mismatched, accept_set)
    end

    for field <- ["charter_id", "party_descriptor_digest"] do
      mismatched = put_in(notice, ["claims", field], digest)

      assert {:error, %Error{code: :signing_refused}} =
               CAP.termination_signing_input(mismatched, terminate_set)
    end
  end

  test "replacement inputs distinguish missing intent from an incorrect assignor" do
    for {id, error} <- [
          {"signing-assignment-empty-claims", :signing_refused},
          {"signing-assignment-wrong-assignor-binding", :acceptance_claims_mismatch}
        ] do
      input = shipped_input("signing-prepare", id)
      set = signing_context(input["context"])
      request = Map.take(input, ["kid", "claims", "algorithm"])

      assert {:error, %Error{code: ^error}} = CAP.party_replacement_signing_input(request, set)
    end
  end

  test "set-aware producers refuse votes with a wire revision incompatible with the charter" do
    for {id, revision, producer} <- [
          {"signing-ed25519-acceptance", 8, &CAP.acceptance_signing_input/2},
          {"signing-assignment-incoming-party", 2, &CAP.acceptance_signing_input/2},
          {"signing-ed25519-termination", 8, &CAP.termination_signing_input/2},
          {"signing-quorum-termination-second-role", 2, &CAP.termination_signing_input/2}
        ] do
      input = shipped_input("signing-prepare", id)
      set = signing_context(input["context"])
      request = Map.take(input, ["kid", "claims", "algorithm"])

      assert {:ok, _frame} = producer.(request, set)

      mismatched = put_in(request, ["claims", "protocol_revision"], revision)
      assert {:error, %Error{code: :signing_refused}} = producer.(mismatched, set)
    end
  end

  test "set-aware signing inputs check the outer context before the claims" do
    request = %{"kid" => "k", "claims" => %{}}

    for producer <- [
          &CAP.acceptance_signing_input/2,
          &CAP.party_replacement_signing_input/2,
          &CAP.termination_signing_input/2
        ] do
      assert {:error, %Error{code: :signing_input_invalid}} = producer.(request, nil)
    end
  end

  test "checked signing validates the context type before building the input" do
    limits = Limits.default()
    profile = Profile.full()
    assert {:ok, set} = CAP.build_set([], [], [], [])

    for kind <- [:acceptance, :party_replacement, :termination] do
      assert {:error, %Error{code: :signing_input_invalid, subject: ["signing_input"]}} =
               CAP.prepare_signing(kind, %{}, set, limits, profile)

      assert {:error, %Error{code: :invalid_type, subject: ["signing_plan"]}} =
               CAP.prepare_signing(kind, %{}, nil, limits, profile)
    end
  end

  test "standalone verification rechecks closed retained quorum and replacement shapes" do
    limits = Limits.default()

    for {file, id, verify} <- [
          {"acceptance-verify", "assignment-assignor-pairing", &CAP.verify_acceptance/4},
          {"termination-verify", "quorum-termination-pairing", &CAP.verify_termination/4}
        ] do
      input = shipped_input(file, id)
      assert {:ok, revision} = CAP.decode_charter_revision(input["revision_text"], limits)
      assert {:ok, chain} = DescriptorChain.verify(input["descriptor_compacts"], limits)
      assert {:ok, _facts} = verify.(input["compact"], revision, chain, limits)

      for invalid <- malformed_revisions(revision) do
        assert {:error, %Error{code: :invalid_type}} =
                 verify.(input["compact"], invalid, chain, limits)
      end
    end
  end

  test "receipt verification and preparation recheck a retained revision and chain" do
    input = shipped_input("receipt-verify", "assignment-receipt-new-holder")
    limits = Limits.default()
    profile = Profile.full()
    assert {:ok, chain} = receipt_context(input, limits)
    revision_position = Enum.find_index(chain.revision_facts, &(&1.revision_number == 2))
    revision_facts = Enum.at(chain.revision_facts, revision_position)
    revision = revision_facts.revision
    [_, payload, _] = String.split(input["compact"], ".")
    claims = payload |> Base.url_decode64!(padding: false) |> :json.decode()
    {key, _private} = :crypto.generate_key(:eddsa, :ed25519, :binary.copy(<<4>>, 32))
    request = %{"kid" => "quorum-key-4", "claims" => claims, "public_key" => key}

    assert {:error, %Error{code: :signature_unverifiable}} =
             CAP.verify_receipt(input["compact"], revision, limits)

    assert {:error, %Error{code: :signing_refused, subject: ["signing_input", "context"]}} =
             CAP.prepare_signing(:receipt, request, revision, limits, profile)

    assert {:ok, verified} = CAP.verify_receipt(input["compact"], chain, limits)
    refute :signature in verified.not_verified
    refute :ownership in verified.not_verified

    assert {:ok, %{key: :matched}} =
             CAP.prepare_signing(:receipt, request, chain, limits, profile)

    for invalid <- malformed_revisions(revision) do
      malformed = %{revision_facts | revision: invalid}
      altered = List.replace_at(chain.revision_facts, revision_position, malformed)

      altered_chain = %{chain | revision_facts: altered}

      assert {:error, %Error{code: :invalid_type}} =
               CAP.verify_receipt(input["compact"], altered_chain, limits)

      assert {:error, %Error{code: :invalid_type}} =
               CAP.prepare_signing(:receipt, request, altered_chain, limits, profile)
    end
  end

  defp malformed_revisions(revision) do
    termination = revision.termination_rules
    replacement = List.first(revision.party_replacements)
    malformed_records = malformed_replacements(replacement)

    [
      %{revision | acceptance_quorum: Map.put(revision.acceptance_quorum, :extra, true)},
      %{revision | acceptance_quorum: %{roles: ["alpha" | :tail], threshold: 1}},
      %{revision | acceptance_quorum: %{roles: ["alpha"], threshold: "1"}},
      %{revision | termination_rules: %{termination | quorum: %{roles: []}}},
      %{revision | party_replacements: [replacement | :tail]}
      | Enum.map(malformed_records, &%{revision | party_replacements: [&1]})
    ]
  end

  defp malformed_replacements(nil), do: [%{}]

  defp malformed_replacements(record) do
    [
      Map.put(record, :extra, true),
      %{record | assignor_descriptor_digest: 1},
      %{record | assent_quorum: %{roles: [true], threshold: 1}}
    ]
  end

  defp shipped_input(file, id) do
    one = Enum.find(shipped_cases(file), &(&1["id"] == id))
    one["input"]
  end

  defp shipped_cases(file) do
    %{"cases" => cases} = :json.decode(File.read!("priv/conformance/cases/" <> file <> ".json"))
    cases
  end

  defp assert_chain_expectations(cases) do
    chain_cases =
      Enum.filter(cases, &(&1["surface"] in ["chain.verify", "governing_revision"]))

    Enum.each(chain_cases, &assert_chain_case/1)

    profile_cases = Enum.filter(cases, &(&1["surface"] == "chain.verify_profile"))
    Enum.each(profile_cases, &assert_profile_case/1)
  end

  defp assert_profile_case(one) do
    input = one["input"]

    profile = case_profile(input)

    actual =
      Chain.verify(
        input["revisions"],
        input["acceptances"],
        input["descriptors"],
        input["terminations"],
        Limits.default(),
        profile
      )

    assert projected_profile_result(actual) == one["expect"]
  end

  defp projected_profile_result({:ok, facts}) do
    %{
      "status" => "valid",
      "output" => %{
        "charter_id" => facts.charter_id,
        "topology" => Atom.to_string(facts.chain_topology)
      }
    }
  end

  defp projected_profile_result({:error, %Error{code: code}}) do
    %{"status" => "invalid", "error_code" => Atom.to_string(code)}
  end

  defp assert_chain_case(%{"surface" => "chain.verify"} = one) do
    actual = verify_chain_input(one["input"])
    assert projected_set_result(actual) == one["expect"]
  end

  defp assert_chain_case(%{"surface" => "governing_revision"} = one) do
    input = one["input"]

    actual =
      with {:ok, facts} <- verify_chain_input(input) do
        governing =
          Enum.map(input["queries"], &governing_query(&1, facts))

        {:ok, governing}
      end

    projected =
      case actual do
        {:ok, governing} ->
          %{"status" => "valid", "output" => %{"governing_revisions" => governing}}

        {:error, %Error{code: code}} ->
          %{"status" => "invalid", "error_code" => Atom.to_string(code)}
      end

    assert projected == one["expect"]
  end

  defp governing_query(query, facts) do
    {:ok, at, 0} = DateTime.from_iso8601(query["at"])
    {:ok, result} = Chain.governing_revision(facts, at)
    if is_atom(result), do: Atom.to_string(result), else: result
  end

  defp verify_chain_input(input) do
    Chain.verify(
      input["revisions"],
      input["acceptances"],
      input["descriptors"],
      input["terminations"],
      case_limits(input),
      case_profile(input),
      expectation_options(input)
    )
  end

  defp expectation_options(%{"expect" => pins}) do
    [expect: Enum.map(pins, fn {key, value} -> {String.to_existing_atom(key), value} end)]
  end

  defp expectation_options(_input), do: []

  defp case_limits(%{"limits" => selected}) do
    {:ok, limits} =
      selected
      |> Enum.map(fn {name, value} -> {String.to_existing_atom(name), value} end)
      |> Limits.new()

    limits
  end

  defp case_limits(_input), do: Limits.default()

  defp projected_set_result({:ok, facts}) do
    %{
      "status" => "valid",
      "output" => %{
        "charter_id" => facts.charter_id,
        "topology" => Atom.to_string(facts.chain_topology),
        "accepted_revision_digests" => facts.accepted_revision_digests,
        "superseded_revision_digests" => facts.superseded_revision_digests
      }
    }
  end

  defp projected_set_result({:error, %Error{code: code}}),
    do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  test "receipt facts distinguish current and undetermined holders" do
    cases = shipped_cases("receipt-verify")
    limits = Limits.default()

    for {id, holder_match} <- [
          {"assignment-receipt-new-holder", :match},
          {"assignment-receipt-latest-holder-after-close", :undetermined},
          {"assignment-receipt-contested-holder", :undetermined}
        ] do
      one = Enum.find(cases, &(&1["id"] == id))
      assert {:ok, context} = receipt_context(one["input"], limits)

      assert {:ok, %{holder_match: ^holder_match}} =
               Receipt.verify(one["input"]["compact"], context, limits)
    end
  end

  test "receipt preparation refuses a former holder before signing" do
    cases = shipped_cases("receipt-verify")
    one = Enum.find(cases, &(&1["id"] == "assignment-receipt-former-holder"))
    input = one["input"]
    limits = Limits.default()
    [_, payload, _] = String.split(input["compact"], ".")
    claims = payload |> Base.url_decode64!(padding: false) |> :json.decode()
    {public_key, _key} = :crypto.generate_key(:eddsa, :ed25519, :binary.copy(<<1>>, 32))
    signing = %{"kid" => "quorum-key-1", "claims" => claims, "public_key" => public_key}

    assert {:ok, context} = receipt_context(input, limits)

    assert {:error, %Error{code: :receipt_claims_mismatch}} =
             CharterAgreementProtocol.prepare_signing(
               :receipt,
               signing,
               context,
               limits,
               Profile.full()
             )
  end

  defp assert_receipt_expectations(cases) do
    receipt_cases = Enum.filter(cases, &(&1["surface"] == "receipt.verify"))

    Enum.each(receipt_cases, fn one ->
      input = one["input"]

      actual =
        with :ok <- Profile.check(case_profile(input)),
             {:ok, context} <- receipt_context(input, case_limits(input)) do
          Receipt.verify(
            input["compact"],
            context,
            case_limits(input),
            case_profile(input),
            receipt_options(input)
          )
        end

      assert projected_receipt_result(actual, input) == one["expect"], one["id"]
    end)
  end

  defp receipt_options(%{"observed_at" => observed_at}), do: [observed_at: observed_at]
  defp receipt_options(_input), do: []

  defp assert_inspection_expectations(cases) do
    for %{"surface" => "receipt.inspect", "input" => input} = one <- cases do
      limits = case_limits(input)
      profile = case_profile(input)

      result =
        with %{"chain" => chain} when is_map(chain) <- input,
             {:ok, set} <-
               ArtifactSet.build(
                 chain["revisions"],
                 chain["acceptances"],
                 chain["terminations"],
                 chain["descriptors"]
               ) do
          CAP.inspect_receipt(input["compact"], set, input["grant_reference"], limits, profile)
        else
          _invalid -> {:error, Error.new(:invalid_type, ["artifact_set"])}
        end

      projection =
        case result do
          {:ok, evidence} ->
            output = evidence |> JSON.encode!() |> JSON.decode!()

            assert Enum.join(
                     [
                       evidence.signed.protected_segment,
                       evidence.signed.payload_segment,
                       evidence.signed.signature_segment
                     ],
                     "."
                   ) == input["compact"],
                   one["id"]

            %{"status" => "valid", "output" => output}

          {:error, %Error{code: code}} ->
            %{"status" => "invalid", "error_code" => Atom.to_string(code)}
        end

      assert projection == one["expect"], one["id"]
    end
  end

  test "receipt inspection accepts the default profile and checks caller limits" do
    input = shipped_input("receipt-inspect", "receipt-inspection-matched-ed25519")
    chain = input["chain"]
    default = Limits.default()

    assert {:ok, set} =
             ArtifactSet.build(
               chain["revisions"],
               chain["acceptances"],
               chain["terminations"],
               chain["descriptors"]
             )

    assert {:ok, inspected} =
             CAP.inspect_receipt(input["compact"], set, input["grant_reference"], default)

    assert inspected.agreement.status == "matches"
    assert {:ok, limits} = Limits.new(max_artifact_set_bytes: 0)

    assert {:error, %Error{code: :limit_exceeded}} =
             CAP.inspect_receipt(input["compact"], set, input["grant_reference"], limits)
  end

  defp receipt_context(%{"revision_text" => text}, limits),
    do: CharterRevision.decode(text, limits)

  defp receipt_context(%{"chain" => chain}, limits) when is_map(chain),
    do:
      Chain.verify(
        chain["revisions"],
        chain["acceptances"],
        chain["descriptors"],
        chain["terminations"],
        limits
      )

  defp receipt_context(_input, _limits), do: {:error, Error.new(:invalid_type, ["input"])}

  defp case_profile(input) do
    full = Profile.full()
    spec = Map.get(input, "profile", %{})

    if is_map(spec) and Enum.all?(Map.keys(spec), &(&1 in ["algorithms", "revisions"])) do
      range =
        Map.get(spec, "revisions", %{
          "min" => elem(full.revisions, 0),
          "max" => elem(full.revisions, 1)
        })

      revisions = if is_map(range), do: {range["min"], range["max"]}, else: nil
      %Profile{algorithms: Map.get(spec, "algorithms", full.algorithms), revisions: revisions}
    else
      %Profile{algorithms: nil, revisions: nil}
    end
  end

  defp projected_receipt_result({:ok, facts}, input) do
    output = %{
      "receipt_digest" => facts.receipt_digest,
      "revision_number" => facts.revision_number,
      "revision_digest" => facts.revision_digest,
      "decision" => Atom.to_string(facts.decision),
      "outcome" => Atom.to_string(facts.outcome),
      "view_fork" => Atom.to_string(facts.view_fork),
      "named_revision" => Atom.to_string(facts.named_revision),
      "governing_match" => Atom.to_string(facts.governing_match),
      "deployment_digest_matched" => facts.deployment_digest_matched,
      "optional_extensions_retained" => facts.optional_extensions_retained
    }

    output =
      if Map.has_key?(input, "observed_at"),
        do: Map.put(output, "issuer_time_ordering", Atom.to_string(facts.issuer_time_ordering)),
        else: output

    %{"status" => "valid", "output" => Map.merge(output, projected_scope(facts))}
  end

  defp projected_receipt_result({:error, %Error{code: code}}, _input),
    do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  defp projected_scope(%{scope_status: status}) when status in [:not_required, :not_verified],
    do: %{}

  defp projected_scope(%{scope_status: status, signer_thumbprint: thumbprint}) do
    %{"scope_status" => Atom.to_string(status), "signer_thumbprint" => thumbprint}
  end

  defp projected_equivocation_result({:error, %Error{code: code}}),
    do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  defp projected_equivocation_result({:ok, evidence}) do
    %{
      "status" => "valid",
      "output" => %{
        "kind" => Atom.to_string(evidence.kind),
        "revision_number" => evidence.revision_number,
        "revision_digests" => evidence.revision_digests,
        "winner" => evidence.winner
      }
    }
  end

  defp assert_verify_case(%{"surface" => "party_descriptor.verify"} = one) do
    input = one["input"]

    predecessor =
      Enum.reduce(input["predecessor_compacts"] || [], nil, fn compact, previous ->
        {:ok, facts} = PartyDescriptor.verify(compact, previous, Limits.default())
        facts
      end)

    actual =
      PartyDescriptor.verify(input["compact"], predecessor, Limits.default(), case_profile(input))

    assert projected_party_result(actual) == one["expect"]
  end

  defp assert_verify_case(%{"surface" => "descriptor_chain.verify"} = one) do
    input = one["input"]

    options =
      if Map.has_key?(input, "descriptor_checkpoint"),
        do: [descriptor_checkpoint: input["descriptor_checkpoint"]],
        else: []

    actual =
      DescriptorChain.verify(input["compacts"], Limits.default(), case_profile(input), options)

    assert projected_chain_result(actual, one["expect"]) == one["expect"]
  end

  defp projected_party_result({:ok, facts}) do
    %{
      "status" => "valid",
      "output" => %{
        "descriptor_digest" => facts.descriptor_digest,
        "party_id" => facts.party_id,
        "descriptor_number" => facts.descriptor_number
      }
    }
  end

  defp projected_party_result({:error, %Error{code: code}}),
    do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  defp projected_chain_result({:ok, chain}, _expectation) do
    positions =
      Map.new(chain.descriptors, fn facts ->
        {facts.descriptor_digest, Atom.to_string(facts.descriptor_position)}
      end)

    siblings = if chain.fork_evidence, do: chain.fork_evidence.sibling_descriptors, else: []

    output = %{
      "topology" => Atom.to_string(chain.topology),
      "positions" => positions,
      "sibling_descriptors" => siblings
    }

    output =
      if chain.fork_point do
        branches =
          for facts <- chain.descriptors, facts.branch_id, into: %{} do
            {facts.descriptor_digest, facts.branch_id}
          end

        Map.merge(output, %{"fork_point" => chain.fork_point, "branches" => branches})
      else
        output
      end

    %{"status" => "valid", "output" => output}
  end

  defp projected_chain_result({:error, %Error{code: code}}, _expectation),
    do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  defp deny(map, code) do
    assert {:error, %Error{code: ^code}} = Corpus.load(map)
  end
end
