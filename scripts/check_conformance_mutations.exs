Code.require_file("seeded_mutation.exs", __DIR__)

defmodule CharterAgreementProtocol.ConformanceMutationGate do
  alias CharterAgreementProtocol.SeededMutation

  @root Path.expand("..", __DIR__)

  @mutations [
    %{
      name: "inspection-signature-bypass",
      path: "lib/charter_agreement_protocol/receipt.ex",
      from: "{:ok, {public, algorithm}} <- verify_prepared_signature(prepared, profile) do",
      to: "[{public, algorithm} | _rest] <- prepared.keys do",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "inspection-payload-digest-drift",
      path: "lib/charter_agreement_protocol/receipt_inspection.ex",
      from: "payload_segment_digest: payload |> Digest.of() |> Digest.to_tagged()",
      to: "payload_segment_digest: protected |> Digest.of() |> Digest.to_tagged()",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "inspection-grant-comparison-bypass",
      path: "lib/charter_agreement_protocol/receipt_inspection.ex",
      from: "claimed == reference -> {\"matches\", nil}",
      to: "is_binary(claimed) -> {\"matches\", nil}",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "inspection-governing-differences-drop",
      path: "lib/charter_agreement_protocol/receipt_inspection.ex",
      from: "fields: fields,",
      to: "fields: [],",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "scope-successor-kind-bypass",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "defp successor_scope(:outside), do: chain_error()",
      to: "defp successor_scope(:outside), do: :ok",
      command: ~w(mix test test/conformance/runner_report_cli_test.exs --seed 42)
    },
    %{
      name: "scope-artifact-kind-bypass",
      path: "lib/charter_agreement_protocol/internal/signing_scope.ex",
      from: "&(&1.key_thumbprint == thumbprint and kind in &1.artifact_kinds)",
      to: "&(&1.key_thumbprint == thumbprint)",
      command: ~w(mix test test/charter_agreement_protocol/signer_scope_test.exs --seed 42)
    },
    %{
      name: "scope-assignment-assent-bypass",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "facts.scope_status != :outside and",
      to: "facts.scope_status in [:matched, :outside, :not_required, :not_verified] and",
      command: ~w(mix test test/charter_agreement_protocol/signer_scope_test.exs --seed 42)
    },
    %{
      name: "scope-termination-count-bypass",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "vote.scope_status != :outside",
      to: "vote.scope_status != :not_verified",
      command: ~w(mix test test/charter_agreement_protocol/signer_scope_test.exs --seed 42)
    },
    %{
      name: "scope-receipt-preparation-bypass",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from:
        "defp check_scope(:receipt, %{scope: scope}), do: SigningScope.refuse(scope.scope_status)",
      to: "defp check_scope(:receipt, %{scope: _scope}), do: :ok",
      command: ~w(mix test test/conformance/runner_report_cli_test.exs --seed 42)
    },
    %{
      name: "possession-transcript-unbound",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "Signature.verify(message, signature, key.public_key, key.algorithm)",
      to: "if(byte_size(message) + byte_size(signature) > 0, do: :ok, else: possession_error())",
      command:
        ~w(mix test test/charter_agreement_protocol/verification_contract_test.exs --seed 42)
    },
    %{
      name: "next-key-opening-skip",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "true <- Digest.equal?(expected, commitment_digest(descriptor.verification_keys))",
      to:
        "true <- is_boolean(Digest.equal?(expected, " <>
          "commitment_digest(descriptor.verification_keys)))",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "next-key-prefix-dropped",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "    Digest.hash(:descriptor_next_keys, bytes)",
      to: "    Digest.of(bytes)",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "next-key-algorithm-omitted",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "        \"algorithm\" => key.algorithm,\n",
      to: "",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "next-key-id-included",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "        \"algorithm\" => key.algorithm,",
      to: "        \"algorithm\" => key.algorithm,\n        \"key_id\" => key.key_id,",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "next-key-retired-included",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "for %VerificationKey{status: :active} = key <- keys",
      to: "for %VerificationKey{} = key <- keys",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "next-key-downgrade-accepted",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "    with revision when revision in [8, 9] <- descriptor.protocol_revision,",
      to: "    with true <- descriptor.protocol_revision in [1, 2, 3, 8, 9],",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "publication-link-skip",
      path: "lib/charter_agreement_protocol/descriptor_publication.ex",
      from: "next.prev_descriptor_digest == current.descriptor_digest",
      to: "next.prev_descriptor_digest != nil",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "publication-selects-fork",
      path: "lib/charter_agreement_protocol/descriptor_publication.ex",
      from: "true <- linear?(history),",
      to: "true <- is_boolean(linear?(history)),",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "publication-history-profile-skip",
      path: "lib/charter_agreement_protocol/descriptor_publication.ex",
      from:
        "PartyDescriptor.verify_publication_history(document[\"descriptors\"], limits, profile)",
      to:
        "PartyDescriptor.verify_publication_history(" <>
          "document[\"descriptors\"], limits, Profile.full())",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "publication-effective-order-skip",
      path: "lib/charter_agreement_protocol/descriptor_publication.ex",
      from: ":lt <-\n           Timestamp.compare",
      to: "comparison when comparison in [:lt, :eq] <-\n           Timestamp.compare",
      command:
        ~w(mix test test/charter_agreement_protocol/descriptor_publication_test.exs --seed 42)
    },
    %{
      name: "json-syntax-before-container-limits",
      path: "lib/charter_agreement_protocol/json.ex",
      from: "        decode_bounded(input, limits)",
      to:
        "        try do\n          :json.decode(input)\n          decode_bounded(input, limits)\n        rescue\n          _error -> {:error, Error.new(:invalid_syntax, [\"json\"])}\n        end",
      command: ~w(mix test test/conformance/runner_report_cli_test.exs --seed 42)
    },
    %{
      name: "chain-empty-before-set-checks",
      path: "lib/charter_agreement_protocol/chain.ex",
      from:
        "         :ok <- bounded_input([revisions, acceptances, descriptors, terminations], limits),",
      to:
        "         :ok <- if(revisions == [], do: chain_error(), else: bounded_input([revisions, acceptances, descriptors, terminations], limits)),",
      command: ~w(mix test test/conformance/runner_report_cli_test.exs --seed 42)
    },
    %{
      name: "runner-null-axis-default",
      path: "lib/charter_agreement_protocol/conformance/runner.ex",
      from: "algorithms = Map.get(selected, :algorithms, Profile.full().algorithms)",
      to: "algorithms = Map.get(selected, :algorithms) || Profile.full().algorithms",
      command: ~w(mix test test/conformance/runner_report_cli_test.exs --seed 42)
    },
    %{
      name: "case-float-token-collapse",
      path: "lib/charter_agreement_protocol/conformance/corpus.ex",
      from: "do: CaseJson.encode(value)",
      to: "do: Canonicalization.encode(value)",
      command: ~w(mix test test/conformance/case_json_test.exs --seed 42)
    },
    %{
      name: "ed25519-native-power-skip",
      path: "lib/charter_agreement_protocol/signature.ex",
      from: ":crypto.mod_pow(base, exponent, @ed25519_field_prime) |> :binary.decode_unsigned()",
      to: "power_fallback(base, exponent, 1)",
      command:
        ~w(mix test test/charter_agreement_protocol/ed25519_admission_test.exs test/charter_agreement_protocol/chain_cost_test.exs --seed 42)
    },
    %{
      name: "runner-option-member-code-revert",
      path: "lib/charter_agreement_protocol/conformance/runner.ex",
      from: ":error -> {:halt, invalid_options(kind, [{name, value}])}",
      to: ":error -> {:halt, {:error, Error.new(:invalid_type, [kind])}}",
      command: ~w(mix test test/conformance/runner_report_cli_test.exs --seed 42)
    },
    %{
      name: "receipt-caller-limits-skip",
      path: "lib/charter_agreement_protocol/conformance/runner.ex",
      from: "        caller_limits,",
      to: "        Limits.default(),",
      command: ~w(mix test test/conformance/runner_report_cli_test.exs --seed 42)
    },
    %{
      name: "retained-revision-fields-skip",
      path: "lib/charter_agreement_protocol/internal/retained.ex",
      from: "Map.keys(revision) == Map.keys(struct(CharterRevision)) and",
      to: "true and",
      command: ~w(mix test test/charter_agreement_protocol/malformed_context_test.exs --seed 42)
    },
    %{
      name: "signing-termination-profile-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "TerminationNotice.prepare(compact, revision, chain, limits, profile)",
      to: "TerminationNotice.prepare(compact, revision, chain, limits, Profile.full())",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "ed25519-r-check-skip",
      path: "lib/charter_agreement_protocol/signature.ex",
      from: "    strict_point?(r) and",
      to: "    is_binary(r) and",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "ed25519-canonical-y-skip",
      path: "lib/charter_agreement_protocol/signature.ex",
      from: "when y < @ed25519_field_prime do",
      to: "when is_integer(y) do",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "termination-context-code-revert",
      path: "lib/charter_agreement_protocol/termination_notice.ex",
      from: "      _failure -> invalid_type()",
      to: "      _failure -> {:error, Error.new(:descriptor_chain_invalid, [\"termination\"])}",
      command: ~w(mix test test/charter_agreement_protocol/malformed_context_test.exs --seed 42)
    },
    %{
      name: "termination-lineage-code-revert",
      path: "lib/charter_agreement_protocol/termination_notice.ex",
      from: "          else: {:halt, invalid_type()}",
      to:
        "          else: {:halt, {:error, Error.new(:descriptor_chain_invalid, [\"termination\"])}}",
      command: ~w(mix test test/charter_agreement_protocol/malformed_context_test.exs --seed 42)
    },
    %{
      name: "acceptance-lineage-code-revert",
      path: "lib/charter_agreement_protocol/acceptance.ex",
      from: "          else: {:halt, invalid_type()}",
      to:
        "          else: {:halt, {:error, Error.new(:descriptor_chain_invalid, [\"acceptance\"])}}",
      command: ~w(mix test test/charter_agreement_protocol/malformed_context_test.exs --seed 42)
    },
    %{
      name: "provider-runtime-query-rescue-skip",
      path: "lib/charter_agreement_protocol/capability.ex",
      from:
        "    declared?(key_algorithm, :crypto.supports(:public_keys), :crypto.supports(:curves))\n  rescue\n    _error -> false",
      to:
        "    declared?(key_algorithm, :crypto.supports(:public_keys), :crypto.supports(:curves))",
      command: ~w(mix test test/charter_agreement_protocol/capability_provider_test.exs --seed 42)
    },
    %{
      name: "provider-known-answer-rescue-skip",
      path: "lib/charter_agreement_protocol/capability.ex",
      from: "    known_answer_verifies(key_algorithm)\n  rescue\n    _error -> false",
      to: "    known_answer_verifies(key_algorithm)",
      command: ~w(mix test test/charter_agreement_protocol/capability_provider_test.exs --seed 42)
    },
    %{
      name: "provider-library-query-rescue-skip",
      path: "lib/charter_agreement_protocol/capability.ex",
      from: "    :crypto.info_lib()\n  rescue\n    _error -> []",
      to: "    :crypto.info_lib()",
      command: ~w(mix test test/charter_agreement_protocol/capability_provider_test.exs --seed 42)
    },
    %{
      name: "jcs-number-defeat",
      path: "lib/charter_agreement_protocol/canonicalization.ex",
      from: "      float == 0 -> {:ok, \"0\"}",
      to: "      false -> {:ok, \"0\"}",
      command: ~w(mix test test/charter_agreement_protocol/canonicalization_test.exs --seed 42)
    },
    %{
      name: "padding-acceptance",
      path: "lib/charter_agreement_protocol/base64url.ex",
      from: "      String.contains?(input, \"=\") ->",
      to: "      false ->",
      command: ~w(mix test test/charter_agreement_protocol/base64url_test.exs --seed 42)
    },
    %{
      name: "separator-collapse",
      path: "lib/charter_agreement_protocol/digest.ex",
      from: "def hash(domain, data), do: of([Map.fetch!(@separators, domain), <<0>>, data])",
      to: "def hash(_domain, data), do: of(data)",
      command: ~w(mix test test/charter_agreement_protocol/digest_test.exs --seed 42)
    },
    %{
      name: "unknown-member-acceptance",
      path: "lib/charter_agreement_protocol/schema.ex",
      from: "      with :ok <- reject_unknown(definition, member_map),",
      to: "      with :ok <- :ok,",
      command: ~w(mix test test/charter_agreement_protocol/schema_test.exs --seed 42)
    },
    %{
      name: "chain-signature-skip",
      path: "lib/charter_agreement_protocol/compact_jws.ex",
      from:
        "          Signature.verify(envelope.message, envelope.signature, public_key, row.name)",
      to:
        "          _result =\n" <>
          "            Signature.verify(envelope.message, envelope.signature, " <>
          "public_key, row.name)\n" <>
          "          :ok",
      command: ~w(mix test test/charter_agreement_protocol/descriptor_chain_test.exs --seed 42)
    },
    %{
      name: "digest-equality-skip",
      path: "lib/charter_agreement_protocol/digest.ex",
      from: "      if equal?(hash(domain, bytes), declared),",
      to: "      if true,",
      command: ~w(mix test test/charter_agreement_protocol/digest_test.exs --seed 42)
    },
    %{
      name: "alg-binding-defeat",
      path: "lib/charter_agreement_protocol/compact_jws.ex",
      from: "        if Algorithm.binds?(alg, revision), do: :ok, else: protected_error()",
      to: "        :ok",
      command: ~w(mix test test/architecture/algorithm_name_agility_test.exs --seed 42)
    },
    %{
      name: "ed25519-defeat",
      path: "lib/charter_agreement_protocol/signature.ex",
      from: ":crypto.verify(:eddsa, :none, message, signature, [public_key, :ed25519])",
      to: "not :crypto.verify(:eddsa, :none, message, signature, [public_key, :ed25519])",
      command: ~w(mix test test/charter_agreement_protocol/party_descriptor_test.exs --seed 42)
    },
    %{
      name: "ed25519-list-only-admission",
      path: "lib/charter_agreement_protocol/signature.ex",
      from: "strict_decoded_point?(y, Bitwise.bsr(last, 7))",
      to: """
      y < @ed25519_field_prime and <<prefix::binary, last>> not in Enum.map([
        "0100000000000000000000000000000000000000000000000000000000000000",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
      ], &Base.decode16!(&1, case: :mixed))
      """,
      command:
        ~w(mix test test/charter_agreement_protocol/ed25519_admission_test.exs test/charter_agreement_protocol/strict_ed25519_fixture_test.exs test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "typ-confusion",
      path: "lib/charter_agreement_protocol/compact_jws.ex",
      from: "        \"typ\" => {:string, ^expected_typ}",
      to: "        \"typ\" => {:string, _received_typ}",
      command: ~w(mix test test/charter_agreement_protocol/party_descriptor_test.exs --seed 42)
    },
    %{
      name: "reason-code-uncheck",
      path: "lib/charter_agreement_protocol/termination_notice.ex",
      from: "         termination.reason_code in revision.termination_rules.reason_codes do",
      to: "         true do",
      command: ~w(mix test test/charter_agreement_protocol/termination_notice_test.exs --seed 42)
    },
    %{
      name: "precedence-lowest",
      path: "lib/charter_agreement_protocol/chain.ex",
      from:
        "  defp max_numbered(facts) do\n    maximum = facts |> Enum.map(& &1.revision_number) |> Enum.max()",
      to:
        "  defp max_numbered(facts) do\n    maximum = facts |> Enum.map(& &1.revision_number) |> Enum.min()",
      command: ~w(mix test test/charter_agreement_protocol/chain_test.exs --seed 42)
    },
    %{
      name: "facts-union-suppression",
      path: "lib/charter_agreement_protocol/facts.ex",
      from: "Enum.uniq(@not_verified ++ additions)",
      to: "Enum.uniq(additions)",
      command: ~w(mix test test/architecture/facts_construction_test.exs --seed 42)
    },
    %{
      name: "fork-topology-suppressed",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "      if current_revision_fork?(accepted, superseded),",
      to: "      if false,",
      command: ~w(mix test test/charter_agreement_protocol/chain_test.exs --seed 42)
    },
    %{
      name: "contested-tie-resolved",
      path: "lib/charter_agreement_protocol/chain.ex",
      from:
        "      _siblings ->\n        :contested\n    end\n  end\n\n  defp max_numbered(facts) do",
      to:
        "      [_first | _siblings] ->\n        hd(candidates).revision_digest\n    end\n  end\n\n  defp max_numbered(facts) do",
      command: ~w(mix test test/charter_agreement_protocol/chain_test.exs --seed 42)
    },
    %{
      name: "acceptance-claims-mismatch-accept",
      path: "lib/charter_agreement_protocol/acceptance.ex",
      from: "         acceptance.revision_digest == revision_digest and",
      to: "         true and",
      command: ~w(mix test test/charter_agreement_protocol/acceptance_test.exs --seed 42)
    },
    %{
      name: "prev-binding-skip",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from: "         descriptor.prev_descriptor_digest == predecessor.descriptor_digest and",
      to: "         true and",
      command: ~w(mix test test/charter_agreement_protocol/party_descriptor_test.exs --seed 42)
    },
    %{
      name: "receipt-number-crosscheck-skip",
      path: "lib/charter_agreement_protocol/receipt.ex",
      from: "         receipt.revision_number == revision.revision_number and",
      to: "         true and",
      command: ~w(mix test test/charter_agreement_protocol/receipt_test.exs --seed 42)
    },
    %{
      name: "receipt-conflict-silenced",
      path: "lib/charter_agreement_protocol/receipt.ex",
      from: "view_fork: if(chain.chain_topology == :forked, do: :forked, else: :none),",
      to: "view_fork: :none,",
      command: ~w(mix test test/charter_agreement_protocol/receipt_test.exs --seed 42)
    },
    %{
      name: "equivocation-guard-removed",
      path: "lib/charter_agreement_protocol/signing_input.ex",
      from: "    if conflict?, do: refused(), else: :ok",
      to: "    if false, do: refused(), else: :ok",
      command: ~w(mix test test/charter_agreement_protocol/signing_input_test.exs --seed 42)
    },
    %{
      name: "stale-branch-guard-removed",
      path: "lib/charter_agreement_protocol/signing_input.ex",
      from: "    if covered?, do: :ok, else: refused()",
      to: "    if true, do: :ok, else: refused()",
      command: ~w(mix test test/charter_agreement_protocol/signing_input_test.exs --seed 42)
    },
    %{
      name: "superseded-descriptor-silent-accept",
      path: "lib/charter_agreement_protocol/descriptor_chain.ex",
      from: "    position = if number == maximum, do: :head, else: :superseded",
      to: "    position = :head",
      command: ~w(mix test test/charter_agreement_protocol/descriptor_chain_test.exs --seed 42)
    },
    %{
      name: "supersession-ignore",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "    accepted\n    |> Enum.flat_map(& &1.revision.supersedes)\n    |> MapSet.new()",
      to: "    MapSet.new()",
      command: ~w(mix test test/charter_agreement_protocol/chain_test.exs --seed 42)
    },
    %{
      name: "mldsa-binding-defeat",
      path: "lib/charter_agreement_protocol/algorithm.ex",
      from:
        "    %{\n      name: \"ML-DSA-44\",\n      issuance: :verify_only,\n      min_protocol_revision: 3,\n      key_algorithm: \"ML-DSA-44\",\n      public_key_bytes: 1312,\n      signature_bytes: 2420\n    },",
      to: " ",
      command: ~w(mix test test/architecture/algorithm_name_agility_test.exs --seed 42)
    },
    %{
      name: "mldsa-key-grammar-gate-defeat",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from:
        "  defp key_revision_gate(\"Ed25519\", _protocol_revision), do: :ok\n\n  defp key_revision_gate(_ml_dsa, protocol_revision) when protocol_revision >= 3, do: :ok\n\n  defp key_revision_gate(_ml_dsa, _protocol_revision), do: {:error, :key_invalid}",
      to: "  defp key_revision_gate(_algorithm, _protocol_revision), do: :ok",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "profile-gate-defeat",
      path: "lib/charter_agreement_protocol/compact_jws.ex",
      from: "      envelope.alg not in profile.algorithms ->",
      to: "      false ->",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "profile-revision-gate-defeat",
      path: "lib/charter_agreement_protocol/compact_jws.ex",
      from: "      not Profile.admits?(profile, envelope.alg, protocol_revision(envelope)) ->",
      to: "      false ->",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "termination-close-ignored",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "        do_select(facts, effective, ctx) == digest and",
      to: "        false and do_select(facts, effective, ctx) == digest and",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "revision-canonical-bytes-skip",
      path: "lib/charter_agreement_protocol/charter_revision.ex",
      from: "         :ok <- exact_bytes(bytes, canonical),",
      to: "         :ok <- exact_bytes(canonical, canonical),",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "artifact-set-bytes-ceiling-skip",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "    if total <= limits.max_artifact_set_bytes,",
      to: "    if total <= limits.max_artifact_set_bytes + 1,",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "distinct-descriptors-skip",
      path: "lib/charter_agreement_protocol/charter_revision.ex",
      from: "         :ok <- distinct_descriptors(parties),",
      to: "         :ok <- :ok,",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "party-histories-skip",
      path: "lib/charter_agreement_protocol/chain.ex",
      from:
        "         :ok <- party_histories(indexed_revisions, revision_index, descriptor_chains),",
      to: "         :ok <- :ok,",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "two-party-history-count-relaxed",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "MapSet.size(histories) == 2 or",
      to: "MapSet.size(histories) >= 2 or",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "context-descriptor-profile-skip",
      path: "lib/charter_agreement_protocol/acceptance.ex",
      from: "DescriptorChain.verify(Enum.uniq(compacts), limits, profile)",
      to: "DescriptorChain.verify(Enum.uniq(compacts), limits)",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "context-revision-profile-skip",
      path: "lib/charter_agreement_protocol/acceptance.ex",
      from: "         :ok <- CharterRevision.admit(revision, profile) do",
      to: "         :ok <- :ok do",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "context-order-swapped",
      path: "lib/charter_agreement_protocol/acceptance.ex",
      from:
        "    with {:ok, revision} <- reverify_revision(supplied_revision, limits, profile),\n         {:ok, chain} <- reverify_chain(supplied_chain, limits, profile),",
      to:
        "    with {:ok, chain} <- reverify_chain(supplied_chain, limits, profile),\n         {:ok, revision} <- reverify_revision(supplied_revision, limits, profile),",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "termination-descriptor-profile-skip",
      path: "lib/charter_agreement_protocol/termination_notice.ex",
      from: "DescriptorChain.verify(Enum.uniq(compacts), limits, profile)",
      to: "DescriptorChain.verify(Enum.uniq(compacts), limits)",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "chain-receipt-context-profile-skip",
      path: "lib/charter_agreement_protocol/receipt.ex",
      from: "Chain.verify_set(artifacts, limits, profile)",
      to: "Chain.verify_set(artifacts, limits, Profile.full())",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "chain-receipt-admission-skip",
      path: "lib/charter_agreement_protocol/receipt.ex",
      from: "         :ok <- CompactJws.admit(receipt.envelope, profile) do",
      to: "         :ok <- :ok do",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "predecessor-profile-code-swallowed",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from:
        "      # other predecessor failure is a broken chain.\n      {:error, %Error{code: code} = error}\n      when code in [",
      to:
        "      # other predecessor failure is a broken chain.\n      {:error, %Error{code: code} = error}\n      when code in [:never] and code in [",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "termination-order-swapped",
      path: "lib/charter_agreement_protocol/termination_notice.ex",
      from:
        "    with {:ok, revision} <- reverify_revision(supplied_revision, limits, profile),\n         {:ok, chain} <- reverify_chain(supplied_chain, limits, profile),",
      to:
        "    with {:ok, chain} <- reverify_chain(supplied_chain, limits, profile),\n         {:ok, revision} <- reverify_revision(supplied_revision, limits, profile),",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "descriptor-admission-before-key-skip",
      path: "lib/charter_agreement_protocol/party_descriptor.ex",
      from:
        "  defp verification_context(%__MODULE__{descriptor_number: 1} = descriptor, nil, compact, profile) do\n    with :ok <- CompactJws.admit(descriptor.envelope, profile) do",
      to:
        "  defp verification_context(%__MODULE__{descriptor_number: 1} = descriptor, nil, compact, profile) do\n    with :ok <- :ok do",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "revision-only-receipt-profile-skip",
      path: "lib/charter_agreement_protocol/receipt.ex",
      from: "         :ok <- CompactJws.admit(receipt.envelope, profile) do",
      to: "         :ok <- :ok do",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-limits-order-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "Limits.check(limits)",
      to: ":ok",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-profile-order-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "Profile.check(profile)",
      to: ":ok",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-context-type-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "defp context_type(_kind, _context), do: invalid_type()",
      to: "defp context_type(_kind, _context), do: :ok",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-build-default-limits",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "SigningInput.build(kind, Map.delete(input, \"public_key\"), limits)",
      to: "SigningInput.build(kind, Map.delete(input, \"public_key\"), Limits.default())",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-key-shape-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "if Signature.valid_key?(public_key, alg),",
      to: "if true,",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-strict-point-skip",
      path: "lib/charter_agreement_protocol/signature.ex",
      from: "byte_size(public_key) == length and strict_point?(public_key)",
      to: "byte_size(public_key) == length",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-snapshot-match-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "if Enum.any?(keys, &(candidate(&1) == {public_key, key_algorithm})),",
      to: "if true,",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-receipt-acceptance-skip",
      path: "lib/charter_agreement_protocol/receipt.ex",
      from: "defp prepare_context(%{projection: %{named_revision: :accepted}} = prepared) do",
      to: "defp prepare_context(%{projection: %{named_revision: _status}} = prepared) do",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-runtime-support-invert",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "if Capability.kat_verifies?(algorithm),",
      to: "if not Capability.kat_verifies?(algorithm),",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-refusal-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "{:ok, revision} <- SigningInput.refusal_check(kind, artifact, chain)",
      to: "{:ok, revision} <- Chain.signing_revision(kind, artifact, chain)",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-unheld-code-collapse",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "{:error, Error.new(:acceptance_claims_mismatch, [\"acceptance\", \"claims\"])}",
      to: "chain_error()",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-finish-default-limits",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "SigningInput.assemble_under(input, signature, verified.limits)",
      to: "SigningInput.assemble_under(input, signature, Limits.default())",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-finish-verify-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from:
        "verify(input.kind, compact, verified.verify_with, verified.limits, verified.profile)",
      to: "{:ok, nil}",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-finish-reproduction-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "{:ok, verified} when verified === plan -> {:ok, verified}",
      to: "{:ok, _verified} -> {:ok, plan}",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-termination-code-collapse",
      path: "lib/charter_agreement_protocol/chain.ex",
      from: "Error.new(:termination_claims_mismatch, [\"termination\", \"claims\"])",
      to: "Error.new(:chain_invalid, [\"termination\", \"claims\"])",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-set-profile-narrow",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "Chain.verify_set(set, limits, Profile.full()),",
      to: "Chain.verify_set(set, limits, _profile),",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-set-profile-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "Acceptance.prepare(compact, revision, chain, limits, profile)",
      to: "Acceptance.prepare(compact, revision, chain, limits, Profile.full())",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-set-limits-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "Chain.verify_set(set, limits, Profile.full()),",
      to: "Chain.verify_set(set, Limits.default(), Profile.full()),",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-shared-prepare-skip",
      path: "lib/charter_agreement_protocol/signing_plan.ex",
      from: "do: PartyDescriptor.prepare(compact, context, limits, profile)",
      to: "do: PartyDescriptor.prepare(compact, nil, limits, profile)",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-retained-envelope-guard-skip",
      path: "lib/charter_agreement_protocol/internal/retained.ex",
      from: "when is_binary(message) and is_binary(signature),",
      to: "when is_binary(message),",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-retained-list-guard-skip",
      path: "lib/charter_agreement_protocol/internal/retained.ex",
      from: "def list?(_other), do: false",
      to: "def list?(_other), do: true",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-retained-lineage-guard-skip",
      path: "lib/charter_agreement_protocol/internal/retained.ex",
      from: "def binaries?(_other), do: false",
      to: "def binaries?(_other), do: true",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-runtime-cache-skip",
      path: "lib/charter_agreement_protocol/capability.ex",
      from: ":persistent_term.put(cache_key, result)",
      to: ":ok",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-retained-shape-skip",
      path: "lib/charter_agreement_protocol/internal/retained.ex",
      from: "    Map.keys(supplied) == Map.keys(verified) and",
      to: "    true or",
      command: ~w(mix test test/conformance/corpus_test.exs --seed 42)
    },
    %{
      name: "signing-legacy-emission-pair-relaxed",
      path: "lib/charter_agreement_protocol/signing_input.ex",
      from: ~s(      {"protocol_revision", {:integer, ^revision}} ->),
      to: ~s(      {"protocol_revision", {:integer, legacy}} when legacy in [revision, 3] ->),
      command: ~w(mix test test/charter_agreement_protocol/signing_input_test.exs --seed 42)
    },
    %{
      name: "corpus-expectation-flip",
      path: "priv/conformance/cases/base64url-decode.json",
      from:
        "\"expect\":{\"output\":{\"bytes_base64url\":\"\"},\"status\":\"valid\"},\"id\":\"base64url-empty\"",
      to:
        "\"expect\":{\"error_code\":\"invalid_type\",\"status\":\"invalid\"},\"id\":\"base64url-empty\"",
      command: ~w(mix conformance.verify)
    }
  ]

  @copy_paths [
    ".formatter.exs",
    "lib",
    "mix.exs",
    "mix.lock",
    "priv",
    "scripts",
    "spec",
    "test"
  ]

  def run([]) do
    run(["--baseline"])
    verify_mutations!(@mutations)
  end

  def run(["--baseline"]) do
    @mutations
    |> Enum.uniq_by(& &1.command)
    |> Enum.each(&baseline_green!(&1.command))
  end

  def run(["--shard", shard]) do
    with [index, count] <- String.split(shard, "/", parts: 2),
         {index, ""} <- Integer.parse(index),
         {count, ""} <- Integer.parse(count),
         true <- index > 0 and index <= count and count <= length(@mutations) do
      @mutations
      |> Enum.drop(index - 1)
      |> Enum.take_every(count)
      |> verify_mutations!()
    else
      _ -> Mix.raise("invalid mutation shard: expected a one-based index/count")
    end
  end

  def run(_args) do
    Mix.raise("usage: mix conformance.mutations [--baseline | --shard INDEX/COUNT]")
  end

  defp verify_mutations!(mutations) do
    parallel(mutations, &run_mutation/1)
    IO.puts("conformance mutation gate: ok mutations=#{length(mutations)}")
  end

  defp parallel(items, fun) do
    items
    |> Task.async_stream(fun,
      max_concurrency: System.schedulers_online(),
      ordered: false,
      timeout: :infinity
    )
    |> Stream.run()
  end

  # Each run's own temporary directory, beside its scratch copy: tests that use fixed names
  # under System.tmp_dir!/0 would otherwise collide when one test file runs in two copies at once.
  defp private_tmp!(scratch) do
    path = scratch <> ".tmp"
    File.mkdir_p!(path)
    path
  end

  defp run_mutation(mutation) do
    scratch = SeededMutation.temporary!("mutation-#{mutation.name}")

    try do
      Enum.each(@copy_paths, &copy_path(&1, scratch))
      File.ln_s!(Path.join(@root, "deps"), Path.join(scratch, "deps"))
      copy_build(scratch)
      scratch_green!(mutation.command, scratch)
      SeededMutation.apply_once!(Path.join(scratch, mutation.path), mutation.from, mutation.to)

      {output, status} =
        System.cmd(hd(mutation.command), tl(mutation.command),
          cd: scratch,
          env: [{"MIX_ENV", "test"}, {"TMPDIR", private_tmp!(scratch)}]
        )

      if status == 0, do: raise("mutation survived: #{mutation.name}\n#{output}")
      IO.puts("mutation caught: #{mutation.name}")
    after
      File.rm_rf!(scratch)
      File.rm_rf!(scratch <> ".tmp")
    end
  end

  defp baseline_green!(command) do
    {output, status} =
      System.cmd(hd(command), tl(command),
        cd: @root,
        env: [{"MIX_ENV", "test"}]
      )

    if status != 0, do: raise("baseline not green: #{Enum.join(command, " ")}\n#{output}")
  end

  defp scratch_green!(command, scratch) do
    {output, status} =
      System.cmd(hd(command), tl(command),
        cd: scratch,
        env: [{"MIX_ENV", "test"}, {"TMPDIR", private_tmp!(scratch)}]
      )

    if status != 0,
      do: raise("scratch baseline not green: #{Enum.join(command, " ")}\n#{output}")
  end

  defp copy_path(relative, scratch) do
    source = Path.join(@root, relative)
    target = Path.join(scratch, relative)
    File.mkdir_p!(Path.dirname(target))
    {:ok, _copied} = File.cp_r(source, target)
  end

  defp copy_build(scratch) do
    source = Path.join(@root, "_build/test")

    if File.dir?(source) do
      target = Path.join(scratch, "_build/test")
      File.mkdir_p!(Path.dirname(target))
      {:ok, _copied} = File.cp_r(source, target)
    end
  end
end

CharterAgreementProtocol.ConformanceMutationGate.run(System.argv())
