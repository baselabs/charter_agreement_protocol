defmodule CharterAgreementProtocol.Conformance.Runner do
  @moduledoc """
  Pure execution of every case in an integrity-checked conformance corpus.
  Results compare the complete projected fact JSON, not only valid/invalid
  status, so a vacuous implementation cannot report agreement.

  CAP never authorizes.
  """

  alias CharterAgreementProtocol.Conformance.Corpus

  alias CharterAgreementProtocol.{
    Acceptance,
    ArtifactSet,
    Base64Url,
    Canonicalization,
    Capability.Profile,
    Chain,
    CharterRevision,
    CompactJws,
    DescriptorChain,
    DescriptorPublication,
    Digest,
    Error,
    Json,
    Limits,
    PartyDescriptor,
    Receipt,
    Schema,
    TerminationNotice,
    Timestamp
  }

  @type result :: %{
          id: binary(),
          surface: binary(),
          expected: map(),
          actual: map(),
          agree: boolean()
        }

  @digest_domains %{
    "signer_key" => :signer_key,
    "descriptor_next_keys" => :descriptor_next_keys,
    "descriptor_publication_content" => :descriptor_publication_content,
    "party_descriptor_content" => :party_descriptor_content,
    "charter_revision_content" => :charter_revision_content,
    "acceptance_content" => :acceptance_content,
    "termination_content" => :termination_content,
    "receipt_content" => :receipt_content,
    "legal_text" => :legal_text,
    "signature" => :signature,
    "extension_schema" => :extension_schema,
    "extension_registry" => :extension_registry,
    "conformance_report" => :conformance_report,
    "corpus_index" => :corpus_index
  }

  @option_members %{
    "limits" => Map.new(Limits.fields(), &{Atom.to_string(&1), &1}),
    "profile" => %{"algorithms" => :algorithms, "revisions" => :revisions},
    "revisions" => %{"min" => :min, "max" => :max}
  }

  @doc "Execute every loaded case in corpus order."
  @spec run(Corpus.t()) :: [result()]
  def run(%Corpus{cases: cases}) do
    Enum.map(cases, fn one ->
      actual =
        with :ok <- input_object(one["input"]),
             {:ok, _limits} <- limits(one["input"]),
             {:ok, profile} <- parse_profile(one["input"]),
             :ok <- kind_value_type(one["input"]) do
          execute(one, profile)
        else
          {:error, %Error{code: code}} -> invalid(code)
        end

      %{
        id: one["id"],
        surface: one["surface"],
        expected: one["expect"],
        actual: actual,
        agree: actual == one["expect"]
      }
    end)
  end

  defp execute(%{"surface" => "base64url.decode", "input" => input}, _profile) do
    input["text"]
    |> Base64Url.decode()
    |> project_ok(fn bytes -> %{"bytes_base64url" => Base64Url.encode(bytes)} end)
  end

  defp execute(%{"surface" => "json.decode", "input" => input}, _profile) do
    # run/1 has already accepted the case's limits.
    {:ok, limits} = limits(input)

    with {:ok, bytes} <- json_input(input) do
      Json.decode(bytes, limits)
    end
    |> project_ok(&json_projection/1)
  end

  defp execute(%{"surface" => "canonicalization.encode", "input" => input}, _profile) do
    case input do
      %{"text" => text} ->
        Canonicalization.verify(text) |> project_ok(fn _ -> %{"text" => text} end)

      _other ->
        with {:ok, value} <- canonical_input(input) do
          Canonicalization.encode(value)
        end
        |> project_ok(&%{"text" => &1})
    end
  end

  defp execute(%{"surface" => "digest.hash", "input" => input}, _profile) do
    with {:ok, domain} <- digest_domain(input["domain"]),
         {:ok, bytes} <- digest_input(input) do
      case input do
        %{"tagged" => tagged} ->
          Digest.verify_content(domain, bytes, tagged)

        %{"bytes_base64url" => _encoded} when is_binary(bytes) ->
          {:ok, Digest.hash(domain, bytes)}

        _other ->
          Digest.verify_content(
            domain,
            bytes,
            "sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
          )
      end
    end
    |> project_ok(fn
      :ok -> %{}
      %Digest{} -> %{"algorithm" => "sha-256"}
    end)
  end

  defp execute(%{"surface" => "schema.validate", "input" => %{"members" => members}}, _profile)
       when is_map(members) do
    value = {:object, Enum.map(members, fn {name, item} -> {name, tagged(item)} end)}
    Schema.validate(foundation_schema(), value) |> project_ok(fn _ -> %{"members" => members} end)
  end

  defp execute(%{"surface" => "party_descriptor.verify", "input" => input}, profile) do
    with {:ok, predecessor} <- case_predecessor(input) do
      PartyDescriptor.verify(input["compact"], predecessor, Limits.default(), profile)
    end
    |> project_ok(fn facts ->
      %{
        "descriptor_digest" => facts.descriptor_digest,
        "party_id" => facts.party_id,
        "descriptor_number" => facts.descriptor_number
      }
    end)
  end

  defp execute(%{"surface" => "descriptor_chain.verify", "input" => input}, _profile) do
    DescriptorChain.verify(input["compacts"], Limits.default(), checkpoint_options(input))
    |> project_ok(&descriptor_chain_projection/1)
  end

  defp execute(%{"surface" => "descriptor_publication.verify", "input" => input}, profile) do
    {:ok, limits} = limits(input)

    input["text"]
    |> DescriptorPublication.verify(limits, profile, publication_options(input))
    |> project_ok(fn facts ->
      %{
        "publication_digest" => facts.publication_digest,
        "party_id" => facts.party_id,
        "current_descriptor_digest" => facts.current_descriptor_digest,
        "next_descriptor_digest" => facts.next_descriptor_digest,
        "commitment_status" => Atom.to_string(facts.commitment_status)
      }
    end)
  end

  defp execute(%{"surface" => "charter_revision.decode", "input" => input}, _profile) do
    CharterRevision.decode(input["text"], Limits.default())
    |> project_ok(fn revision ->
      %{
        "revision_digest" => CharterRevision.digest(revision),
        "revision_number" => revision.revision_number,
        "precedence_declaration" => Atom.to_string(revision.precedence_declaration),
        "abp_binding" => binding_projection(revision.abp_bindings)
      }
    end)
  end

  defp execute(%{"surface" => "acceptance.verify", "input" => input}, profile) do
    with {:ok, revision} <- CharterRevision.decode(input["revision_text"], Limits.default()),
         {:ok, chain} <- DescriptorChain.verify(input["descriptor_compacts"], Limits.default()) do
      Acceptance.verify(input["compact"], revision, chain, Limits.default(), profile)
    end
    |> project_ok(fn facts ->
      %{
        "acceptance_digest" => facts.acceptance_digest,
        "revision_digest" => facts.revision_digest,
        "party_descriptor_digest" => facts.party_descriptor_digest,
        "descriptor_position" => Atom.to_string(facts.descriptor_position)
      }
      |> scope_projection(facts)
    end)
  end

  defp execute(%{"surface" => "acceptance.equivocation", "input" => input}, _profile) do
    with {:ok, chain} <- DescriptorChain.verify(input["descriptor_compacts"], Limits.default()),
         {:ok, [left, right]} <- signed_revisions(input["signed_revisions"], chain) do
      Acceptance.equivocation(left, right)
    end
    |> project_ok(fn evidence ->
      %{
        "kind" => Atom.to_string(evidence.kind),
        "revision_number" => evidence.revision_number,
        "revision_digests" => evidence.revision_digests,
        "winner" => evidence.winner
      }
    end)
  end

  defp execute(%{"surface" => "termination.verify", "input" => input}, profile) do
    with {:ok, revision} <- CharterRevision.decode(input["revision_text"], Limits.default()),
         {:ok, chain} <- DescriptorChain.verify(input["descriptor_compacts"], Limits.default()) do
      TerminationNotice.verify(input["compact"], revision, chain, Limits.default(), profile)
    end
    |> project_ok(fn facts ->
      %{
        "termination_digest" => facts.termination_digest,
        "governing_revision_digest" => facts.governing_revision_digest,
        "party_descriptor_digest" => facts.party_descriptor_digest,
        "reason_code" => facts.reason_code,
        "descriptor_position" => Atom.to_string(facts.descriptor_position)
      }
      |> scope_projection(facts)
    end)
  end

  defp execute(%{"surface" => "chain.verify_profile", "input" => input}, profile) do
    input
    |> verify_chain_profile(profile)
    |> project_ok(fn facts ->
      %{
        "charter_id" => facts.charter_id,
        "topology" => Atom.to_string(facts.chain_topology)
      }
    end)
  end

  defp execute(%{"surface" => "chain.verify", "input" => input}, _profile) do
    input
    |> verify_chain()
    |> project_ok(fn facts ->
      %{
        "charter_id" => facts.charter_id,
        "topology" => Atom.to_string(facts.chain_topology),
        "accepted_revision_digests" => facts.accepted_revision_digests,
        "superseded_revision_digests" => facts.superseded_revision_digests
      }
    end)
  end

  defp execute(%{"surface" => "governing_revision", "input" => input}, _profile) do
    with {:ok, facts} <- verify_chain(input) do
      governing_queries(input["queries"], facts)
    end
    |> project_ok(&%{"governing_revisions" => &1})
  end

  defp execute(%{"surface" => "receipt.verify", "input" => input}, profile) do
    # run/1 has already accepted the case's limits.
    {:ok, caller_limits} = limits(input)

    with {:ok, context} <- receipt_context(input, caller_limits) do
      Receipt.verify(
        input["compact"],
        context,
        caller_limits,
        profile,
        observation_options(input)
      )
    end
    |> project_ok(fn facts ->
      %{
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
      |> scope_projection(facts)
      |> receipt_observation(facts, input)
    end)
  end

  defp execute(%{"surface" => "receipt.decode", "input" => input}, _profile) do
    {:ok, limits} = limits(input)

    input["compact"]
    |> Receipt.decode(limits)
    |> project_ok(fn receipt ->
      %{
        "receipt_digest" => Receipt.digest(receipt),
        "envelope_digest" => CompactJws.envelope_digest(receipt.envelope),
        "revision_digest" => receipt.revision_digest,
        "outcome" => Atom.to_string(receipt.outcome)
      }
    end)
  end

  defp execute(%{"surface" => "receipt.inspect", "input" => input}, profile) do
    {:ok, caller_limits} = limits(input)

    with {:ok, set} <- inspection_artifacts(input["chain"]) do
      Receipt.inspect(input["compact"], set, input["grant_reference"], caller_limits, profile)
    end
    |> project_ok(fn inspection ->
      Map.new(inspection, fn
        {:claims, claims} -> {"claims", claims}
        {:not_verified, floor} -> {"not_verified", floor}
        {field, values} -> {Atom.to_string(field), Map.new(values, &inspection_member/1)}
      end)
    end)
  end

  defp execute(%{"surface" => "signing.prepare", "input" => input}, _profile) do
    with {:ok, limits} <- limits(input),
         {:ok, profile} <- parse_profile(input),
         {:ok, context} <- signing_context(input["context"], limits),
         {:ok, public_key} <- Base64Url.decode(input["public_key"]) do
      value =
        input |> Map.take(["kid", "claims", "algorithm"]) |> Map.put("public_key", public_key)

      CharterAgreementProtocol.prepare_signing(
        signing_kind(input["kind"]),
        value,
        context,
        limits,
        profile
      )
      |> project_ok(fn plan ->
        %{
          "protected_segment" => plan.signing_input.protected_segment,
          "payload_segment" => plan.signing_input.payload_segment,
          "key" => Atom.to_string(plan.key)
        }
      end)
    else
      {:error, %Error{} = error} -> invalid(error.code)
    end
  end

  defp execute(_one, _profile), do: invalid(:invalid_type)

  defp observation_options(%{"observed_at" => value}), do: [observed_at: value]
  defp observation_options(_input), do: []

  defp receipt_observation(output, facts, %{"observed_at" => _value}) do
    Map.put(output, "issuer_time_ordering", Atom.to_string(facts.issuer_time_ordering))
  end

  defp receipt_observation(output, _facts, _input), do: output

  defp checkpoint_options(%{"descriptor_checkpoint" => digest}),
    do: [descriptor_checkpoint: digest]

  defp checkpoint_options(_input), do: []

  defp publication_options(%{"party_id" => id} = input),
    do: [party_id: id] ++ checkpoint_options(input)

  defp publication_options(input), do: checkpoint_options(input)

  defp inspection_member({field, value}), do: {Atom.to_string(field), value}

  defp scope_projection(output, %{scope_status: status, signer_thumbprint: thumbprint})
       when status in [:matched, :outside] do
    Map.merge(output, %{
      "scope_status" => Atom.to_string(status),
      "signer_thumbprint" => thumbprint
    })
  end

  defp scope_projection(output, _facts), do: output

  defp binding_projection([]), do: nil

  defp binding_projection([binding | _rest]) do
    %{
      "blueprint_id" => binding.blueprint_id,
      "release_number" => binding.release_number,
      "content_digest" => binding.content_digest,
      "deployment_digest" => binding.deployment_digest
    }
  end

  defp kind_value_type(%{"kind" => kind, "value" => value}) do
    if kind_matches?(kind, value), do: :ok, else: type_error()
  end

  defp kind_value_type(_input), do: :ok

  defp kind_matches?("integer", value), do: is_integer(value)
  defp kind_matches?("float", value), do: is_float(value)
  defp kind_matches?("string", value), do: is_binary(value)
  defp kind_matches?("boolean", value), do: is_boolean(value)
  defp kind_matches?("null", value), do: is_nil(value)
  defp kind_matches?("array", value), do: is_list(value)
  defp kind_matches?("object", value), do: is_map(value)
  defp kind_matches?(_kind, _value), do: false

  defp input_object(input) when is_map(input), do: :ok
  defp input_object(_input), do: type_error()

  defp project_ok({:ok, value}, projector), do: valid(projector.(value))
  defp project_ok({:error, %Error{code: code}}, _projector), do: invalid(code)
  defp project_ok(:ok, projector), do: valid(projector.(:ok))

  defp valid(output), do: %{"status" => "valid", "output" => output}
  defp invalid(code), do: %{"status" => "invalid", "error_code" => Atom.to_string(code)}

  defp mapped_options(selected, kind) when is_map(selected) do
    members = Map.fetch!(@option_members, kind)

    Enum.reduce_while(selected, {:ok, %{}}, fn {name, value}, {:ok, mapped} ->
      case Map.fetch(members, name) do
        {:ok, field} -> {:cont, {:ok, Map.put(mapped, field, value)}}
        :error -> {:halt, invalid_options(kind, [{name, value}])}
      end
    end)
  end

  defp mapped_options(_selected, "limits"), do: {:error, Error.new(:invalid_limits, ["limits"])}
  defp mapped_options(_selected, _kind), do: {:error, Error.new(:invalid_profile, ["profile"])}

  defp invalid_options("limits", options), do: Limits.new(options)
  defp invalid_options(_kind, options), do: Profile.new(options)

  defp limits(input) do
    with {:ok, selected} <- mapped_options(Map.get(input, "limits", %{}), "limits") do
      Limits.new(Map.to_list(selected))
    end
  end

  defp json_input(%{"text" => text}), do: {:ok, text}

  defp json_input(%{"bytes_base64url" => encoded}),
    do: Base64Url.decode(encoded)

  defp json_input(%{"kind" => "integer", "value" => value}) when is_integer(value),
    do: {:ok, value}

  defp json_input(_input), do: type_error()

  defp json_projection(:null), do: %{"tag" => "null"}
  defp json_projection({:boolean, value}), do: %{"tag" => "boolean", "value" => value}
  defp json_projection({:integer, value}), do: %{"tag" => "integer", "value" => value}
  defp json_projection({:float, value}), do: %{"tag" => "float", "value" => value}
  defp json_projection({:string, value}), do: %{"tag" => "string", "value" => value}

  defp json_projection({:array, items}),
    do: %{"tag" => "array", "items" => Enum.map(items, &json_projection/1)}

  defp json_projection({:object, members}) do
    projected = Enum.map(members, fn {name, value} -> [name, json_projection(value)] end)
    %{"tag" => "object", "members" => projected}
  end

  defp canonical_input(%{"tag" => "integer", "text_value" => decimal}) when is_binary(decimal) do
    case Integer.parse(decimal) do
      {integer, ""} -> {:ok, {:integer, integer}}
      _other -> type_error()
    end
  end

  defp canonical_input(%{"tag" => "object", "members" => members}) when is_list(members) do
    with {:ok, pairs} <- collect(members, &canonical_member/1), do: {:ok, {:object, pairs}}
  end

  defp canonical_input(%{"tag" => "string_codepoint", "value" => hex}) when is_binary(hex) do
    case Integer.parse(hex, 16) do
      {point, ""} when point in 0..0x10FFFF and point not in 0xD800..0xDFFF ->
        {:ok, {:string, <<point::utf8>>}}

      _other ->
        type_error()
    end
  end

  defp canonical_input(_input), do: type_error()

  defp canonical_member([name, %{"tag" => "integer", "value" => value}]) when is_binary(name),
    do: {:ok, {name, {:integer, value}}}

  defp canonical_member(_member), do: type_error()

  defp digest_input(%{"bytes_base64url" => encoded}), do: Base64Url.decode(encoded)

  defp digest_input(%{"kind" => "integer", "value" => value}) when is_integer(value),
    do: {:ok, value}

  defp digest_input(_input), do: type_error()

  defp digest_domain(nil), do: {:ok, :charter_revision_content}

  defp digest_domain(domain) do
    case Map.fetch(@digest_domains, domain) do
      {:ok, value} -> {:ok, value}
      :error -> type_error()
    end
  end

  defp foundation_schema do
    Schema.definition("foundation", [
      Schema.field("name",
        required?: true,
        types: [:string],
        constraint: {:matches, ~r/\A[a-z]+\z/},
        cardinality: {2, 4}
      )
    ])
  end

  defp tagged(value) do
    {:ok, tagged} = Canonicalization.from_plain(value)
    tagged
  end

  defp descriptor_chain_projection(chain) do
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

    if chain.fork_point do
      branches =
        for facts <- chain.descriptors, facts.branch_id, into: %{} do
          {facts.descriptor_digest, facts.branch_id}
        end

      Map.merge(output, %{"fork_point" => chain.fork_point, "branches" => branches})
    else
      output
    end
  end

  defp signing_kind("party_descriptor"), do: :party_descriptor
  defp signing_kind("acceptance"), do: :acceptance
  defp signing_kind("party_replacement"), do: :party_replacement
  defp signing_kind("termination"), do: :termination
  defp signing_kind("receipt"), do: :receipt
  defp signing_kind(_other), do: :unknown

  defp signing_context(%{"set" => set}, _limits) when is_map(set) do
    {:ok,
     struct(CharterAgreementProtocol.ArtifactSet,
       revisions: set["revisions"],
       acceptances: set["acceptances"],
       descriptors: set["descriptors"],
       terminations: set["terminations"]
     )}
  end

  defp signing_context(%{"chain" => set}, limits), do: chain_view(set, limits)

  defp signing_context(%{"revision_text" => text}, _limits),
    do: CharterRevision.decode(text, Limits.default())

  defp signing_context(%{"predecessor_compacts" => compacts}, _limits) do
    predecessor_history(compacts)
  end

  defp signing_context(value, _limits), do: {:ok, value}

  defp predecessor_history(compacts) when is_list(compacts) do
    Enum.reduce_while(compacts, {:ok, nil}, fn compact, {:ok, predecessor} ->
      case PartyDescriptor.verify(compact, predecessor, Limits.default()) do
        {:ok, facts} -> {:cont, {:ok, facts}}
        error -> {:halt, error}
      end
    end)
  end

  defp predecessor_history(_compacts), do: type_error()

  defp receipt_context(%{"revision_text" => text}, limits),
    do: CharterRevision.decode(text, limits)

  defp receipt_context(%{"chain" => chain}, limits), do: chain_view(chain, limits)
  defp receipt_context(_input, _limits), do: type_error()

  defp inspection_artifacts(
         %{
           "revisions" => revisions,
           "acceptances" => acceptances,
           "descriptors" => descriptors,
           "terminations" => terminations
         } = view
       )
       when map_size(view) == 4 do
    ArtifactSet.build(revisions, acceptances, terminations, descriptors)
  end

  defp inspection_artifacts(_view), do: type_error()

  defp chain_view(
         %{
           "revisions" => revisions,
           "acceptances" => acceptances,
           "descriptors" => descriptors,
           "terminations" => terminations
         } = view,
         limits
       )
       when map_size(view) == 4 do
    Chain.verify(revisions, acceptances, descriptors, terminations, limits)
  end

  defp chain_view(_view, _limits), do: type_error()

  defp case_predecessor(%{"predecessor_compacts" => compacts}),
    do: predecessor_history(compacts)

  defp case_predecessor(_input), do: {:ok, nil}

  defp parse_profile(input) do
    with {:ok, selected} <- mapped_options(Map.get(input, "profile", %{}), "profile"),
         {:ok, revisions} <- profile_revisions(Map.get(selected, :revisions, :missing)) do
      algorithms = Map.get(selected, :algorithms, Profile.full().algorithms)
      profile = %Profile{algorithms: algorithms, revisions: revisions}
      with :ok <- Profile.check(profile), do: {:ok, profile}
    end
  end

  defp profile_revisions(:missing), do: {:ok, Profile.full().revisions}

  defp profile_revisions(range) when is_map(range) do
    with {:ok, mapped} <- mapped_options(range, "revisions") do
      {:ok, {Map.get(mapped, :min), Map.get(mapped, :max)}}
    end
  end

  defp profile_revisions(_range), do: {:error, Error.new(:invalid_profile, ["profile"])}

  defp verify_chain_profile(input, profile) do
    Chain.verify(
      input["revisions"],
      input["acceptances"],
      input["descriptors"],
      input["terminations"],
      Limits.default(),
      profile
    )
  end

  # run/1 has already accepted the case input as an object with valid limits.
  defp verify_chain(input) do
    {:ok, limits} = limits(input)

    Chain.verify(
      input["revisions"],
      input["acceptances"],
      input["descriptors"],
      input["terminations"],
      limits,
      chain_expectations(input)
    )
  end

  defp chain_expectations(%{"expect" => pins}) when is_map(pins) do
    [
      expect:
        Enum.flat_map(
          [{"head_digest", :head_digest}, {"min_revision_number", :min_revision_number}],
          fn {member, key} ->
            case Map.fetch(pins, member) do
              {:ok, value} -> [{key, value}]
              :error -> []
            end
          end
        )
    ]
  end

  defp chain_expectations(_input), do: []

  defp signed_revisions([_, _] = signed, chain) do
    collect(signed, fn
      %{"revision_text" => text, "compact" => compact} ->
        with {:ok, revision} <- CharterRevision.decode(text, Limits.default()) do
          Acceptance.verify(compact, revision, chain, Limits.default())
        end

      _other ->
        type_error()
    end)
  end

  defp signed_revisions(_signed, _chain), do: type_error()

  defp governing_queries(queries, facts) when is_list(queries) do
    collect(queries, fn
      %{"at" => at} ->
        with {:ok, timestamp} <- Timestamp.parse(at),
             {:ok, result} <- Chain.governing_revision(facts, timestamp) do
          {:ok, if(is_atom(result), do: Atom.to_string(result), else: result)}
        end

      _other ->
        type_error()
    end)
  end

  defp governing_queries(_queries, _facts), do: type_error()

  defp collect(values, fun) do
    Enum.reduce_while(values, {:ok, []}, fn value, {:ok, acc} ->
      case fun.(value) do
        {:ok, item} -> {:cont, {:ok, [item | acc]}}
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, items} -> {:ok, Enum.reverse(items)}
      error -> error
    end
  end

  defp type_error, do: {:error, Error.new(:invalid_type, ["input"])}
end
