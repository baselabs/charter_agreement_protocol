defmodule CharterAgreementProtocol.PartyDescriptor do
  @moduledoc """
  Closed Party Descriptor codec and predecessor-bound signature verifier.

  CAP never authorizes.

  Descriptor-chain continuity proves possession linkage between key sets. It
  does not establish organizational identity, legal validity, or authority.
  """

  alias CharterAgreementProtocol.{
    Algorithm,
    Base64Url,
    Canonicalization,
    Capability.Profile,
    CompactJws,
    DescriptorChain,
    DescriptorFacts,
    Digest,
    Error,
    Extension,
    Facts,
    Internal.Retained,
    Internal.SigningScope,
    Json,
    Limits,
    Schema,
    Signature,
    SigningRequest,
    Timestamp
  }

  defmodule VerificationKey do
    @moduledoc "One closed, non-authorizing verification-key record (Ed25519 or ML-DSA)."
    @enforce_keys [:key_id, :algorithm, :public_key, :status]
    defstruct @enforce_keys

    @type t :: %__MODULE__{
            key_id: binary(),
            algorithm: binary(),
            public_key: binary(),
            status: :active | :retired
          }
  end

  defmodule AttestationHint do
    @moduledoc "One non-authorizing, non-normative pointer that CAP never dereferences."
    @enforce_keys [:kind, :uri]
    defstruct @enforce_keys

    @type t :: %__MODULE__{kind: binary(), uri: binary()}
  end

  alias __MODULE__.{AttestationHint, VerificationKey}

  @enforce_keys [
    :protocol_revision,
    :descriptor_number,
    :verification_keys,
    :attestation_hints,
    :extensions,
    :extension_outcome,
    :effective_from,
    :envelope
  ]
  defstruct [
    :protocol_revision,
    :party_id,
    :descriptor_number,
    :prev_descriptor_digest,
    :next_key_commitment,
    :signing_scopes,
    :possession_proofs,
    :verification_keys,
    :attestation_hints,
    :extensions,
    :extension_outcome,
    :effective_from,
    :envelope
  ]

  @typedoc "A role with the active key thumbprints and artifact kinds declared for it."
  @type signing_scope :: %{
          role: binary(),
          signers: [%{key_thumbprint: binary(), artifact_kinds: [binary()]}]
        }

  @type t :: %__MODULE__{
          protocol_revision: 1 | 2 | 3 | 8 | 9,
          party_id: nil | binary(),
          descriptor_number: pos_integer(),
          prev_descriptor_digest: nil | binary(),
          next_key_commitment: nil | binary(),
          signing_scopes: nil | [signing_scope()],
          possession_proofs: nil | [{binary(), binary()}],
          verification_keys: [VerificationKey.t()],
          attestation_hints: [AttestationHint.t()],
          extensions: CharterAgreementProtocol.Json.value(),
          extension_outcome: Extension.Outcome.t(),
          effective_from: Timestamp.t(),
          envelope: CompactJws.t()
        }

  @key_id ~r/\A[A-Za-z0-9._~-]{1,128}\z/
  # Length-only union of the legal key encodings (43, 1750, 2603, or 3456
  # base64url characters for the four registry key algorithms); the codec
  # binds the exact length, the algorithm member, and the descriptor's
  # protocol_revision together.
  @b64url_key ~r/\A(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]{1750}|[A-Za-z0-9_-]{2603}|[A-Za-z0-9_-]{3456})\z/

  @key_definition Schema.definition("verification_key", [
                    Schema.field("key_id",
                      required?: true,
                      types: [:string],
                      constraint: {:matches, @key_id}
                    ),
                    Schema.field("algorithm",
                      required?: true,
                      types: [:string],
                      constraint:
                        {:one_of,
                         [
                           {:string, "Ed25519"},
                           {:string, "ML-DSA-44"},
                           {:string, "ML-DSA-65"},
                           {:string, "ML-DSA-87"}
                         ]}
                    ),
                    Schema.field("public_key",
                      required?: true,
                      types: [:string],
                      constraint: {:matches, @b64url_key}
                    ),
                    Schema.field("status",
                      required?: true,
                      types: [:string],
                      constraint: {:one_of, [{:string, "active"}, {:string, "retired"}]}
                    )
                  ])

  @proof_definition Schema.definition("descriptor_possession_proof", [
                      Schema.field("key_thumbprint",
                        required?: true,
                        types: [:string],
                        constraint: {:matches, ~r/\Asha-256:[A-Za-z0-9_-]{43}\z/}
                      ),
                      Schema.field("signature",
                        required?: true,
                        types: [:string],
                        constraint: {:string_bytes, 1, 6170}
                      )
                    ])

  @proof_field Schema.field("possession_proofs",
                 required?: true,
                 types: [:array],
                 cardinality: {1, 32},
                 nested: {:array, @proof_definition}
               )

  @hint_definition Schema.definition("attestation_hint", [
                     Schema.field("kind",
                       required?: true,
                       types: [:string],
                       constraint: {:string_bytes, 1, 64}
                     ),
                     Schema.field("uri",
                       required?: true,
                       types: [:string],
                       constraint: {:string_bytes, 1, 2_048}
                     )
                   ])

  @definition Schema.definition("party_descriptor", [
                Schema.field("protocol_revision",
                  required?: true,
                  types: [:integer],
                  constraint:
                    {:one_of,
                     [{:integer, 1}, {:integer, 2}, {:integer, 3}, {:integer, 8}, {:integer, 9}]}
                ),
                Schema.field("party_id",
                  types: [:string],
                  constraint: {:matches, ~r/\Asha-256:[A-Za-z0-9_-]{43}\z/}
                ),
                Schema.field("descriptor_number",
                  required?: true,
                  types: [:integer],
                  constraint: {:integer_range, 1, 9_007_199_254_740_991}
                ),
                Schema.field("prev_descriptor_digest",
                  types: [:string],
                  constraint: {:matches, ~r/\Asha-256:[A-Za-z0-9_-]{43}\z/}
                ),
                Schema.field("next_key_commitment",
                  types: [:string],
                  constraint: {:matches, ~r/\Asha-256:[A-Za-z0-9_-]{43}\z/}
                ),
                Schema.field("verification_keys",
                  required?: true,
                  types: [:array],
                  cardinality: {1, 32},
                  nested: {:array, @key_definition}
                ),
                Schema.field("attestation_hints",
                  required?: true,
                  types: [:array],
                  cardinality: {0, 16},
                  nested: {:array, @hint_definition}
                ),
                Schema.field("extensions", required?: true, types: [:object]),
                Schema.field("effective_from",
                  required?: true,
                  types: [:string],
                  constraint: {:string_bytes, 1, 64}
                )
              ])

  @legacy_definition %{
    @definition
    | fields: Enum.reject(@definition.fields, &(&1.name == "next_key_commitment"))
  }

  @key_set_definition Schema.definition("descriptor_keys", [
                        Enum.find(@definition.fields, &(&1.name == "verification_keys"))
                      ])

  @doc "Return the algorithm-and-public-key thumbprint of a verification key."
  @spec signer_thumbprint(term()) :: {:ok, binary()} | {:error, Error.t()}
  def signer_thumbprint(key) do
    with {:ok, value} <- Canonicalization.from_plain(key_declaration(key)),
         {:ok, value} <- Schema.validate(@key_definition, value),
         {:ok, [key]} <- verification_keys({:array, [value]}, 8) do
      {:ok, key_thumbprint(key)}
    end
  end

  @doc "Commit to the complete, distinct active key set under caller limits."
  @spec next_key_commitment(term(), Limits.t()) :: {:ok, binary()} | {:error, Error.t()}
  def next_key_commitment(keys, %Limits{} = limits) do
    cond do
      not Limits.valid?(limits) -> invalid_limits()
      not is_list(keys) -> {:error, Error.new(:invalid_type, ["verification_keys"])}
      true -> commit_key_declarations(keys, limits)
    end
  end

  def next_key_commitment(_keys, _limits),
    do: {:error, Error.new(:invalid_type, ["limits"])}

  defp commit_key_declarations(keys, limits) do
    with {:ok, declarations} <- key_declarations(keys, []),
         {:ok, bytes} <-
           Canonicalization.encode_plain(%{"verification_keys" => declarations}),
         {:ok, value} <- Json.decode(bytes, limits),
         {:ok, {:object, [{"verification_keys", values}]}} <-
           Schema.validate(@key_set_definition, value),
         {:ok, keys} <- verification_keys(values, 8),
         :ok <- unique_active_keys(keys),
         :ok <- unique_key_material(keys, 8) do
      {:ok, keys |> commitment_digest() |> Digest.to_tagged()}
    end
  end

  defp key_declarations([], acc), do: {:ok, Enum.reverse(acc)}

  defp key_declarations([key | rest], acc) when length(acc) < 32,
    do: key_declarations(rest, [key_declaration(key) | acc])

  defp key_declarations(_keys, _acc), do: descriptor_error()

  defp key_declaration(%VerificationKey{
         algorithm: algorithm,
         key_id: id,
         public_key: key,
         status: status
       })
       when is_binary(key) and status in [:active, :retired] do
    %{
      "algorithm" => algorithm,
      "key_id" => id,
      "public_key" => Base64Url.encode(key),
      "status" => Atom.to_string(status)
    }
  end

  defp key_declaration(value), do: value

  @doc "Decode descriptor claims and verify any required possession proofs."
  @spec decode(term(), Limits.t()) :: {:ok, t()} | {:error, Error.t()}
  def decode(compact, limits) do
    with {:ok, descriptor} <- decode_structure(compact, limits),
         :ok <- verify_possession(descriptor, Profile.full()) do
      {:ok, descriptor}
    end
  end

  @doc false
  @spec decode_structure(term(), Limits.t()) :: {:ok, t()} | {:error, Error.t()}
  def decode_structure(compact, %Limits{} = limits) do
    with {:ok, envelope} <- CompactJws.parse(compact, "cap+party", limits),
         revision = CompactJws.protocol_revision(envelope),
         {:ok, payload} <- Schema.validate(definition(revision), envelope.payload) do
      extract(payload, envelope)
    end
  end

  def decode_structure(_compact, _limits), do: {:error, Error.new(:invalid_type, ["limits"])}

  @doc false
  @spec definition(integer()) :: Schema.Definition.t()
  def definition(9) do
    scoped = definition(8)
    %{scoped | fields: scoped.fields ++ [@proof_field]}
  end

  def definition(8), do: %{@definition | fields: @definition.fields ++ [SigningScope.field()]}
  def definition(_legacy), do: @legacy_definition

  @doc "Return a signing request for each active key in prospective revision-9 claims."
  @spec possession_signing_inputs(term(), Limits.t()) ::
          {:ok, [SigningRequest.t()]} | {:error, Error.t()}
  def possession_signing_inputs(claims, limits) do
    with :ok <- Limits.check(limits),
         {:ok, value} <- Canonicalization.from_plain(claims),
         {:ok, bytes} <- Canonicalization.encode(value),
         {:ok, value} <- Json.decode(bytes, limits),
         {:ok, descriptor} <- unsigned_possession_claims(value),
         keys = possession_keys(descriptor),
         :ok <- possession_key_shapes(keys) do
      digest = content_digest(value)

      requests =
        Enum.map(keys, fn {thumbprint, key} ->
          %SigningRequest{
            purpose: :descriptor_possession,
            kind: :party_descriptor,
            protocol_revision: 9,
            kid: key.key_id,
            alg: key.algorithm,
            transcript: possession_transcript(digest, thumbprint, key.algorithm)
          }
        end)

      {:ok, requests}
    end
  end

  defp unsigned_possession_claims({:object, members} = value) do
    definition = definition(8)

    with {"protocol_revision", {:integer, 9}} <- List.keyfind(members, "protocol_revision", 0),
         {:ok, payload} <- Schema.validate(definition, value) do
      extract(payload, nil)
    else
      {:error, %Error{}} = error -> error
      _other -> descriptor_error()
    end
  end

  defp unsigned_possession_claims(_value), do: descriptor_error()

  defp possession_key_shapes(keys) do
    if Enum.all?(keys, fn {_thumbprint, key} ->
         Signature.valid_key?(key.public_key, key.algorithm)
       end),
       do: :ok,
       else: key_error()
  end

  @doc "Return the descriptor's domain-separated content digest."
  @spec digest(t()) :: binary()
  def digest(%__MODULE__{
        protocol_revision: 9,
        envelope: %CompactJws{payload: {:object, _} = payload}
      }),
      do: content_digest(payload)

  def digest(%__MODULE__{envelope: %CompactJws{payload_bytes: bytes}}),
    do: :party_descriptor_content |> Digest.hash(bytes) |> Digest.to_tagged()

  defp content_digest({:object, members}) do
    claims = {:object, List.keydelete(members, "possession_proofs", 0)}
    {:ok, bytes} = Canonicalization.encode(claims)
    :party_descriptor_content |> Digest.hash(bytes) |> Digest.to_tagged()
  end

  defp possession_transcript(digest, thumbprint, algorithm) do
    {:ok, bytes} =
      Canonicalization.encode_plain(%{
        "descriptor_digest" => digest,
        "algorithm" => algorithm,
        "key_thumbprint" => thumbprint
      })

    "charter-agreement-protocol/descriptor-possession" <> <<0>> <> bytes
  end

  defp possession_keys(descriptor) do
    descriptor.verification_keys
    |> Enum.filter(&(&1.status == :active))
    |> Enum.map(&{key_thumbprint(&1), &1})
    |> Enum.sort_by(&elem(&1, 0))
  end

  defp verify_possession(%{protocol_revision: 9} = descriptor, profile) do
    keys = possession_keys(descriptor)
    proofs = descriptor.possession_proofs

    if Enum.map(proofs, &elem(&1, 0)) == Enum.map(keys, &elem(&1, 0)) do
      verify_proofs(digest(descriptor), keys, proofs, profile)
    else
      possession_error()
    end
  end

  defp verify_proofs(digest, keys, proofs, profile) do
    Enum.reduce_while(Enum.zip(keys, proofs), :ok, fn
      {{thumbprint, key}, {_same_thumbprint, signature}}, :ok ->
        case verify_proof(digest, thumbprint, key, signature, profile) do
          :ok -> {:cont, :ok}
          error -> {:halt, error}
        end
    end)
  end

  defp verify_possession(_descriptor, _profile), do: :ok

  defp verify_proof(digest, thumbprint, key, signature, profile) do
    message = possession_transcript(digest, thumbprint, key.algorithm)

    if key.algorithm in profile.algorithms do
      case Signature.verify(message, signature, key.public_key, key.algorithm) do
        :ok -> :ok
        {:error, %Error{code: :algorithm_unsupported_on_substrate}} = error -> error
        {:error, %Error{}} -> possession_error()
      end
    else
      {:error, Error.new(:algorithm_outside_profile, ["party_descriptor", "possession_proofs"])}
    end
  end

  defp possession_error,
    do:
      {:error,
       Error.new(:descriptor_possession_invalid, ["party_descriptor", "possession_proofs"])}

  @doc "Verify one descriptor at genesis or against an already verified predecessor."
  @spec verify(term(), nil | DescriptorFacts.t(), Limits.t()) ::
          {:ok, DescriptorFacts.t()} | {:error, Error.t()}
  def verify(compact, predecessor, %Limits{} = limits),
    do: verify(compact, predecessor, limits, Profile.full())

  def verify(_compact, _predecessor, _limits),
    do: {:error, Error.new(:invalid_type, ["limits"])}

  @doc """
  Verify one descriptor under a caller-supplied capability profile. The
  profile applies to each descriptor in the supplied predecessor history and
  to this descriptor, each before its own signature is checked and before
  its `kid` is looked up.
  """
  @spec verify(term(), nil | DescriptorFacts.t(), Limits.t(), Profile.t() | keyword()) ::
          {:ok, DescriptorFacts.t()} | {:error, Error.t()}
  @spec verify(term(), nil | DescriptorFacts.t(), Limits.t(), Profile.t(), keyword()) ::
          {:ok, DescriptorFacts.t()} | {:error, Error.t()}
  def verify(compact, predecessor, limits, profile, options \\ [])

  def verify(compact, predecessor, limits, options, []) when is_list(options),
    do: verify(compact, predecessor, limits, Profile.full(), options)

  def verify(compact, predecessor, %Limits{} = limits, profile, options) do
    cond do
      not Limits.valid?(limits) ->
        invalid_limits()

      not Profile.valid?(profile) ->
        {:error, Error.new(:invalid_profile, ["profile"])}

      true ->
        with {:ok, checkpoint} <- DescriptorChain.checkpoint_option(options),
             {:ok, facts} <- do_verify(compact, predecessor, limits, profile),
             :ok <- check_lineage_checkpoint(facts, checkpoint, limits) do
          {:ok, facts}
        end
    end
  end

  def verify(_compact, _predecessor, _limits, _profile, _options),
    do: {:error, Error.new(:invalid_type, ["limits"])}

  defp check_lineage_checkpoint(_facts, nil, _limits), do: :ok

  defp check_lineage_checkpoint(facts, checkpoint, limits) do
    ancestry =
      Enum.map(facts.lineage, fn compact ->
        {:ok, descriptor} = decode_structure(compact, limits)
        digest(descriptor)
      end)

    DescriptorChain.check_checkpoint(ancestry, checkpoint)
  end

  @doc false
  @spec verify_chain_view([term()], Limits.t()) ::
          {:ok, [DescriptorFacts.t()]} | {:error, Error.t()}
  @spec verify_chain_view([term()], Limits.t(), Profile.t()) ::
          {:ok, [DescriptorFacts.t()]} | {:error, Error.t()}
  def verify_chain_view(compacts, %Limits{} = limits, profile \\ Profile.full())
      when is_list(compacts) do
    if Limits.valid?(limits) do
      case artifact_set_length(compacts) do
        :improper ->
          {:error, Error.new(:invalid_type, ["descriptor_chain"])}

        count when count > limits.max_artifact_set_items ->
          {:error, Error.new(:limit_exceeded, ["descriptor_chain", "items"])}

        _count ->
          do_verify_chain_view(compacts, limits, profile)
      end
    else
      invalid_limits()
    end
  end

  defp extract({:object, members}, envelope) do
    values = Map.new(members)
    {:string, effective_from_value} = values["effective_from"]
    {:integer, descriptor_number} = values["descriptor_number"]
    {:integer, protocol_revision} = values["protocol_revision"]

    with {:ok, party_id} <- optional_digest(values, "party_id"),
         {:ok, previous} <- optional_digest(values, "prev_descriptor_digest"),
         {:ok, promise} <- optional_digest(values, "next_key_commitment"),
         {:ok, keys} <- verification_keys(values["verification_keys"], protocol_revision),
         :ok <- unique_active_keys(keys),
         :ok <- unique_key_material(keys, protocol_revision),
         {:ok, scopes} <- decode_scopes(values["signing_scopes"], keys),
         {:ok, proofs} <- decode_proofs(values["possession_proofs"]),
         {:ok, hints} <- attestation_hints(values["attestation_hints"]),
         {:ok, extension_outcome} <-
           Extension.validate(values["extensions"], :party_descriptor),
         {:ok, effective_from} <- Timestamp.parse(effective_from_value),
         :ok <- genesis_shape(descriptor_number, party_id, previous) do
      {:ok,
       %__MODULE__{
         protocol_revision: protocol_revision,
         party_id: party_id,
         descriptor_number: descriptor_number,
         prev_descriptor_digest: previous,
         next_key_commitment: promise,
         signing_scopes: scopes,
         possession_proofs: proofs,
         verification_keys: keys,
         attestation_hints: hints,
         extensions: values["extensions"],
         extension_outcome: extension_outcome,
         effective_from: effective_from,
         envelope: envelope
       }}
    else
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  defp decode_proofs(nil), do: {:ok, nil}

  defp decode_proofs({:array, values}) do
    Enum.reduce_while(values, {:ok, []}, fn {:object, fields}, {:ok, proofs} ->
      fields = Map.new(fields)
      {:string, thumbprint} = Map.fetch!(fields, "key_thumbprint")
      {:string, encoded} = Map.fetch!(fields, "signature")

      case Base64Url.decode(encoded) do
        {:ok, signature} -> {:cont, {:ok, [{thumbprint, signature} | proofs]}}
        _error -> {:halt, possession_error()}
      end
    end)
    |> reverse_keys()
  end

  defp verification_keys({:array, values}, protocol_revision) do
    Enum.reduce_while(values, {:ok, []}, fn {:object, members}, {:ok, keys} ->
      value = Map.new(members)

      with {:string, key_id} <- value["key_id"],
           {:string, algorithm} <- value["algorithm"],
           {:string, encoded} <- value["public_key"],
           {:ok, public_key} <- decode_verification_key(encoded, algorithm),
           :ok <- key_revision_gate(algorithm, protocol_revision),
           {:ok, status} <- key_status(value["status"]) do
        key = %VerificationKey{
          key_id: key_id,
          algorithm: algorithm,
          public_key: public_key,
          status: status
        }

        {:cont, {:ok, [key | keys]}}
      else
        _failure -> {:halt, descriptor_error()}
      end
    end)
    |> reverse_keys()
  end

  defp decode_verification_key(encoded, algorithm) do
    length = Algorithm.key_length(algorithm)

    with true <- is_integer(length),
         {:ok, public_key} <- Base64Url.decode(encoded),
         true <- byte_size(public_key) == length do
      {:ok, public_key}
    else
      _failure -> {:error, :key_invalid}
    end
  end

  # The key-grammar gate mirrors the alg-name binding rule one layer down: an
  # ML-DSA key inside a revision-1 or revision-2 descriptor rejects, because no
  # honest producer could have minted it (docs/adr/0004-ml-dsa-admission.md).
  defp key_revision_gate(algorithm, 9) do
    case Algorithm.key_row_for(algorithm) do
      %{issuance: :emit} -> :ok
      _other -> {:error, :key_invalid}
    end
  end

  defp key_revision_gate("Ed25519", _protocol_revision), do: :ok

  defp key_revision_gate(_ml_dsa, protocol_revision) when protocol_revision >= 3, do: :ok

  defp key_revision_gate(_ml_dsa, _protocol_revision), do: {:error, :key_invalid}

  defp reverse_keys({:ok, keys}), do: {:ok, Enum.reverse(keys)}
  defp reverse_keys({:error, %Error{}} = error), do: error

  defp key_status({:string, "active"}), do: {:ok, :active}
  defp key_status({:string, "retired"}), do: {:ok, :retired}

  defp unique_active_keys(keys) do
    key_ids = Enum.map(keys, & &1.key_id)

    if key_ids == Enum.uniq(key_ids) and Enum.any?(keys, &(&1.status == :active)),
      do: :ok,
      else: descriptor_error()
  end

  defp unique_key_material(keys, revision) when revision in [8, 9] do
    thumbprints = active_thumbprints(keys)
    if thumbprints == Enum.uniq(thumbprints), do: :ok, else: descriptor_error()
  end

  defp unique_key_material(_keys, _legacy), do: :ok

  defp active_thumbprints(keys) do
    for %VerificationKey{status: :active} = key <- keys, do: key_thumbprint(key)
  end

  defp decode_scopes(nil, _keys), do: {:ok, nil}

  defp decode_scopes(scopes, keys), do: SigningScope.decode(scopes, active_thumbprints(keys))

  defp key_thumbprint(key) do
    {:ok, bytes} =
      Canonicalization.encode_plain(%{
        "algorithm" => key.algorithm,
        "public_key" => Base64Url.encode(key.public_key)
      })

    :signer_key |> Digest.hash(bytes) |> Digest.to_tagged()
  end

  defp commitment_digest(keys) do
    {:ok, bytes} = keys |> active_thumbprints() |> Enum.sort() |> Canonicalization.encode_plain()
    Digest.hash(:descriptor_next_keys, bytes)
  end

  defp open_commitment(_descriptor, nil), do: :ok

  defp open_commitment(descriptor, promise) do
    with revision when revision in [8, 9] <- descriptor.protocol_revision,
         {:ok, expected} <- Digest.from_tagged(promise),
         true <- Digest.equal?(expected, commitment_digest(descriptor.verification_keys)) do
      :ok
    else
      _failure ->
        {:error,
         Error.new(:descriptor_commitment_mismatch, ["party_descriptor", "verification_keys"])}
    end
  end

  defp attestation_hints({:array, values}) do
    {:ok,
     Enum.map(values, fn {:object, members} ->
       value = Map.new(members)
       {:string, kind} = value["kind"]
       {:string, uri} = value["uri"]
       %AttestationHint{kind: kind, uri: uri}
     end)}
  end

  defp do_verify(compact, predecessor, limits, profile) do
    with {:ok, prepared} <- prepare(compact, predecessor, limits, profile) do
      verify_prepared(prepared, profile)
    end
  end

  @doc false
  @spec prepare(term(), nil | DescriptorFacts.t(), Limits.t(), Profile.t()) ::
          {:ok, map()} | {:error, Error.t()}
  def prepare(compact, predecessor, limits, profile) do
    with {:ok, verified_predecessor} <- verify_predecessor(predecessor, limits, profile),
         {:ok, descriptor} <- decode_structure(compact, limits),
         {:ok, prepared} <- prepare_decoded(descriptor, compact, verified_predecessor, profile) do
      {:ok, Map.put(prepared, :verify_with, verified_predecessor)}
    end
  end

  defp prepare_decoded(descriptor, compact, predecessor, profile) do
    with {:ok, party_id, keys, lineage} <-
           verification_context(descriptor, predecessor, compact, profile),
         :ok <- verify_possession(descriptor, profile) do
      scope_status = predecessor_scope(predecessor, descriptor.envelope.kid)

      {:ok,
       %{
         artifact: descriptor,
         party_id: party_id,
         keys: keys,
         lineage: lineage,
         scope_status: scope_status
       }}
    end
  end

  defp verify_prepared(
         %{
           artifact: descriptor,
           party_id: party_id,
           keys: [key],
           lineage: lineage,
           scope_status: scope_status
         },
         profile
       ) do
    with :ok <-
           CompactJws.verify_signature(
             descriptor.envelope,
             key.public_key,
             key.algorithm,
             profile
           ),
         :ok <- successor_scope(scope_status) do
      {:ok, facts(descriptor, party_id, lineage)}
    end
  end

  defp verify_prepared(%{keys: []}, _profile), do: key_error()

  defp predecessor_scope(nil, _kid), do: :not_required
  defp predecessor_scope(%{descriptor: %{signing_scopes: nil}}, _kid), do: :not_required

  defp predecessor_scope(%{descriptor: descriptor}, kid) do
    SigningScope.for_key(descriptor, kid, nil, "descriptor").scope_status
  end

  defp successor_scope(:outside), do: chain_error()
  defp successor_scope(_scope), do: :ok

  defp do_verify_chain_view(compacts, limits, profile) do
    with {:ok, decoded} <- decode_chain_entries(compacts, limits),
         :ok <- unique_chain_digests(decoded),
         {:ok, genesis} <- one_chain_genesis(decoded),
         {:ok, genesis_facts} <-
           verify_decoded(genesis.descriptor, genesis.compact, nil, profile),
         children = Enum.group_by(decoded, & &1.descriptor.prev_descriptor_digest),
         {:ok, verified} <- verify_descendants([genesis_facts], children, %{}, profile),
         true <- map_size(verified) == length(decoded) do
      {:ok, Map.values(verified)}
    else
      {:error, %Error{} = error} -> {:error, error}
      false -> chain_error()
    end
  end

  @doc false
  @spec verify_publication_history([binary()], Limits.t(), Profile.t()) ::
          {:ok, [DescriptorFacts.t()]} | {:error, Error.t()}
  def verify_publication_history(compacts, limits, profile) do
    with {:ok, reversed} <- decode_chain_entries(compacts, limits),
         entries = Enum.reverse(reversed),
         true <- publication_history_shape?(entries) do
      entries
      |> Enum.reduce_while({:ok, %{}, []}, &verify_publication_entry(&1, &2, profile))
      |> publication_history_result()
    else
      false -> {:error, Error.new(:descriptor_publication_invalid, ["descriptor_publication"])}
      error -> error
    end
  end

  defp verify_publication_entry(entry, {:ok, index, verified}, profile) do
    previous = Map.get(index, entry.descriptor.prev_descriptor_digest)

    case verify_decoded(entry.descriptor, entry.compact, previous, profile) do
      {:ok, facts} ->
        {:cont, {:ok, Map.put(index, entry.digest, facts), [facts | verified]}}

      error ->
        {:halt, error}
    end
  end

  defp publication_history_shape?([]), do: false

  defp publication_history_shape?([root | rest] = entries) do
    by_digest = Map.new(entries, &{&1.digest, &1.descriptor})

    root.descriptor.descriptor_number == 1 and
      map_size(by_digest) == length(entries) and
      entries == Enum.sort_by(entries, &{&1.descriptor.descriptor_number, &1.digest}) and
      Enum.all?(rest, fn %{descriptor: descriptor} ->
        case Map.fetch(by_digest, descriptor.prev_descriptor_digest) do
          {:ok, previous} ->
            descriptor.descriptor_number == previous.descriptor_number + 1 and
              descriptor.party_id == root.digest

          :error ->
            false
        end
      end)
  end

  defp publication_history_result({:ok, _index, verified}), do: {:ok, Enum.reverse(verified)}
  defp publication_history_result(error), do: error

  defp decode_chain_entries(compacts, limits) do
    Enum.reduce_while(compacts, {:ok, []}, fn compact, {:ok, entries} ->
      case decode_structure(compact, limits) do
        {:ok, descriptor} ->
          entry = %{compact: compact, descriptor: descriptor, digest: digest(descriptor)}
          {:cont, {:ok, [entry | entries]}}

        _error ->
          {:halt, chain_error()}
      end
    end)
  end

  defp unique_chain_digests(entries) do
    digests = Enum.map(entries, & &1.digest)
    if digests == Enum.uniq(digests), do: :ok, else: chain_error()
  end

  defp one_chain_genesis(entries) do
    case Enum.filter(entries, &(&1.descriptor.descriptor_number == 1)) do
      [genesis] -> {:ok, genesis}
      _other -> chain_error()
    end
  end

  defp verify_descendants([], _children, verified, _profile), do: {:ok, verified}

  defp verify_descendants([predecessor | queue], children, verified, profile) do
    entries = Map.get(children, predecessor.descriptor_digest, [])

    with {:ok, additions} <- verify_children(entries, predecessor, profile) do
      verified =
        Enum.reduce([predecessor | additions], verified, fn facts, acc ->
          Map.put(acc, facts.descriptor_digest, facts)
        end)

      verify_descendants(additions ++ queue, children, verified, profile)
    end
  end

  # Order-independent per sibling group: every child is evaluated, then one
  # deterministic outcome is chosen — any structural failure is the chain
  # error; otherwise the highest-priority honest code among the group's
  # honest failures fires, regardless of input order.
  defp verify_children(children, predecessor, profile) do
    {additions, failures} =
      Enum.reduce(children, {[], []}, fn entry, {ok, failed} ->
        case verify_decoded(entry.descriptor, entry.compact, predecessor, profile) do
          {:ok, facts} -> {[facts | ok], failed}
          {:error, %Error{} = error} -> {ok, [error | failed]}
        end
      end)

    cond do
      failures == [] ->
        {:ok, additions}

      Enum.all?(failures, &(&1.code == :descriptor_revision_downgrade)) ->
        {:error, hd(failures)}

      Enum.all?(failures, &(&1.code == :descriptor_possession_invalid)) ->
        {:error, hd(failures)}

      Enum.any?(failures, &(not honest_failure?(&1))) ->
        chain_error()

      true ->
        failures
        |> priority_honest_code()
        |> honest_outcome(failures)
    end
  end

  defp honest_failure?(%Error{code: code})
       when code in [
              :algorithm_outside_profile,
              :revision_outside_profile,
              :algorithm_unsupported_on_substrate
            ],
       do: true

  defp honest_failure?(_other), do: false

  # Fixed priority: algorithm policy, then revision policy, then substrate.
  @doc false
  @spec priority_honest_code([Error.t()]) ::
          :algorithm_outside_profile
          | :revision_outside_profile
          | :algorithm_unsupported_on_substrate
  def priority_honest_code(failures) do
    codes = Enum.map(failures, & &1.code)

    cond do
      :algorithm_outside_profile in codes -> :algorithm_outside_profile
      :revision_outside_profile in codes -> :revision_outside_profile
      true -> :algorithm_unsupported_on_substrate
    end
  end

  @doc false
  @spec honest_outcome(
          :algorithm_outside_profile
          | :revision_outside_profile
          | :algorithm_unsupported_on_substrate,
          [Error.t()]
        ) ::
          {:error, Error.t()}
  def honest_outcome(:algorithm_unsupported_on_substrate, failures) do
    # The substrate diagnostic keeps its algorithm-bearing subject verbatim —
    # an operator must see WHICH algorithm the substrate cannot verify.
    failure = Enum.find(failures, &(&1.code == :algorithm_unsupported_on_substrate))

    if failure, do: {:error, failure}, else: honest_halt(:algorithm_unsupported_on_substrate)
  end

  def honest_outcome(code, _failures), do: honest_halt(code)

  # Deterministic regardless of input order: a sibling set mixing an
  # out-of-profile child with a corrupted one reports the same honest code
  # every time (this function verifies in any order).
  @doc false
  @spec honest_halt(
          :algorithm_outside_profile
          | :revision_outside_profile
          | :algorithm_unsupported_on_substrate
        ) ::
          {:error, Error.t()}
  def honest_halt(:algorithm_outside_profile),
    do: {:error, Error.new(:algorithm_outside_profile, ["compact_jws", "alg"])}

  def honest_halt(:revision_outside_profile),
    do: {:error, Error.new(:revision_outside_profile, ["compact_jws", "protocol_revision"])}

  def honest_halt(:algorithm_unsupported_on_substrate),
    do: {:error, Error.new(:algorithm_unsupported_on_substrate, ["signature"])}

  defp optional_digest(values, name) do
    case Map.fetch(values, name) do
      :error ->
        {:ok, nil}

      {:ok, {:string, tagged}} ->
        case Digest.from_tagged(tagged) do
          {:ok, _digest} -> {:ok, tagged}
          _error -> descriptor_error()
        end
    end
  end

  defp genesis_shape(1, nil, nil), do: :ok

  defp genesis_shape(number, party_id, previous)
       when number > 1 and is_binary(party_id) and is_binary(previous),
       do: :ok

  defp genesis_shape(_number, _party_id, _previous), do: descriptor_error()

  defp verify_predecessor(nil, _limits, _profile), do: {:ok, nil}

  defp verify_predecessor(%DescriptorFacts{lineage: lineage} = supplied, limits, profile)
       when is_list(lineage) and lineage != [] do
    with {:ok, verified} <-
           reverse_lineage(lineage, limits, profile),
         :ok <- Retained.check(supplied, verified),
         true <- verified.descriptor_digest == supplied.descriptor_digest do
      {:ok, verified}
    else
      # A profile rejection or a runtime that cannot check a predecessor's
      # signature is reported as itself, as a chain view reports it; any
      # other predecessor failure is a broken chain.
      {:error, %Error{code: code} = error}
      when code in [
             :algorithm_outside_profile,
             :revision_outside_profile,
             :algorithm_unsupported_on_substrate,
             :invalid_type
           ] ->
        {:error, error}

      _failure ->
        chain_error()
    end
  end

  defp verify_predecessor(_predecessor, _limits, _profile), do: invalid_type()

  defp reverse_lineage(lineage, limits, profile) do
    if Retained.binaries?(lineage),
      do: lineage |> Enum.reverse() |> verify_lineage(limits, profile),
      else: invalid_type()
  end

  defp verify_lineage([genesis | rest], limits, profile) do
    with {:ok, first} <- verify_one(genesis, nil, limits, profile) do
      Enum.reduce_while(rest, {:ok, first}, &verify_lineage_member(&1, &2, limits, profile))
    end
  end

  defp verify_lineage_member(compact, {:ok, predecessor}, limits, profile) do
    case verify_one(compact, predecessor, limits, profile) do
      {:ok, next} -> {:cont, {:ok, next}}
      error -> {:halt, error}
    end
  end

  defp verify_one(compact, predecessor, limits, profile) do
    with {:ok, descriptor} <- decode_structure(compact, limits) do
      verify_decoded(descriptor, compact, predecessor, profile)
    end
  end

  defp verify_decoded(descriptor, compact, predecessor, profile) do
    with {:ok, prepared} <- prepare_decoded(descriptor, compact, predecessor, profile) do
      verify_prepared(prepared, profile)
    end
  end

  defp artifact_set_length(value), do: artifact_set_length(value, 0)
  defp artifact_set_length([], count), do: count
  defp artifact_set_length([_item | rest], count), do: artifact_set_length(rest, count + 1)
  defp artifact_set_length(_improper, _count), do: :improper

  # The envelope is admitted against the profile before its kid is looked up,
  # so an out-of-profile descriptor reports the profile code even when its kid
  # names no key.
  defp verification_context(%__MODULE__{descriptor_number: 1} = descriptor, nil, compact, profile) do
    with :ok <- CompactJws.admit(descriptor.envelope, profile) do
      {:ok, digest(descriptor),
       active_keys(descriptor.verification_keys, descriptor.envelope.kid), [compact]}
    end
  end

  defp verification_context(%__MODULE__{descriptor_number: 1}, _predecessor, _compact, _profile),
    do: chain_error()

  defp verification_context(
         %__MODULE__{} = descriptor,
         %DescriptorFacts{} = predecessor,
         compact,
         profile
       ) do
    expected_number = predecessor.descriptor_number + 1

    if descriptor.descriptor_number == expected_number and
         descriptor.prev_descriptor_digest == predecessor.descriptor_digest and
         descriptor.party_id == predecessor.party_id do
      with :ok <- successor_revision(descriptor, predecessor),
           :ok <- CompactJws.admit(descriptor.envelope, profile),
           :ok <- open_commitment(descriptor, predecessor.descriptor.next_key_commitment) do
        {:ok, predecessor.party_id,
         active_keys(predecessor.descriptor.verification_keys, descriptor.envelope.kid),
         [compact | predecessor.lineage]}
      end
    else
      chain_error()
    end
  end

  defp verification_context(_descriptor, _predecessor, _compact, _profile), do: chain_error()

  defp successor_revision(%{protocol_revision: revision}, %{protocol_revision: 9})
       when revision < 9,
       do:
         {:error,
          Error.new(:descriptor_revision_downgrade, ["party_descriptor", "protocol_revision"])}

  defp successor_revision(_descriptor, _predecessor), do: :ok

  defp active_keys(keys, kid) do
    Enum.filter(keys, &(&1.key_id == kid and &1.status == :active))
  end

  defp facts(descriptor, party_id, lineage) do
    {:ok, facts} =
      Facts.build(DescriptorFacts, %{
        descriptor: descriptor,
        descriptor_digest: digest(descriptor),
        envelope_digest: CompactJws.envelope_digest(descriptor.envelope),
        protocol_revision: descriptor.protocol_revision,
        alg: descriptor.envelope.alg,
        party_id: party_id,
        descriptor_number: descriptor.descriptor_number,
        prev_descriptor_digest: descriptor.prev_descriptor_digest,
        signing_key_id: descriptor.envelope.kid,
        descriptor_position: :head,
        optional_extensions_retained: descriptor.extension_outcome.optional_retained,
        lineage: lineage
      })

    facts
  end

  defp descriptor_error,
    do: {:error, Error.new(:descriptor_invalid, ["party_descriptor"])}

  defp key_error,
    do: {:error, Error.new(:descriptor_key_invalid, ["party_descriptor", "verification_keys"])}

  defp invalid_type, do: {:error, Error.new(:invalid_type, ["context"])}

  defp chain_error,
    do: {:error, Error.new(:descriptor_chain_invalid, ["party_descriptor", "chain"])}

  defp invalid_limits, do: {:error, Error.new(:invalid_limits, ["limits"])}
end
