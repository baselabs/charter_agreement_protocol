defmodule CharterAgreementProtocol.TerminationNotice do
  @moduledoc """
  Closed termination-notice codec and evidence verifier.

  CAP never authorizes.

  Verification proves one pinned charter party signed a listed termination
  reason and pure effective-time coordinate. It does not read a clock or apply
  legal, receipt, delivery, or governance-effect policy.
  """

  alias CharterAgreementProtocol.{
    Capability.Profile,
    CharterRevision,
    CompactJws,
    DescriptorChain,
    DescriptorFacts,
    Digest,
    Error,
    Facts,
    Internal.Retained,
    Internal.SigningScope,
    Limits,
    PartyDescriptor,
    Schema,
    TerminationFacts,
    Timestamp
  }

  @enforce_keys [
    :protocol_revision,
    :charter_id,
    :governing_revision_digest,
    :party_descriptor_digest,
    :party_role,
    :reason_code,
    :effective_at,
    :issued_at,
    :envelope
  ]
  defstruct [
    :protocol_revision,
    :charter_id,
    :governing_revision_digest,
    :party_descriptor_digest,
    :party_role,
    :reason_code,
    :effective_at,
    :issued_at,
    :detail_digest,
    :envelope
  ]

  @type t :: %__MODULE__{
          protocol_revision: 1 | 2 | 3 | 8,
          charter_id: binary(),
          governing_revision_digest: binary(),
          party_descriptor_digest: binary(),
          party_role: binary(),
          reason_code: binary(),
          effective_at: Timestamp.t(),
          issued_at: Timestamp.t(),
          detail_digest: nil | binary(),
          envelope: CompactJws.t()
        }

  @tagged_digest ~r/\Asha-256:[A-Za-z0-9_-]{43}\z/

  @definition Schema.definition("termination", [
                Schema.field("protocol_revision",
                  required?: true,
                  types: [:integer],
                  constraint: {:integer_range, 1, 3}
                ),
                Schema.field("charter_id",
                  required?: true,
                  types: [:string],
                  constraint: {:matches, @tagged_digest}
                ),
                Schema.field("governing_revision_digest",
                  required?: true,
                  types: [:string],
                  constraint: {:matches, @tagged_digest}
                ),
                Schema.field("party_descriptor_digest",
                  required?: true,
                  types: [:string],
                  constraint: {:matches, @tagged_digest}
                ),
                Schema.field("party_role",
                  required?: true,
                  types: [:string],
                  constraint: {:string_bytes, 1, 128}
                ),
                Schema.field("reason_code",
                  required?: true,
                  types: [:string],
                  constraint: {:string_bytes, 1, 128}
                ),
                Schema.field("effective_at",
                  required?: true,
                  types: [:string],
                  constraint: {:string_bytes, 1, 64}
                ),
                Schema.field("issued_at",
                  required?: true,
                  types: [:string],
                  constraint: {:string_bytes, 1, 64}
                ),
                Schema.field("detail_digest",
                  types: [:string],
                  constraint: {:matches, @tagged_digest}
                )
              ])

  @revision_eight_definition %{
    @definition
    | fields:
        Enum.map(@definition.fields, fn
          %{name: "protocol_revision"} = field -> %{field | constraint: {:integer_range, 8, 8}}
          field -> field
        end)
  }

  @doc "Verify one attached termination notice against exact caller-supplied artifacts."
  @spec verify(term(), CharterRevision.t(), DescriptorChain.t(), Limits.t()) ::
          {:ok, TerminationFacts.t()} | {:error, Error.t()}
  @spec verify(term(), CharterRevision.t(), DescriptorChain.t(), Limits.t(), Profile.t()) ::
          {:ok, TerminationFacts.t()} | {:error, Error.t()}
  @spec verify(
          term(),
          CharterRevision.t(),
          DescriptorChain.t(),
          Limits.t(),
          Profile.t(),
          keyword()
        ) ::
          {:ok, TerminationFacts.t()} | {:error, Error.t()}
  def verify(compact, revision, chain, limits, profile \\ Profile.full(), options \\ [])

  def verify(compact, revision, chain, limits, options, []) when is_list(options),
    do: verify(compact, revision, chain, limits, Profile.full(), options)

  def verify(
        compact,
        %CharterRevision{} = supplied_revision,
        %DescriptorChain{} = supplied_chain,
        %Limits{} = limits,
        profile,
        options
      ) do
    cond do
      not Limits.valid?(limits) ->
        invalid_limits()

      not Profile.valid?(profile) ->
        {:error, Error.new(:invalid_profile, ["profile"])}

      true ->
        with {:ok, observed_at} <- Timestamp.observation(options),
             {:ok, facts} <-
               do_verify(compact, supplied_revision, supplied_chain, limits, profile) do
          ordering = Timestamp.issuer_time_ordering(facts.effective_at, observed_at)
          {:ok, %{facts | issuer_time_ordering: ordering}}
        end
    end
  end

  def verify(_compact, _revision, _chain, %Limits{} = limits, profile, _options) do
    cond do
      not Limits.valid?(limits) -> invalid_limits()
      not Profile.valid?(profile) -> {:error, Error.new(:invalid_profile, ["profile"])}
      true -> invalid_type()
    end
  end

  def verify(_compact, _revision, _chain, _limits, _profile, _options), do: invalid_type()

  @doc false
  @spec verify_verified(term(), CharterRevision.t(), DescriptorChain.t(), Limits.t()) ::
          {:ok, TerminationFacts.t()} | {:error, Error.t()}
  @spec verify_verified(term(), CharterRevision.t(), DescriptorChain.t(), Limits.t(), Profile.t()) ::
          {:ok, TerminationFacts.t()} | {:error, Error.t()}
  def verify_verified(compact, revision, chain, limits, profile \\ Profile.full())

  def verify_verified(
        compact,
        %CharterRevision{} = verified_revision,
        %DescriptorChain{} = verified_chain,
        %Limits{} = limits,
        profile
      ) do
    cond do
      not Limits.valid?(limits) ->
        invalid_limits()

      not Profile.valid?(profile) ->
        {:error, Error.new(:invalid_profile, ["profile"])}

      not Retained.verified_context?(verified_revision, verified_chain) ->
        invalid_type()

      true ->
        with {:ok, prepared} <-
               prepare_verified(compact, verified_revision, verified_chain, limits, profile) do
          verify_prepared(prepared, profile)
        end
    end
  end

  def verify_verified(_compact, _revision, _chain, %Limits{} = limits, profile) do
    cond do
      not Limits.valid?(limits) -> invalid_limits()
      not Profile.valid?(profile) -> {:error, Error.new(:invalid_profile, ["profile"])}
      true -> invalid_type()
    end
  end

  def verify_verified(_compact, _revision, _chain, _limits, _profile), do: invalid_type()

  @doc false
  @spec decode_for_signing(term(), Limits.t()) :: {:ok, t()} | {:error, Error.t()}
  def decode_for_signing(compact, %Limits{} = limits) when is_binary(compact) do
    if Limits.valid?(limits), do: decode(compact, limits), else: invalid_limits()
  end

  def decode_for_signing(_compact, %Limits{} = limits) do
    if Limits.valid?(limits), do: invalid_type(), else: invalid_limits()
  end

  def decode_for_signing(_compact, _limits), do: invalid_type()

  @doc "Return a termination notice's domain-separated content digest."
  @spec digest(t()) :: binary()
  def digest(%__MODULE__{envelope: %CompactJws{payload_bytes: bytes}}),
    do: :termination_content |> Digest.hash(bytes) |> Digest.to_tagged()

  defp do_verify(compact, supplied_revision, supplied_chain, limits, profile) do
    with {:ok, prepared} <- prepare(compact, supplied_revision, supplied_chain, limits, profile) do
      verify_prepared(prepared, profile)
    end
  end

  @doc false
  @spec prepare(term(), CharterRevision.t(), DescriptorChain.t(), Limits.t(), Profile.t()) ::
          {:ok, map()} | {:error, Error.t()}
  def prepare(compact, supplied_revision, supplied_chain, limits, profile) do
    with {:ok, revision} <- reverify_revision(supplied_revision, limits, profile),
         {:ok, chain} <- reverify_chain(supplied_chain, limits, profile),
         {:ok, prepared} <- prepare_verified(compact, revision, chain, limits, profile) do
      {:ok, Map.put(prepared, :verify_with, {revision, chain})}
    end
  end

  defp prepare_verified(compact, revision, chain, limits, profile) do
    with {:ok, termination} <- decode(compact, limits),
         :ok <- claims_match(termination, revision),
         {:ok, descriptor} <- pinned_descriptor(termination, revision, chain),
         :ok <- CompactJws.admit(termination.envelope, profile) do
      {:ok,
       %{
         artifact: termination,
         descriptor: descriptor,
         keys: active_keys(descriptor, termination.envelope.kid)
       }}
    end
  end

  defp verify_prepared(%{artifact: artifact, descriptor: descriptor, keys: [key]}, profile) do
    with :ok <-
           CompactJws.verify_signature(artifact.envelope, key.public_key, key.algorithm, profile) do
      {:ok, facts(artifact, descriptor, key)}
    end
  end

  defp verify_prepared(%{keys: []}, _profile), do: termination_error()

  defp decode(compact, limits) do
    with {:ok, envelope} <- CompactJws.parse(compact, "cap+termination", limits),
         {:ok, payload} <-
           Schema.validate(
             definition(CompactJws.protocol_revision(envelope)),
             envelope.payload
           ) do
      extract(payload, envelope)
    end
  end

  defp definition(8), do: @revision_eight_definition
  defp definition(_revision), do: @definition

  defp extract({:object, members}, envelope) do
    values = Map.new(members)
    {:string, party_role} = values["party_role"]
    {:integer, protocol_revision} = values["protocol_revision"]
    {:string, reason_code} = values["reason_code"]
    {:string, effective_at_value} = values["effective_at"]
    {:string, issued_at_value} = values["issued_at"]

    with {:ok, charter_id} <- required_digest(values, "charter_id"),
         {:ok, revision_digest} <- required_digest(values, "governing_revision_digest"),
         {:ok, party_digest} <- required_digest(values, "party_descriptor_digest"),
         {:ok, detail_digest} <- optional_digest(values, "detail_digest"),
         {:ok, effective_at} <- Timestamp.parse(effective_at_value),
         {:ok, issued_at} <- Timestamp.parse(issued_at_value),
         :ok <- issued_before_effective(issued_at, effective_at) do
      {:ok,
       %__MODULE__{
         protocol_revision: protocol_revision,
         charter_id: charter_id,
         governing_revision_digest: revision_digest,
         party_descriptor_digest: party_digest,
         party_role: party_role,
         reason_code: reason_code,
         effective_at: effective_at,
         issued_at: issued_at,
         detail_digest: detail_digest,
         envelope: envelope
       }}
    else
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  defp required_digest(values, name) do
    {:string, tagged} = Map.fetch!(values, name)
    valid_digest(tagged)
  end

  defp optional_digest(values, name) do
    case Map.fetch(values, name) do
      :error -> {:ok, nil}
      {:ok, {:string, tagged}} -> valid_digest(tagged)
    end
  end

  defp valid_digest(tagged) do
    case Digest.from_tagged(tagged) do
      {:ok, _digest} -> {:ok, tagged}
      _error -> termination_error()
    end
  end

  defp issued_before_effective(issued_at, effective_at) do
    if Timestamp.compare(issued_at, effective_at) in [:lt, :eq],
      do: :ok,
      else: termination_error()
  end

  defp reverify_revision(%CharterRevision{canonical_bytes: bytes} = supplied, limits, profile) do
    with {:ok, revision} <- CharterRevision.decode(bytes, limits),
         :ok <- CharterRevision.admit(revision, profile) do
      if Retained.compatible?(supplied, revision), do: {:ok, revision}, else: invalid_type()
    end
  end

  defp reverify_revision(_supplied, _limits, _profile), do: invalid_type()

  defp reverify_chain(%DescriptorChain{descriptors: descriptors} = supplied, limits, profile) do
    with {:ok, compacts} <- retained_compacts(descriptors),
         true <- compacts != [],
         {:ok, chain} <- DescriptorChain.verify(Enum.uniq(compacts), limits, profile),
         true <- Retained.compatible?(supplied, chain) do
      {:ok, chain}
    else
      {:error, %Error{} = error} -> {:error, error}
      _failure -> invalid_type()
    end
  end

  defp reverify_chain(_supplied, _limits, _profile), do: invalid_type()

  defp retained_compacts(descriptors) when is_list(descriptors) do
    if Retained.list?(descriptors), do: collect_compacts(descriptors), else: invalid_type()
  end

  defp retained_compacts(_descriptors), do: invalid_type()

  defp collect_compacts(descriptors) do
    Enum.reduce_while(descriptors, {:ok, []}, fn
      %DescriptorFacts{lineage: lineage}, {:ok, compacts}
      when is_list(lineage) and lineage != [] ->
        if Retained.binaries?(lineage),
          do: {:cont, {:ok, lineage ++ compacts}},
          else: {:halt, invalid_type()}

      _facts, _acc ->
        {:halt, invalid_type()}
    end)
  end

  defp claims_match(termination, revision) do
    revision_digest = CharterRevision.digest(revision)
    charter_id = revision.charter_id || revision_digest
    quorum_termination? = termination.protocol_revision == 8
    quorum_revision? = revision.protocol_revision == 8

    if quorum_termination? == quorum_revision? and
         termination.charter_id == charter_id and
         termination.governing_revision_digest == revision_digest and
         termination.reason_code in revision.termination_rules.reason_codes do
      :ok
    else
      claims_error()
    end
  end

  defp pinned_descriptor(termination, revision, chain) do
    party_matches? =
      Enum.any?(revision.parties, fn party ->
        party.role == termination.party_role and
          party.party_descriptor_digest == termination.party_descriptor_digest
      end)

    descriptor =
      Enum.find(chain.descriptors, &(&1.descriptor_digest == termination.party_descriptor_digest))

    if party_matches? and match?(%DescriptorFacts{}, descriptor),
      do: {:ok, descriptor},
      else: claims_error()
  end

  defp active_keys(%DescriptorFacts{descriptor: %PartyDescriptor{} = descriptor}, kid) do
    Enum.filter(descriptor.verification_keys, &(&1.key_id == kid and &1.status == :active))
  end

  defp facts(termination, descriptor, key) do
    scope = SigningScope.facts(descriptor.descriptor, key, termination.party_role, "termination")

    {:ok, facts} =
      Facts.build(TerminationFacts, %{
        termination: termination,
        termination_digest: digest(termination),
        envelope_digest: CompactJws.envelope_digest(termination.envelope),
        protocol_revision: termination.protocol_revision,
        alg: termination.envelope.alg,
        charter_id: termination.charter_id,
        governing_revision_digest: termination.governing_revision_digest,
        party_descriptor_digest: termination.party_descriptor_digest,
        party_role: termination.party_role,
        reason_code: termination.reason_code,
        effective_at: termination.effective_at,
        issued_at: termination.issued_at,
        detail_digest: termination.detail_digest,
        signing_key_id: termination.envelope.kid,
        descriptor_position: descriptor.descriptor_position,
        scope_status: scope.scope_status,
        signer_thumbprint: scope.signer_thumbprint
      })

    facts
  end

  defp termination_error, do: {:error, Error.new(:termination_invalid, ["termination"])}

  defp claims_error,
    do: {:error, Error.new(:termination_claims_mismatch, ["termination", "claims"])}

  defp invalid_limits, do: {:error, Error.new(:invalid_limits, ["limits"])}
  defp invalid_type, do: {:error, Error.new(:invalid_type, ["termination"])}
end
