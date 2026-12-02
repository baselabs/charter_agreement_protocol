defmodule CharterAgreementProtocol.Chain do
  @moduledoc """
  Pure set-level charter verification and view-relative governing computation.

  CAP never authorizes.

  Set verification re-verifies every artifact and reports signed conflicts as
  facts. Governing computation uses only verified facts plus a caller-supplied
  UTC instant; it never reads a clock and never tie-breaks a contested view.
  """

  alias Calendar.UTCOnlyTimeZoneDatabase

  alias CharterAgreementProtocol.{
    Acceptance,
    ArtifactSet,
    Capability.Profile,
    ChainFacts,
    CharterRevision,
    CompactJws,
    DescriptorChain,
    Digest,
    Error,
    Facts,
    ForkEvidence,
    Limits,
    PartyDescriptor,
    Quorum,
    RevisionFacts,
    TerminationNotice,
    Timestamp
  }

  alias CharterAgreementProtocol.Internal.Retained

  @doc "Verify a complete caller-supplied charter artifact view."
  @spec verify(term(), term(), term(), term(), Limits.t()) ::
          {:ok, ChainFacts.t()} | {:error, Error.t()}
  def verify(revisions, acceptances, descriptors, terminations, limits),
    do: verify(revisions, acceptances, descriptors, terminations, limits, Profile.full(), [])

  @doc """
  Verify a charter view under a capability profile, or under the full profile
  with a keyword list of options.
  """
  @spec verify(term(), term(), term(), term(), Limits.t(), Profile.t() | keyword()) ::
          {:ok, ChainFacts.t()} | {:error, Error.t()}
  def verify(revisions, acceptances, descriptors, terminations, limits, options)
      when is_list(options) do
    verify(revisions, acceptances, descriptors, terminations, limits, Profile.full(), options)
  end

  def verify(revisions, acceptances, descriptors, terminations, limits, profile),
    do: verify(revisions, acceptances, descriptors, terminations, limits, profile, [])

  @doc "Verify a charter view under a capability profile with options."
  @spec verify(term(), term(), term(), term(), Limits.t(), Profile.t(), keyword()) ::
          {:ok, ChainFacts.t()} | {:error, Error.t()}
  def verify(
        revisions,
        acceptances,
        descriptors,
        terminations,
        %Limits{} = limits,
        %Profile{} = profile,
        options
      )
      when is_list(revisions) and is_list(acceptances) and is_list(descriptors) and
             is_list(terminations) do
    with true <- Limits.valid?(limits),
         true <- Profile.valid?(profile),
         {:ok, expectations} <- expectations(options),
         :ok <- bounded_input([revisions, acceptances, descriptors, terminations], limits),
         {:ok, descriptor_chains} <- verify_descriptor_chains(descriptors, limits, profile),
         {:ok, indexed_revisions, revision_index, charter_id} <-
           verify_revisions(revisions, limits, profile),
         :ok <- party_histories(indexed_revisions, revision_index, descriptor_chains),
         {:ok, acceptance_facts} <-
           verify_acceptances(acceptances, revision_index, descriptor_chains, limits, profile),
         :ok <- unique_acceptance_coordinates(acceptance_facts),
         {:ok, revision_facts, acceptance_facts} <-
           build_revision_facts(indexed_revisions, acceptance_facts),
         :ok <- signed_supersession_targets(revision_facts),
         {:ok, termination_facts} <-
           verify_terminations(terminations, revision_index, descriptor_chains, limits, profile),
         {:ok, facts} <-
           build_facts(
             charter_id,
             revision_facts,
             acceptance_facts,
             descriptor_chains,
             termination_facts
           ),
         :ok <- check_expectations(facts, expectations) do
      {:ok, facts}
    else
      false ->
        if Limits.valid?(limits),
          do: {:error, Error.new(:invalid_profile, ["profile"])},
          else: invalid_limits()

      {:error, %Error{} = error} ->
        {:error, error}
    end
  end

  def verify(
        _revisions,
        _acceptances,
        _descriptors,
        _terminations,
        %Limits{} = limits,
        %Profile{} = profile,
        _options
      ) do
    cond do
      not Limits.valid?(limits) -> invalid_limits()
      not Profile.valid?(profile) -> {:error, Error.new(:invalid_profile, ["profile"])}
      true -> invalid_type()
    end
  end

  def verify(_revisions, _acceptances, _descriptors, _terminations, _limits, _profile, _options),
    do: invalid_type()

  defp expectations([]), do: {:ok, []}

  defp expectations(expect: pins) do
    if Keyword.keyword?(pins) and Keyword.keys(pins) == Enum.uniq(Keyword.keys(pins)) and
         Enum.all?(pins, &valid_expectation?/1) do
      {:ok, pins}
    else
      {:error, Error.new(:invalid_type, ["expect"])}
    end
  end

  defp expectations(_other), do: {:error, Error.new(:invalid_type, ["options"])}

  defp valid_expectation?({:head_digest, digest}),
    do: match?({:ok, _}, Digest.from_tagged(digest))

  defp valid_expectation?({:min_revision_number, number}),
    do: is_integer(number) and number in 1..9_007_199_254_740_991

  defp valid_expectation?(_pin), do: false

  defp check_expectations(_facts, []), do: :ok

  defp check_expectations(facts, expectations) do
    accepted = accepted_revisions(facts.revision_facts)

    with :ok <- check_head(facts, accepted, Keyword.get(expectations, :head_digest)) do
      check_minimum(accepted, Keyword.get(expectations, :min_revision_number))
    end
  end

  defp check_head(_facts, _accepted, nil), do: :ok

  defp check_head(%{chain_topology: :linear} = facts, accepted, expected) do
    superseded = MapSet.new(facts.superseded_revision_digests)
    active = Enum.reject(accepted, &MapSet.member?(superseded, &1.revision_digest))

    case Enum.max_by(active, & &1.revision_number, fn -> nil end) do
      %{revision_digest: ^expected} -> :ok
      _other -> head_mismatch()
    end
  end

  defp check_head(_facts, _accepted, _expected), do: head_mismatch()

  defp check_minimum(_accepted, nil), do: :ok

  defp check_minimum(accepted, minimum) do
    if Enum.any?(accepted, &(&1.revision_number >= minimum)),
      do: :ok,
      else: {:error, Error.new(:chain_revision_below_minimum, ["expect", "min_revision_number"])}
  end

  defp head_mismatch, do: {:error, Error.new(:chain_head_mismatch, ["expect", "head_digest"])}

  @doc false
  @spec verify_set(term(), Limits.t(), Profile.t()) :: {:ok, ChainFacts.t()} | {:error, Error.t()}
  def verify_set(
        %ArtifactSet{
          revisions: revisions,
          acceptances: acceptances,
          descriptors: descriptors,
          terminations: terminations
        },
        limits,
        profile
      ),
      do: verify(revisions, acceptances, descriptors, terminations, limits, profile)

  def verify_set(_set, _limits, _profile), do: invalid_type()

  defp reverify(%ChainFacts{revision_facts: [_ | _]} = facts) do
    with {:ok, artifacts} <- Retained.chain(facts),
         {:ok, verified} <- verify_set(artifacts, Limits.maximums(), Profile.full()),
         true <- Retained.same_chain?(facts, verified) do
      {:ok, verified}
    else
      {:error, %Error{}} = error -> error
      _invalid -> invalid_type()
    end
  end

  defp reverify(_facts), do: invalid_type()

  @doc "Re-verify this view and compute the unique governing revision at one UTC instant."
  @spec governing_revision(term(), term()) ::
          {:ok, binary() | :contested | :none} | {:error, Error.t()}
  def governing_revision(%ChainFacts{} = facts, %DateTime{} = at) do
    with {:ok, timestamp} <- timestamp(at), do: governing_revision(facts, timestamp)
  end

  def governing_revision(%ChainFacts{} = facts, %Timestamp{} = at) do
    with :ok <- check_timestamp(at),
         {:ok, verified} <- reverify(facts) do
      governing_revision_verified(verified, at)
    end
  end

  def governing_revision(_facts, _at), do: invalid_type()

  @doc false
  @spec governing_revision_verified(ChainFacts.t(), Timestamp.t()) ::
          {:ok, binary() | :contested | :none}
  def governing_revision_verified(facts, %Timestamp{} = at) do
    if terminated?(facts, at), do: {:ok, :none}, else: {:ok, select(facts, at)}
  end

  defp check_timestamp(%Timestamp{ordering_ticks: ticks, fraction: fraction})
       when is_integer(ticks) and is_binary(fraction) do
    if String.valid?(fraction), do: :ok, else: invalid_type()
  end

  defp check_timestamp(_at), do: invalid_type()

  # One traversal bounds the whole input: every list must be proper and binary,
  # each list within max_artifact_set_items, and the aggregate byte sum within
  # max_artifact_set_bytes — checked before any decode or crypto runs.
  defp bounded_input(lists, limits) do
    lists
    |> Enum.reduce_while({:ok, 0}, &accumulate_list(&1, &2, limits))
    |> case do
      {:ok, _total} -> :ok
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  defp accumulate_list(list, {:ok, bytes}, limits) do
    case bounded_list(list, 0, bytes, limits) do
      {:ok, total} -> accumulate_bytes(total, limits)
      {:error, %Error{} = error} -> {:halt, {:error, error}}
    end
  end

  defp accumulate_bytes(total, limits) do
    if total <= limits.max_artifact_set_bytes,
      do: {:cont, {:ok, total}},
      else: {:halt, {:error, Error.new(:limit_exceeded, ["chain", "bytes"])}}
  end

  defp bounded_list([], _count, bytes, _limits), do: {:ok, bytes}

  defp bounded_list([item | rest], count, bytes, limits)
       when is_binary(item) and count < limits.max_artifact_set_items do
    # Once over budget, only list shape and item count can change the error.
    total = if bytes > limits.max_artifact_set_bytes, do: bytes, else: bytes + byte_size(item)
    bounded_list(rest, count + 1, total, limits)
  end

  defp bounded_list([_item | _rest], count, _bytes, limits)
       when count >= limits.max_artifact_set_items,
       do: {:error, Error.new(:limit_exceeded, ["chain", "artifacts"])}

  defp bounded_list([_item | _rest], _count, _bytes, _limits), do: invalid_type()

  defp bounded_list(_improper, _count, _bytes, _limits), do: invalid_type()

  defp verify_descriptor_chains([], _limits, _profile), do: chain_error()

  defp verify_descriptor_chains(compacts, limits, profile) do
    with {:ok, decoded} <- decode_descriptors(compacts, limits),
         groups <- Enum.group_by(decoded, &descriptor_party_id/1, &elem(&1, 0)),
         true <- map_size(groups) >= 2,
         {:ok, chains} <- verify_histories(groups, limits, profile) do
      {:ok, chains}
    else
      {:error, %Error{} = error} -> {:error, error}
      _failure -> chain_error()
    end
  end

  defp verify_histories(groups, limits, profile) do
    groups
    |> Enum.sort_by(&elem(&1, 0))
    |> map_ok(fn {_party_id, compacts} -> DescriptorChain.verify(compacts, limits, profile) end)
  end

  defp decode_descriptors(compacts, limits) do
    compacts
    |> Enum.map(fn compact ->
      case PartyDescriptor.decode_structure(compact, limits) do
        {:ok, descriptor} -> {:ok, {compact, descriptor}}
        {:error, %Error{} = error} -> {:error, error}
      end
    end)
    |> collect_ok()
  end

  # Every revision's parties resolve to different descriptor histories, and
  # every supplied history is one some revision names: a single party cannot
  # hold two roles, and no unnamed history can stand in as the other party.
  defp party_histories(indexed_revisions, revision_index, descriptor_chains) do
    owner =
      for %DescriptorChain{descriptors: descriptors} <- descriptor_chains,
          facts <- descriptors,
          into: %{},
          do: {facts.descriptor_digest, facts.party_id}

    named =
      Enum.reduce_while(indexed_revisions, {:ok, MapSet.new()}, fn {_digest, revision},
                                                                   {:ok, seen} ->
        # A descriptor the view does not hold resolves to nothing; only the
        # histories that are present can be compared.
        party_ids =
          revision.parties
          |> Enum.map(&Map.get(owner, &1.party_descriptor_digest))
          |> Enum.reject(&is_nil/1)

        if party_ids == Enum.uniq(party_ids) and
             party_transition?(revision, revision_index, owner, party_ids),
           do: {:cont, {:ok, MapSet.union(seen, MapSet.new(party_ids))}},
           else: {:halt, :error}
      end)

    histories = MapSet.new(descriptor_chains, &descriptor_chain_id/1)

    case named do
      {:ok, party_ids} ->
        if MapSet.subset?(histories, party_ids) and
             valid_history_count?(histories, indexed_revisions),
           do: :ok,
           else: chain_error()

      :error ->
        chain_error()
    end
  end

  defp valid_history_count?(histories, indexed_revisions) do
    MapSet.size(histories) == 2 or
      Enum.any?(indexed_revisions, fn {_, revision} -> revision.protocol_revision == 8 end)
  end

  defp party_transition?(%{protocol_revision: 8, revision_number: 1} = revision, _, _, ids),
    do: revision.party_replacements == [] and length(ids) == length(revision.parties)

  defp party_transition?(%{revision_number: 1}, _index, _owners, _ids), do: true

  defp party_transition?(revision, index, owners, _ids) do
    Quorum.transition?(revision, Map.fetch!(index, revision.prev_revision_digest), owners)
  end

  defp descriptor_party_id({_compact, descriptor}),
    do: descriptor.party_id || PartyDescriptor.digest(descriptor)

  defp descriptor_chain_id(%DescriptorChain{descriptors: descriptors}) do
    descriptors |> hd() |> Map.fetch!(:party_id)
  end

  defp verify_revisions([], _limits, _profile), do: chain_error()

  defp verify_revisions(bytes_list, limits, profile) do
    with {:ok, revisions} <- map_ok(bytes_list, &CharterRevision.decode(&1, limits)),
         :ok <- revision_profile(revisions, profile),
         indexed <- Enum.map(revisions, &{CharterRevision.digest(&1), &1}),
         true <- unique_revision_digests?(indexed),
         revision_index <- revision_index(indexed),
         {:ok, charter_id} <- one_charter(indexed),
         :ok <- revision_links(indexed, revision_index, charter_id) do
      {:ok, indexed, revision_index, charter_id}
    else
      {:error, %Error{} = error} -> {:error, error}
      _failure -> chain_error()
    end
  end

  # Every revision decodes before any is admitted, so a malformed revision
  # outranks a profile rejection whatever the input order.
  defp revision_profile([], _profile), do: :ok

  defp revision_profile([revision | rest], profile) do
    with :ok <- CharterRevision.admit(revision, profile), do: revision_profile(rest, profile)
  end

  defp unique_revision_digests?(indexed) do
    digests = Enum.map(indexed, &elem(&1, 0))
    digests == Enum.uniq(digests)
  end

  defp one_charter(indexed) do
    genesis = Enum.filter(indexed, fn {_digest, revision} -> revision.revision_number == 1 end)

    case genesis do
      [{charter_id, _root}] ->
        if one_charter?(indexed, charter_id),
          do: {:ok, charter_id},
          else: chain_error()

      _roots ->
        chain_error()
    end
  end

  defp one_charter?(indexed, charter_id) do
    Enum.all?(indexed, fn {digest, revision} ->
      (revision.charter_id || digest) == charter_id
    end)
  end

  defp revision_links(indexed, revision_index, charter_id) do
    valid? =
      Enum.all?(indexed, fn
        {_digest, %CharterRevision{revision_number: 1, prev_revision_digest: nil, supersedes: []}} ->
          true

        {_digest, %CharterRevision{} = revision} ->
          valid_predecessor?(revision, revision_index, charter_id) and
            valid_supersession_shape?(revision, revision_index, charter_id)
      end)

    if valid?, do: :ok, else: chain_error()
  end

  defp valid_predecessor?(revision, revision_index, charter_id) do
    case Map.get(revision_index, revision.prev_revision_digest) do
      %CharterRevision{} = predecessor ->
        predecessor.revision_number == revision.revision_number - 1 and
          (predecessor.charter_id || revision.prev_revision_digest) == charter_id

      nil ->
        false
    end
  end

  defp valid_supersession_shape?(revision, revision_index, charter_id) do
    Enum.all?(revision.supersedes, fn digest ->
      case Map.get(revision_index, digest) do
        %CharterRevision{} = target ->
          target.revision_number < revision.revision_number and
            (target.charter_id || digest) == charter_id

        nil ->
          false
      end
    end)
  end

  defp verify_acceptances(compacts, revision_index, descriptor_chains, limits, profile) do
    compacts
    |> Enum.map(&verify_acceptance(&1, revision_index, descriptor_chains, limits, profile))
    |> collect_ok()
  end

  defp verify_acceptance(compact, revision_index, descriptor_chains, limits, profile) do
    with {:ok, revision_digest, descriptor_digest} <-
           route_claims(compact, "cap+acceptance", "revision_digest", limits),
         {:ok, revision, chain} <-
           lookup_context(revision_index, descriptor_chains, revision_digest, descriptor_digest) do
      Acceptance.verify_verified(compact, revision, chain, limits, profile)
    else
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  defp verify_terminations(compacts, revision_index, descriptor_chains, limits, profile) do
    compacts
    |> Enum.map(&verify_termination(&1, revision_index, descriptor_chains, limits, profile))
    |> collect_ok()
  end

  defp verify_termination(compact, revision_index, descriptor_chains, limits, profile) do
    with {:ok, revision_digest, descriptor_digest} <-
           route_claims(compact, "cap+termination", "governing_revision_digest", limits),
         {:ok, revision, chain} <-
           lookup_context(revision_index, descriptor_chains, revision_digest, descriptor_digest) do
      TerminationNotice.verify_verified(compact, revision, chain, limits, profile)
    else
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  defp route_claims(compact, typ, revision_field, limits) do
    with {:ok, envelope} <- CompactJws.parse(compact, typ, limits),
         {:object, members} <- envelope.payload,
         values <- Map.new(members),
         {:string, revision_digest} <- Map.get(values, revision_field),
         {:string, descriptor_digest} <- Map.get(values, "party_descriptor_digest") do
      {:ok, revision_digest, descriptor_digest}
    else
      {:error, %Error{} = error} -> {:error, error}
      _failure -> chain_error()
    end
  end

  @doc false
  @spec signing_context(
          :acceptance | :termination,
          struct(),
          CharterAgreementProtocol.ChainFacts.t()
        ) ::
          {:ok, {CharterRevision.t(), DescriptorChain.t()}} | {:error, Error.t()}
  def signing_context(kind, artifact, facts) do
    case signing_revision(kind, artifact, facts) do
      {:ok, revision} -> signing_context(kind, artifact, facts, revision)
      _missing -> signing_context_error(kind)
    end
  end

  @doc false
  @spec signing_context(:acceptance | :termination, struct(), ChainFacts.t(), CharterRevision.t()) ::
          {:ok, {CharterRevision.t(), DescriptorChain.t()}} | {:error, Error.t()}
  def signing_context(kind, artifact, facts, revision) do
    case chain_for_descriptor(facts.descriptor_chains, artifact.party_descriptor_digest) do
      %DescriptorChain{} = chain -> {:ok, {revision, chain}}
      _missing -> signing_context_error(kind)
    end
  end

  @doc false
  @spec signing_revision(:acceptance | :termination, struct(), ChainFacts.t()) ::
          {:ok, CharterRevision.t()} | {:error, Error.t()}
  def signing_revision(kind, artifact, facts) do
    digest =
      if kind == :acceptance,
        do: artifact.revision_digest,
        else: artifact.governing_revision_digest

    case Map.get(revision_index(facts), digest) do
      %CharterRevision{} = revision -> {:ok, revision}
      _missing -> chain_error()
    end
  end

  @doc false
  @spec revision_index(ChainFacts.t() | [{binary(), CharterRevision.t()}]) :: map()
  def revision_index(%ChainFacts{} = facts),
    do: facts.revision_facts |> Enum.map(&{&1.revision_digest, &1.revision}) |> revision_index()

  def revision_index(indexed), do: Map.new(indexed)

  defp signing_context_error(:acceptance),
    do: {:error, Error.new(:acceptance_claims_mismatch, ["acceptance", "claims"])}

  defp signing_context_error(:termination),
    do: {:error, Error.new(:termination_claims_mismatch, ["termination", "claims"])}

  defp lookup_context(revision_index, chains, revision_digest, descriptor_digest) do
    with %CharterRevision{} = revision <- Map.get(revision_index, revision_digest),
         %DescriptorChain{} = chain <- chain_for_descriptor(chains, descriptor_digest) do
      {:ok, revision, chain}
    else
      _missing -> chain_error()
    end
  end

  defp chain_for_descriptor(chains, digest) do
    Enum.find(chains, fn chain ->
      Enum.any?(chain.descriptors, &(&1.descriptor_digest == digest))
    end)
  end

  defp unique_acceptance_coordinates(facts) do
    coordinates =
      Enum.map(facts, &{&1.revision_digest, &1.party_descriptor_digest, &1.party_role})

    if coordinates == Enum.uniq(coordinates), do: :ok, else: chain_error()
  end

  defp build_revision_facts(indexed_revisions, acceptance_facts) do
    votes = Enum.group_by(acceptance_facts, & &1.revision_digest)
    raw = Map.new(indexed_revisions)

    {facts, credited_votes, _inherited} =
      indexed_revisions
      |> Enum.sort_by(fn {digest, revision} -> {revision.revision_number, digest} end)
      |> Enum.reduce({[], [], %{}}, fn {digest, revision}, {facts, credited_votes, inherited} ->
        previous = Map.get(inherited, revision.prev_revision_digest)
        raw_previous = Map.get(raw, revision.prev_revision_digest)
        rule = previous || raw_previous
        matches = Enum.map(Map.get(votes, digest, []), &credit(&1, revision, rule))
        counted = Enum.filter(matches, &countable?(&1, revision))
        signature = Quorum.evaluate(revision, matches, rule)

        {quorum, missing} =
          if counted == matches, do: signature, else: Quorum.evaluate(revision, counted, rule)

        signed? = signature == {true, []}
        accepted? = quorum and missing == [] and previous == raw_previous

        result = revision_facts(digest, revision, matches, signed?, accepted?, missing)
        next = Map.put(inherited, digest, if(accepted?, do: revision, else: previous))
        {[result | facts], [matches | credited_votes], next}
      end)

    with {:ok, revisions} <- collect_ok(facts),
         do: {:ok, revisions, List.flatten(credited_votes)}
  end

  defp credit(facts, revision, predecessor) do
    reason =
      facts.credit_reason ||
        Quorum.participation_reason(facts.acceptance, revision, predecessor) ||
        if(facts.scope_status == :outside, do: :signer_outside_scope)

    if reason,
      do: %{facts | credit: :uncredited, credit_reason: reason},
      else: %{facts | credit: :not_required}
  end

  # Every candidate party supplies ordinary assignment assent. Quorum rules
  # still select the eligible roles, and scope applies to both calculations.
  defp countable?(facts, revision) do
    facts.credit_reason != :descriptor_contested and facts.scope_status != :outside and
      (facts.credit != :uncredited or
         (revision.party_replacements != [] and facts.acceptance.replacement_role == nil))
  end

  defp revision_facts(digest, revision, matches, signed?, accepted?, missing) do
    Facts.build(RevisionFacts, %{
      revision: revision,
      revision_digest: digest,
      protocol_revision: revision.protocol_revision,
      charter_id: revision.charter_id || digest,
      revision_number: revision.revision_number,
      prev_revision_digest: revision.prev_revision_digest,
      optional_extensions_retained: revision.extension_outcome.optional_retained,
      acceptance_facts: matches,
      acceptance_digests: matches |> Enum.map(& &1.acceptance_digest) |> Enum.sort(),
      acceptance_status: revision_state(accepted?),
      signature_status: revision_state(signed?),
      assignment_status: assignment_state(revision.party_replacements, missing),
      missing_assent_roles: missing
    })
  end

  defp revision_state(true), do: :accepted
  defp revision_state(false), do: :proposed

  defp assignment_state([], _missing), do: :none
  defp assignment_state(_records, []), do: :accepted
  defp assignment_state(_records, _missing), do: :pending

  defp signed_supersession_targets(revision_facts) do
    signed = Enum.filter(revision_facts, &(&1.signature_status == :accepted))
    signed_digests = MapSet.new(signed, & &1.revision_digest)

    if Enum.all?(signed, &signed_targets?(&1.revision.supersedes, signed_digests)),
      do: :ok,
      else: chain_error()
  end

  defp signed_targets?(targets, signed_digests),
    do: Enum.all?(targets, &MapSet.member?(signed_digests, &1))

  defp build_facts(
         charter_id,
         revision_facts,
         acceptance_facts,
         descriptor_chains,
         termination_facts
       ) do
    accepted = accepted_revisions(revision_facts)
    superseded = superseded_digests(accepted)
    revision_evidence = revision_fork_evidence(accepted)
    acceptance_evidence = acceptance_fork_evidence(acceptance_facts)
    descriptor_evidence = descriptor_fork_evidence(descriptor_chains)
    evidence = descriptor_evidence ++ revision_evidence ++ acceptance_evidence

    topology =
      if current_revision_fork?(accepted, superseded),
        do: :forked,
        else: :linear

    Facts.build(ChainFacts, %{
      charter_id: charter_id,
      chain_topology: topology,
      descriptor_topology: if(descriptor_evidence == [], do: :linear, else: :forked),
      revision_facts: sort_revisions(revision_facts),
      accepted_revision_digests: accepted |> Enum.map(& &1.revision_digest) |> Enum.sort(),
      acceptance_facts: Enum.sort_by(acceptance_facts, & &1.acceptance_digest),
      descriptor_chains: descriptor_chains,
      termination_facts: Enum.sort_by(termination_facts, & &1.termination_digest),
      superseded_revision_digests: MapSet.to_list(superseded) |> Enum.sort(),
      fork_evidence: evidence
    })
  end

  defp revision_fork_evidence(accepted) do
    accepted
    |> Enum.group_by(& &1.revision_number)
    |> Enum.filter(fn {_number, facts} -> length(facts) > 1 end)
    |> Enum.map(fn {_number, facts} ->
      {:ok, evidence} =
        Facts.build(ForkEvidence, %{
          kind: :sibling_revisions,
          revision_digests: facts |> Enum.map(& &1.revision_digest) |> Enum.sort()
        })

      evidence
    end)
  end

  defp acceptance_fork_evidence(acceptance_facts) do
    acceptance_facts
    |> Enum.group_by(
      &{
        &1.charter_id,
        &1.revision_number,
        &1.party_descriptor_digest,
        &1.party_role
      }
    )
    |> Enum.filter(fn {_coordinate, facts} ->
      facts |> Enum.map(& &1.revision_digest) |> Enum.uniq() |> length() > 1
    end)
    |> Enum.map(fn {_coordinate, facts} ->
      {:ok, evidence} =
        Facts.build(ForkEvidence, %{
          kind: :equivocal_acceptances,
          revision_digests: facts |> Enum.map(& &1.revision_digest) |> Enum.uniq() |> Enum.sort(),
          acceptance_digests:
            facts |> Enum.map(& &1.acceptance_digest) |> Enum.uniq() |> Enum.sort()
        })

      evidence
    end)
  end

  defp descriptor_fork_evidence(chains) do
    chains
    |> Enum.filter(&(&1.topology == :forked))
    |> Enum.map(& &1.fork_evidence)
  end

  defp current_revision_fork?([], _superseded), do: false

  defp current_revision_fork?(accepted, superseded) do
    active = Enum.reject(accepted, &MapSet.member?(superseded, &1.revision_digest))
    by_digest = Map.new(accepted, &{&1.revision_digest, &1})

    case max_numbered(active) do
      [head] ->
        ancestry = build_ancestry(active, by_digest)
        head_set = Map.get(ancestry, head.revision_digest) || MapSet.new()

        covered? =
          Enum.all?(active, fn facts ->
            facts.revision_digest == head.revision_digest or
              MapSet.member?(head_set, facts.revision_digest)
          end)

        not covered?

      _siblings ->
        true
    end
  end

  defp select(facts, at) do
    do_select(facts, at, view_context(facts))
  end

  defp do_select(_facts, at, ctx) do
    candidates =
      ctx.accepted
      |> Enum.reject(&MapSet.member?(ctx.superseded, &1.revision_digest))
      |> Enum.filter(&effective?(&1.revision, at))

    case candidates do
      [] -> :none
      _facts -> select_candidates(candidates, ctx)
    end
  end

  defp select_candidates(candidates, ctx) do
    case max_numbered(candidates) do
      [head] ->
        if covers_head?(head, candidates, ctx),
          do: head.revision_digest,
          else: :contested

      _siblings ->
        :contested
    end
  end

  defp max_numbered(facts) do
    maximum = facts |> Enum.map(& &1.revision_number) |> Enum.max()
    Enum.filter(facts, &(&1.revision_number == maximum))
  end

  # A head uniquely governs only when every eligible candidate is the head or
  # an ancestor of it along an unbroken accepted chain. Ancestry is precomputed
  # once per context (memoized walk) instead of re-walked per candidate pair.
  defp covers_head?(head, candidates, ctx) do
    head_set = Map.get(ctx.ancestry, head.revision_digest) || MapSet.new()

    Enum.all?(candidates, fn facts ->
      facts.revision_digest == head.revision_digest or
        MapSet.member?(head_set, facts.revision_digest)
    end)
  end

  defp view_context(facts) do
    accepted = accepted_revisions(facts.revision_facts)
    by_digest = Map.new(accepted, &{&1.revision_digest, &1})

    %{
      accepted: accepted,
      ancestry: build_ancestry(accepted, by_digest),
      superseded: MapSet.new(facts.superseded_revision_digests)
    }
  end

  defp build_ancestry(facts, by_digest) do
    {sets, _memo} =
      Enum.reduce(facts, {%{}, %{}}, fn element, {sets, memo} ->
        digest = element.revision_digest
        {set, memo} = ancestry_set(digest, by_digest, memo)
        {Map.put(sets, digest, set), memo}
      end)

    sets
  end

  defp ancestry_set(digest, by_digest, memo) do
    case memo do
      %{^digest => set} -> {set, memo}
      _ -> ancestry_walk(digest, by_digest, memo)
    end
  end

  defp ancestry_walk(digest, by_digest, memo) do
    with %RevisionFacts{prev_revision_digest: previous, revision_number: number} <-
           Map.get(by_digest, digest),
         %RevisionFacts{revision_number: previous_number} when previous_number < number <-
           Map.get(by_digest, previous) do
      {parent_set, memo} = ancestry_set(previous, by_digest, memo)
      set = MapSet.put(parent_set, digest)
      {set, Map.put(memo, digest, set)}
    else
      _root_or_missing -> unreachable_set(digest, memo)
    end
  end

  defp unreachable_set(digest, memo) do
    set = MapSet.new([digest])
    {set, Map.put(memo, digest, set)}
  end

  defp effective?(revision, at) do
    started? = Timestamp.compare(revision.effective_from, at) in [:lt, :eq]

    open? =
      is_nil(revision.effective_until) or Timestamp.compare(at, revision.effective_until) == :lt

    started? and open?
  end

  defp terminated?(facts, at) do
    ctx = view_context(facts)

    index = revision_index(facts)

    facts.termination_facts
    |> Enum.group_by(&{&1.governing_revision_digest, &1.reason_code, &1.effective_at})
    |> Enum.any?(fn {{digest, _reason, effective}, votes} ->
      Timestamp.compare(effective, at) in [:lt, :eq] and
        do_select(facts, effective, ctx) == digest and
        termination_quorum_met?(Map.get(index, digest), votes)
    end)
  end

  defp termination_quorum_met?(revision, votes) do
    roles = for vote <- votes, vote.scope_status != :outside, do: vote.party_role
    Quorum.met?(Quorum.termination(revision), roles)
  end

  @doc false
  @spec latest_assignment_revision(ChainFacts.t(), binary(), Timestamp.t()) :: binary() | nil
  def latest_assignment_revision(facts, role, at) do
    ctx = view_context(facts)

    transfers =
      for facts <- ctx.accepted,
          Enum.any?(facts.revision.party_replacements, &(&1.role == role)),
          into: MapSet.new(),
          do: facts.revision_digest

    ctx.accepted
    |> Enum.flat_map(&[&1.revision.effective_from, &1.revision.effective_until])
    |> Enum.reject(&is_nil/1)
    |> Enum.uniq()
    |> Enum.filter(&(Timestamp.compare(&1, at) != :gt))
    |> Enum.sort(&(Timestamp.compare(&1, &2) != :lt))
    |> Enum.find_value(&governing_transfer(facts, &1, ctx, transfers))
  end

  defp governing_transfer(facts, at, ctx, transfers) do
    digest = do_select(facts, at, ctx)
    if MapSet.member?(transfers, digest) and not terminated?(facts, at), do: digest
  end

  defp timestamp(%DateTime{
         time_zone: "Etc/UTC",
         utc_offset: 0,
         std_offset: 0,
         zone_abbr: abbreviation,
         calendar: calendar,
         year: year,
         month: month,
         day: day,
         hour: hour,
         minute: minute,
         second: second,
         microsecond: {microsecond, precision}
       })
       when is_binary(abbreviation) and is_atom(calendar) and is_integer(year) and
              is_integer(month) and is_integer(day) and precision in 0..6 do
    with {:ok, date} <- Date.new(year, month, day, calendar),
         {:ok, time} <- Time.new(hour, minute, second, {microsecond, precision}, calendar),
         {:ok, datetime} <- DateTime.new(date, time, "Etc/UTC", UTCOnlyTimeZoneDatabase) do
      datetime |> DateTime.to_iso8601() |> Timestamp.parse()
    else
      _invalid -> governing_error()
    end
  rescue
    _error -> governing_error()
  end

  defp timestamp(_datetime), do: governing_error()

  defp accepted_revisions(revision_facts),
    do: Enum.filter(revision_facts, &(&1.acceptance_status == :accepted))

  defp superseded_digests(accepted) do
    accepted
    |> Enum.flat_map(& &1.revision.supersedes)
    |> MapSet.new()
  end

  defp sort_revisions(facts),
    do: Enum.sort_by(facts, &{&1.revision_number, &1.revision_digest})

  defp map_ok(enumerable, function),
    do: enumerable |> Enum.map(function) |> collect_ok()

  defp collect_ok(results) do
    Enum.reduce_while(results, {:ok, []}, fn
      {:ok, value}, {:ok, values} -> {:cont, {:ok, [value | values]}}
      {:error, %Error{} = error}, _acc -> {:halt, {:error, error}}
    end)
    |> case do
      {:ok, values} -> {:ok, Enum.reverse(values)}
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  defp chain_error, do: {:error, Error.new(:chain_invalid, ["chain"])}
  defp governing_error, do: {:error, Error.new(:governing_invalid, ["governing_revision"])}
  defp invalid_limits, do: {:error, Error.new(:invalid_limits, ["limits"])}
  defp invalid_type, do: {:error, Error.new(:invalid_type, ["chain"])}
end
