defmodule CharterAgreementProtocol.DescriptorChain do
  @moduledoc """
  Complete in-view descriptor-chain verification and fork evidence.

  CAP never authorizes.

  A fork is returned as a fact. The verifier never chooses one signed sibling
  as the winner and never claims that its input view is globally complete.
  `fork_point` names the shared predecessor at the first split. Each
  contested descriptor carries the digest of the first sibling on its branch.
  """

  alias CharterAgreementProtocol.{
    Capability.Profile,
    DescriptorFacts,
    Digest,
    Error,
    Facts,
    ForkEvidence,
    Limits,
    PartyDescriptor
  }

  @enforce_keys [:topology, :descriptors]
  defstruct [:topology, :descriptors, :fork_evidence, :fork_point]

  @type t :: %__MODULE__{
          topology: :linear | :forked,
          descriptors: [DescriptorFacts.t()],
          fork_evidence: nil | ForkEvidence.t(),
          fork_point: nil | binary()
        }

  @doc "Verify one complete descriptor view in any input order."
  @spec verify(term(), Limits.t()) :: {:ok, t()} | {:error, Error.t()}
  def verify(compacts, limits), do: verify(compacts, limits, Profile.full(), [])

  @doc """
  Verify a descriptor view under a capability profile, or under the full
  profile with a keyword list of options.
  """
  @spec verify(term(), Limits.t(), Profile.t() | keyword()) ::
          {:ok, t()} | {:error, Error.t()}
  def verify(compacts, limits, options) when is_list(options),
    do: verify(compacts, limits, Profile.full(), options)

  def verify(compacts, limits, profile), do: verify(compacts, limits, profile, [])

  @doc "Verify a descriptor view under a capability profile with options."
  @spec verify(term(), Limits.t(), Profile.t(), keyword()) ::
          {:ok, t()} | {:error, Error.t()}
  def verify(compacts, %Limits{} = limits, profile, options)
      when is_list(compacts) and compacts != [] do
    cond do
      not Limits.valid?(limits) ->
        invalid_limits()

      not Profile.valid?(profile) ->
        {:error, Error.new(:invalid_profile, ["profile"])}

      true ->
        with {:ok, checkpoint} <- checkpoint_option(options),
             {:ok, verified} <- PartyDescriptor.verify_chain_view(compacts, limits, profile),
             :ok <- check_checkpoint(Enum.map(verified, & &1.descriptor_digest), checkpoint) do
          {:ok, build(verified)}
        end
    end
  end

  def verify(compacts, %Limits{} = limits, _profile, _options) when is_list(compacts) do
    if Limits.valid?(limits), do: chain_error(), else: invalid_limits()
  end

  def verify(_compacts, %Limits{} = limits, profile, _options) do
    cond do
      not Limits.valid?(limits) -> invalid_limits()
      not Profile.valid?(profile) -> {:error, Error.new(:invalid_profile, ["profile"])}
      true -> {:error, Error.new(:invalid_type, ["descriptor_chain"])}
    end
  end

  def verify(_compacts, _limits, _profile, _options),
    do: {:error, Error.new(:invalid_type, ["limits"])}

  defp build(verified) do
    children =
      verified
      |> Enum.reject(&is_nil(&1.prev_descriptor_digest))
      |> Enum.group_by(& &1.prev_descriptor_digest)

    sibling_groups = Enum.filter(children, fn {_parent, group} -> length(group) > 1 end)

    if sibling_groups == [] do
      maximum = verified |> Enum.map(& &1.descriptor_number) |> Enum.max()
      positioned = Enum.map(verified, &position_linear(&1, maximum))

      %__MODULE__{topology: :linear, descriptors: sort(positioned), fork_evidence: nil}
    else
      siblings =
        sibling_groups
        |> Enum.flat_map(&elem(&1, 1))
        |> Enum.map(& &1.descriptor_digest)
        |> Enum.uniq()
        |> Enum.sort()

      by_digest = Map.new(verified, &{&1.descriptor_digest, &1})

      {fork_point, first_siblings} =
        Enum.min_by(sibling_groups, fn {parent, _siblings} ->
          by_digest[parent].descriptor_number
        end)

      branches = first_siblings |> Enum.flat_map(&branch(&1, children)) |> Map.new()

      contested = Enum.map(verified, &fork_position(&1, branches))

      {:ok, evidence} =
        Facts.build(ForkEvidence, %{
          kind: :sibling_descriptors,
          sibling_descriptors: siblings
        })

      %__MODULE__{
        topology: :forked,
        descriptors: sort(contested),
        fork_evidence: evidence,
        fork_point: fork_point
      }
    end
  end

  defp fork_position(facts, branches) do
    case Map.fetch(branches, facts.descriptor_digest) do
      {:ok, id} -> %{facts | descriptor_position: :contested, branch_id: id}
      :error -> %{facts | descriptor_position: :superseded}
    end
  end

  defp branch(root, children),
    do: walk_branch([root], root.descriptor_digest, children, [])

  defp walk_branch([], _id, _children, acc), do: acc

  defp walk_branch([facts | rest], id, children, acc) do
    digest = facts.descriptor_digest
    walk_branch(Map.get(children, digest, []) ++ rest, id, children, [{digest, id} | acc])
  end

  @doc false
  @spec checkpoint_option(term()) :: {:ok, binary() | nil} | {:error, Error.t()}
  def checkpoint_option([]), do: {:ok, nil}

  def checkpoint_option(descriptor_checkpoint: digest) do
    case Digest.from_tagged(digest) do
      {:ok, _value} -> {:ok, digest}
      _error -> {:error, Error.new(:invalid_type, ["descriptor_checkpoint"])}
    end
  end

  def checkpoint_option(_options), do: {:error, Error.new(:invalid_type, ["options"])}

  @doc false
  @spec check_checkpoint([binary()], binary() | nil) :: :ok | {:error, Error.t()}
  def check_checkpoint(_ancestry, nil), do: :ok

  def check_checkpoint(ancestry, digest) do
    if digest in ancestry,
      do: :ok,
      else: {:error, Error.new(:descriptor_checkpoint_mismatch, ["descriptor_checkpoint"])}
  end

  defp sort(facts), do: Enum.sort_by(facts, &{&1.descriptor_number, &1.descriptor_digest})

  defp position_linear(%DescriptorFacts{descriptor_number: number} = facts, maximum) do
    position = if number == maximum, do: :head, else: :superseded
    %{facts | descriptor_position: position}
  end

  defp chain_error, do: {:error, Error.new(:descriptor_chain_invalid, ["descriptor_chain"])}

  defp invalid_limits, do: {:error, Error.new(:invalid_limits, ["limits"])}
end
