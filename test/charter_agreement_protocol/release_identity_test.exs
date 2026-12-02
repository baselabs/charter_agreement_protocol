defmodule CharterAgreementProtocol.ReleaseIdentityTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias CharterAgreementProtocol.{Algorithm, ReleaseIdentity}

  test "the manifest schema version is a positive integer" do
    assert ReleaseIdentity.manifest_version() in 1..1_000_000
  end

  test "the semantics identity is at least the latest family in the mapping" do
    latest = List.last(ReleaseIdentity.verification_semantics_history())
    assert ReleaseIdentity.verification_semantics() >= latest.verification_semantics
  end

  test "every family row carries package versions, census, revisions, and transitions" do
    for row <- ReleaseIdentity.compatibility() do
      assert is_list(row.package_versions) and row.package_versions != []
      assert is_binary(row.census_digest)
      assert is_list(row.protocol_revisions) and row.protocol_revisions != []

      for transition <- row.transitions do
        assert transition.class in [
                 :admission,
                 :verdict_narrowing,
                 :resource_boundary,
                 :typed_error,
                 :error_code_change,
                 :output_change
               ]

        assert transition.direction in [
                 :green_to_red,
                 :red_to_green,
                 :crash_to_typed,
                 :red_to_red,
                 :green_to_green
               ]

        assert is_binary(transition.description) and byte_size(transition.description) > 0

        if Map.has_key?(transition, :witnesses) do
          assert is_binary(transition.operation) and byte_size(transition.operation) > 0
        end
      end
    end
  end

  test "the retroactive mapping covers every released package exactly once, in order" do
    history = ReleaseIdentity.verification_semantics_history()
    all_versions = history |> Enum.flat_map(& &1.package_versions) |> Enum.sort()
    assert all_versions == Enum.uniq(all_versions)

    # semantics never decreases across the ordered rows; a family may span
    # several rows with distinct censuses. A later row retains any inherited
    # baseline comparisons and can add comparisons for changed facts.
    semantics = Enum.map(history, & &1.verification_semantics)
    assert semantics == Enum.sort(semantics)

    Enum.zip(history, tl(history))
    |> Enum.filter(fn {prior, later} ->
      prior.verification_semantics == later.verification_semantics
    end)
    |> Enum.each(fn {prior, later} ->
      assert Enum.take(later.transitions, length(prior.transitions)) == prior.transitions
      assert Enum.all?(later.transitions -- prior.transitions, &(&1.class == :output_change))
      assert later.census_digest != prior.census_digest
    end)
  end

  test "revision coverage grows monotonically and stays within the registry" do
    accepted = Algorithm.accepted_protocol_revisions()
    history = ReleaseIdentity.verification_semantics_history()
    coverage = Enum.map(history, &MapSet.new(&1.protocol_revisions))

    for revisions <- coverage, do: assert(Enum.all?(revisions, &(&1 in accepted)))

    # each family's coverage is a superset of the prior family's
    Enum.zip(coverage, tl(Enum.to_list(coverage)))
    |> Enum.each(fn {prior, later} -> assert MapSet.subset?(prior, later) end)
  end

  test "the current row records descriptor admission and preserves prior transitions" do
    [latest, patch, previous, prior | _] = Enum.reverse(ReleaseIdentity.compatibility())
    assert latest.verification_semantics == ReleaseIdentity.verification_semantics()
    assert latest.package_versions == ["2.0.0"]
    assert latest.protocol_revisions == [1, 2, 3, 8, 9]
    assert patch.package_versions == ["1.3.1"]
    assert previous.package_versions == ["1.3.0"]

    assert [%{operation: "receipt.verify", direction: :green_to_green}] =
             patch.transitions -- previous.transitions

    assert patch.protocol_revisions == [1, 2, 3, 8]
    assert Enum.any?(latest.transitions, &(&1.class == :admission))
    assert Enum.any?(latest.transitions, &(&1.class == :output_change))
    assert prior.package_versions == ["0.6.0", "1.0.0"]
    assert prior.verification_semantics == 6
    assert prior.protocol_revisions == [1, 2, 3]
    assert Enum.any?(prior.transitions, &(&1.direction == :green_to_red))
    assert Enum.any?(prior.transitions, &(&1.direction == :crash_to_typed))
  end
end
