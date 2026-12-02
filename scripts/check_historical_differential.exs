# Standing per-release semantics certification: run every frozen historical
# certified corpus under the CURRENT package through the pure runner, and
# require verdict agreement except an enumerated per-(tag, case) transition
# allowlist. This is finite evidence over named inputs — the published claim's
# exact scope — never a proof of universal equivalence.
#
#     mix run --no-start scripts/check_historical_differential.exs
#
# The frozen corpora are extracted from their release tags by content into
# memory (never written back — a released index is immutable), loaded through
# the pure loader (which enforces each corpus's own self-digest and the
# extension-registry identity), and executed by the pure runner. A corpus
# that cannot load, a count that differs from its recorded index, a verdict
# that differs without an allowlist entry, or an allowlist entry that no
# longer fires — each fails this gate.

alias CharterAgreementProtocol.Conformance.{Corpus, Runner}
alias CharterAgreementProtocol.ReleaseIdentity

defmodule CharterAgreementProtocol.HistoricalDifferentialGate do
  @moduledoc false

  # The per-(tag, case) deliberate transitions. Every entry names the exact
  # case id and the verdict it carried when frozen vs. under the current
  # package; entries that stop firing fail the gate (a transition that
  # silently disappeared is drift, not compatibility).
  # Frozen input identities remain unchanged. Record changes in their current replay.
  @common_receipt_and_fork_projections %{
    "descriptor-chain-signed-sibling-fork" => {"valid", "valid"},
    "receipt-hidden-sibling-conflict" => {"valid", "valid"},
    "receipt-indexed-price-observation-quarantine" => {"valid", "valid"},
    "receipt-outcome-indeterminate" => {"valid", "valid"},
    "receipt-signed-governing-match" => {"valid", "valid"}
  }

  @additional_receipt_projections %{
    "receipt-after-termination-mismatch" => {"valid", "valid"},
    "receipt-profile-narrow-valid" => {"valid", "valid"},
    "receipt-profile-revision-only-algorithm-outside" =>
      {"algorithm_outside_profile", "signature_unverifiable"},
    "receipt-profile-revision-only-revision-outside" =>
      {"revision_outside_profile", "signature_unverifiable"}
  }

  @scoped_receipt_transitions %{
    "receipt-artifact-byte-exact" => {"valid", "valid"},
    "receipt-verify-empty-profile" => {"valid", "valid"},
    "receipt-verify-missing-algorithms" => {"valid", "valid"},
    "receipt-verify-missing-revisions" => {"valid", "valid"},
    "signing-bare-revision-receipt" => {"valid", "signing_refused"},
    "signing-two-key-receipt-first" => {"valid", "signing_refused"},
    "signing-two-key-receipt-second" => {"valid", "signing_refused"}
  }

  @legacy_preparation_transitions %{
    "receipt-mldsa65-rev3-valid" => {"valid", "valid"}
  }

  @expected_disagreements %{
    "v0.1.0" => @common_receipt_and_fork_projections,
    "v0.2.0" =>
      Map.put(
        @common_receipt_and_fork_projections,
        "descriptor-rev3-fails-closed",
        {"protected_header_invalid", "valid"}
      ),
    "v0.2.1" =>
      Map.put(
        @common_receipt_and_fork_projections,
        "descriptor-rev3-fails-closed",
        {"protected_header_invalid", "valid"}
      ),
    "v0.3.0" =>
      Enum.reduce(
        [@common_receipt_and_fork_projections, @legacy_preparation_transitions],
        %{},
        &Map.merge/2
      ),
    "v0.3.2" =>
      Enum.reduce(
        [@common_receipt_and_fork_projections, @legacy_preparation_transitions],
        %{},
        &Map.merge/2
      ),
    "v0.4.0" =>
      Enum.reduce(
        [@common_receipt_and_fork_projections, @legacy_preparation_transitions],
        %{},
        &Map.merge/2
      ),
    "v0.4.1" =>
      Enum.reduce(
        [@common_receipt_and_fork_projections, @legacy_preparation_transitions],
        %{},
        &Map.merge/2
      ),
    "v0.5.0" =>
      Enum.reduce(
        [
          @common_receipt_and_fork_projections,
          @additional_receipt_projections,
          @legacy_preparation_transitions
        ],
        %{},
        &Map.merge/2
      ),
    "v0.6.0" =>
      Enum.reduce(
        [
          @common_receipt_and_fork_projections,
          @additional_receipt_projections,
          @scoped_receipt_transitions,
          @legacy_preparation_transitions
        ],
        %{},
        &Map.merge/2
      ),
    "v1.0.0" =>
      Enum.reduce(
        [
          @common_receipt_and_fork_projections,
          @additional_receipt_projections,
          @scoped_receipt_transitions,
          @legacy_preparation_transitions
        ],
        %{},
        &Map.merge/2
      )
  }

  @expected_packages %{
    "v0.1.0" => ["0.1.0"],
    "v0.2.0" => ["0.2.0", "0.2.1"],
    "v0.2.1" => ["0.2.0", "0.2.1"],
    "v0.3.0" => ["0.3.0", "0.3.1", "0.3.2"],
    "v0.3.2" => ["0.3.0", "0.3.1", "0.3.2"],
    "v0.4.0" => ["0.4.0", "0.4.1"],
    "v0.4.1" => ["0.4.0", "0.4.1"],
    "v0.5.0" => ["0.5.0"],
    "v0.6.0" => ["0.6.0", "1.0.0"],
    "v1.0.0" => ["0.6.0", "1.0.0"]
  }

  @expected_counts %{
    "v0.1.0" => 85,
    "v0.2.0" => 90,
    "v0.2.1" => 90,
    "v0.3.0" => 100,
    "v0.3.2" => 100,
    "v0.4.0" => 104,
    "v0.4.1" => 104,
    "v0.5.0" => 163,
    "v0.6.0" => 541,
    "v1.0.0" => 541
  }

  def run do
    repo = Path.expand("..", __DIR__)

    Enum.each(@expected_counts, fn {tag, expected_count} ->
      files = historical_files(repo, tag)

      with {:ok, corpus} <- Corpus.load(files, true),
           true <- length(corpus.cases) == expected_count,
           results <- Runner.run(corpus) do
        disagreements =
          results
          |> Enum.reject(& &1.agree)
          |> Map.new(&{&1.id, {verdict(&1.expected), verdict(&1.actual)}})

        expected = Map.get(@expected_disagreements, tag, %{})

        # The published census for this family is the frozen index's own
        # corpus digest — the matrix can never drift from the artifact it
        # describes.
        published =
          ReleaseIdentity.compatibility()
          |> Enum.find(&(&1.package_versions == Map.fetch!(@expected_packages, tag)))
          |> Map.fetch!(:census_digest)

        index_digest = files["index.json"] |> :json.decode() |> Map.get("corpus_digest")

        if published != index_digest,
          do:
            raise(
              "historical differential #{tag}: published census #{published} != frozen index digest #{index_digest}"
            )

        unexpected = Map.keys(disagreements) -- Map.keys(expected)
        unfired = Map.keys(expected) -- Map.keys(disagreements)

        cond do
          unexpected != [] ->
            raise "historical differential #{tag}: unexpected verdict transitions #{inspect(Map.take(disagreements, unexpected))}"

          unfired != [] ->
            raise "historical differential #{tag}: allowlist entries no longer firing #{inspect(unfired)}"

          true ->
            drifted =
              Enum.filter(expected, fn {id, pair} -> disagreements[id] != pair end)

            if drifted != [],
              do:
                raise(
                  "historical differential #{tag}: transition direction drift #{inspect(drifted)}"
                )

            IO.puts(
              "historical differential: #{tag} #{length(corpus.cases)} cases, #{map_size(expected)} enumerated transition(s)"
            )
        end
      else
        false ->
          raise "historical differential #{tag}: case count drifted from the frozen index"

        {:error, error} ->
          raise "historical differential #{tag}: corpus failed to load under the current package: #{inspect(error, structs: false)}"
      end
    end)
  end

  defp historical_files(repo, tag) do
    index_entry = {"index.json", show(repo, tag, "index.json")}

    case_entries =
      for path <- case_paths(repo, tag) do
        {path, show(repo, tag, path)}
      end

    Map.new([index_entry | case_entries])
  end

  defp case_paths(repo, tag) do
    {out, 0} =
      System.cmd("git", ["ls-tree", "--name-only", "#{tag}:priv/conformance/cases"],
        stderr_to_stdout: true,
        cd: repo
      )

    out
    |> String.split("\n", trim: true)
    |> Enum.map(&"cases/#{&1}")
  end

  defp show(repo, tag, path) do
    {out, 0} =
      System.cmd("git", ["show", "#{tag}:priv/conformance/#{path}"],
        stderr_to_stdout: true,
        cd: repo
      )

    out
  end

  defp verdict(%{"status" => "valid"}), do: "valid"
  defp verdict(%{"status" => "invalid", "error_code" => code}), do: code
end

CharterAgreementProtocol.HistoricalDifferentialGate.run()
