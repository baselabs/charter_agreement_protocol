defmodule CharterAgreementProtocol.Docs.NotebooksTest do
  @moduledoc """
  Runs each notebook in `documentation/tutorials` from top to bottom, so a notebook that stops
  working fails the suite.

  The test reads a notebook's Elixir cells in order and points its `Mix.install` at this
  checkout instead of the Hex release. It then evaluates the cells one at a time in a
  separate `elixir` process, carrying variables and aliases from cell to cell the way
  Livebook does, and prints each cell's result for the assertions below.

  The examples use the local CAP checkout and in-memory demo keys.
  """

  use ExUnit.Case, async: false

  @moduletag :notebooks
  @moduletag timeout: :timer.minutes(10)

  @root Path.expand("../..", __DIR__)
  @candidate_version Mix.Project.config()[:version]
  @candidate_version_parts Version.parse!(@candidate_version)
  @candidate_release_line "#{@candidate_version_parts.major}.#{@candidate_version_parts.minor}"
  @hex_dependency ~s({:charter_agreement_protocol, "~> #{@candidate_release_line}"})

  # Evaluates cell_*.exs in order with one binding and one environment, then prints
  # each result under a marker line.
  @runner ~S"""
  [dir] = System.argv()

  dir
  |> Path.join("cell_*.exs")
  |> Path.wildcard()
  |> Enum.sort()
  |> Enum.reduce({[], Code.env_for_eval([])}, fn path, {binding, env} ->
    quoted = path |> File.read!() |> Code.string_to_quoted!(file: path)
    {value, binding, env} = Code.eval_quoted_with_env(quoted, binding, env)
    IO.puts("== #{Path.basename(path, ".exs")}")
    IO.inspect(value, limit: :infinity, printable_limit: :infinity, width: 120)
    {binding, env}
  end)
  """

  test "charter-tour runs from top to bottom" do
    output = run_notebook!("charter-tour.livemd")

    assert output =~ ~s(name: "ML-DSA-65")
    assert output =~ ~r/name: "Ed25519"[^}]*verifiable: true/
    assert output =~ ~s(["issuer-key", "acceptor-key"])
    assert output =~ "topology: :linear"
    assert output =~ "chain_topology: :linear"
    assert output =~ "before_effective_from: {:ok, :none}"
    assert output =~ ~r/at_effective_from: \{:ok,\s*"sha-256:[\w-]{43}"\}/
    assert output =~ "governing_match: :match"
    assert output =~ "deployment_digest_matched: true"
    assert output =~ "code: :signature_invalid"

    floor = CharterAgreementProtocol.Facts.not_verified_floor()
    assert length(floor) == 12
    assert String.replace(output, ~r/\s+/, " ") =~ inspect(floor)
  end

  test "fork-repair runs from top to bottom" do
    output = run_notebook!("fork-repair.livemd")

    assert output =~ "code: :signing_refused"
    assert output =~ "checked: {:error"
    assert output =~ "kind: :acceptance_equivocation"
    assert output =~ "winner: nil"
    assert output =~ "{:ok, :contested}"
    assert output =~ "governing_match: :undetermined"
    assert output =~ "view_fork: :forked"
    assert output =~ "equals_repair: true"
  end

  test "each notebook's first cell is a Livebook setup cell" do
    for path <- notebooks() do
      source = File.read!(path)
      [before_first_section | _rest] = String.split(source, ~r/^## /m, parts: 2)

      assert before_first_section =~ ~r/^# .+\n/,
             "#{path} must start with a # title"

      assert [setup | _cells] = cells(source)

      assert before_first_section =~ setup,
             "#{path}: the setup cell must sit under the title, before the first ## section"

      assert setup =~ "Mix.install(" and setup =~ @hex_dependency,
             "#{path}: the setup cell must install #{@hex_dependency}"

      refute source =~ "livebook:{\"file_entities\""
      refute source =~ ~s("EdDSA"), "#{path}: new artifacts use the Ed25519 header"
    end
  end

  defp notebooks do
    dir = System.get_env("CAP_NOTEBOOKS_DIR", Path.join(@root, "documentation/tutorials"))
    dir |> Path.join("*.livemd") |> Path.wildcard() |> Enum.sort()
  end

  defp run_notebook!(name) do
    path = Enum.find(notebooks(), &(Path.basename(&1) == name)) || flunk("#{name} not found")
    [setup | rest] = path |> File.read!() |> cells()

    assert setup =~ @hex_dependency
    local = ~s({:charter_agreement_protocol, path: #{inspect(@root)}})

    work = Path.join(System.tmp_dir!(), "cap-notebook-#{System.unique_integer([:positive])}")
    File.mkdir_p!(work)
    on_exit(fn -> File.rm_rf!(work) end)

    setup = String.replace(setup, @hex_dependency, local)
    run_cells!(name, [setup | rest], work)
  end

  test "the getting-started tutorial executes its shipped corpus and promised answers" do
    output = run_guide!("getting-started.md")
    assert output =~ "chain_topology: :linear"
    assert output =~ ~s({"acceptor", "acceptor-key", "EdDSA", 1})
    assert output =~ "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o"
    assert output =~ "{:ok, :none}"
    assert output =~ "code: :chain_invalid"
  end

  test "the producer tutorial executes and verifies the published digests" do
    output = run_guide!("produce-and-verify.md")
    assert output =~ "sha-256:UmFN7RFO8DhZfE-Px9DTAagN-PYLNjIUkIxuyAhjLL4"
    assert output =~ "sha-256:406Y70xTrD7R5amwdDU2C_GZUeVsmjS4xRd40TZAHXE"
    assert output =~ "sha-256:uVgklHrU2JxmE-Mx8dOrmr1Wk8A2PmM-SxoPSbKMYSc"
    assert output =~ "code: :signing_refused"
    assert output =~ ~s({"issuer", "issuer-key-1", "Ed25519", 2})
    assert output =~ "\ntrue\n"
    assert output =~ ":signing_key_mismatch"
  end

  defp run_guide!(name) do
    source = File.read!(Path.join(@root, "documentation/tutorials/#{name}"))
    [install | rest] = cells(source)
    assert install =~ @hex_dependency
    dependencies = ~s({:charter_agreement_protocol, path: #{inspect(@root)}})
    setup = "Mix.install([" <> dependencies <> "])"
    work = Path.join(System.tmp_dir!(), "cap-guide-#{System.unique_integer([:positive])}")
    File.mkdir_p!(work)
    on_exit(fn -> File.rm_rf!(work) end)
    run_cells!(name, [setup | rest], work)
  end

  defp run_cells!(name, blocks, work) do
    blocks
    |> Enum.with_index(1)
    |> Enum.each(fn {cell, index} ->
      File.write!(Path.join(work, "cell_#{String.pad_leading("#{index}", 3, "0")}.exs"), cell)
    end)

    runner = Path.join(work, "runner.exs")
    File.write!(runner, @runner)

    {output, status} =
      System.cmd("elixir", [runner, work],
        cd: @root,
        stderr_to_stdout: true,
        env: [{"MIX_ENV", nil}]
      )

    assert status == 0, "#{name} failed:\n#{output}"
    output
  end

  defp cells(source) do
    ~r/^```elixir\n(.*?)^```$/ms
    |> Regex.scan(source, capture: :all_but_first)
    |> List.flatten()
  end
end
