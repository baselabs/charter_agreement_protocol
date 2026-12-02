defmodule CharterAgreementProtocol.TestProgress do
  @moduledoc false
  use GenServer

  @impl true
  def init(_options), do: {:ok, nil}

  @impl true
  def handle_cast({:test_finished, %ExUnit.Test{module: module, name: name}}, state) do
    IO.puts(:stderr, "#{inspect(module)}: #{name}")
    {:noreply, state}
  end

  def handle_cast(_event, state), do: {:noreply, state}
end

if System.get_env("CI") == "true" do
  ExUnit.start(formatters: [ExUnit.CLIFormatter, CharterAgreementProtocol.TestProgress])
else
  ExUnit.start()
end

Code.require_file("support/architecture_scan.exs", __DIR__)
