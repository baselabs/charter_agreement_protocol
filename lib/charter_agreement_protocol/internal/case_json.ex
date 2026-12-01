defmodule CharterAgreementProtocol.Internal.CaseJson do
  @moduledoc "CAP never authorizes. Internal corpus case encoding preserving numeric token types."

  alias CharterAgreementProtocol.{Canonicalization, Error, Json}

  @spec encode(Json.value()) :: {:ok, binary()} | {:error, Error.t()}
  def encode(value) do
    with {:ok, _canonical} <- Canonicalization.encode(value) do
      {:ok, value |> encoded() |> IO.iodata_to_binary()}
    end
  end

  @spec encode_file(Json.value()) :: {:ok, binary()} | {:error, Error.t()}
  def encode_file({:object, members} = value) do
    with {:ok, _canonical} <- Canonicalization.encode(value) do
      {:ok, IO.iodata_to_binary([object(members, &file_member/2), "\n"])}
    end
  end

  def encode_file(_value), do: {:error, Error.new(:invalid_type, [])}

  defp file_member("cases", {:array, [_ | _] = cases}) do
    ["[\n", Enum.map_intersperse(cases, ",\n", &encoded/1), "\n]"]
  end

  defp file_member(_name, value), do: encoded(value)

  defp object(members, encode_member) do
    inner =
      members
      |> Enum.sort_by(fn {name, _value} ->
        :unicode.characters_to_binary(name, :utf8, {:utf16, :big})
      end)
      |> Enum.map_intersperse(",", fn {name, value} ->
        [encoded({:string, name}), ":", encode_member.(name, value)]
      end)

    ["{", inner, "}"]
  end

  defp encoded({:object, members}), do: object(members, fn _name, value -> encoded(value) end)

  defp encoded({:array, values}),
    do: ["[", Enum.map_intersperse(values, ",", &encoded/1), "]"]

  defp encoded({:float, _float} = value) do
    {:ok, number} = Canonicalization.encode(value)
    if Regex.match?(~r/\A-?[0-9]+\z/, number), do: number <> ".0", else: number
  end

  defp encoded(value) do
    {:ok, bytes} = Canonicalization.encode(value)
    bytes
  end
end
