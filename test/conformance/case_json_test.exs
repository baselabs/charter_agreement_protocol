defmodule CharterAgreementProtocol.Conformance.CaseJsonTest do
  use ExUnit.Case, async: true

  alias CharterAgreementProtocol.{Canonicalization, Error, Json}
  alias CharterAgreementProtocol.Conformance.Corpus
  alias CharterAgreementProtocol.ConformanceTest.Builder
  alias CharterAgreementProtocol.Internal.CaseJson

  test "case encoding preserves nested whole floats and canonical member ordering" do
    plain = %{"z" => [2.0, 1, 1.5, 1.0e21], "a" => %{"min" => 1.0}}
    assert {:ok, value} = Canonicalization.from_plain(plain)
    assert {:ok, bytes} = CaseJson.encode(value)
    assert bytes == ~s({"a":{"min":1.0},"z":[2.0,1,1.5,1e+21]})
    assert {:ok, decoded} = Json.decode(bytes)
    assert {:ok, ^bytes} = CaseJson.encode(decoded)
    assert {:ok, ~s({"a":{"min":1},"z":[2,1,1.5,1e+21]})} = Canonicalization.encode(value)
    assert {:error, %Error{code: :invalid_type}} = CaseJson.encode(:invalid)
  end

  test "the corpus loader retains float tokens in case inputs" do
    files =
      Builder.build()
      |> Builder.update_cases(fn [one | rest] ->
        [put_in(one, ["input", "float_value"], 1.0) | rest]
      end)

    assert {:ok, corpus} = Corpus.load(files)
    assert is_float(hd(corpus.cases)["input"]["float_value"])
  end

  test "file encoding only inserts LFs around the outer cases and at EOF" do
    plain = %{"format" => "fixture", "cases" => [%{"z" => [2.0, "\n", "]},{"]}, %{"a" => 1}]}
    assert {:ok, value} = Canonicalization.from_plain(plain)
    assert {:ok, compact} = CaseJson.encode(value)
    assert {:ok, bytes} = CaseJson.encode_file(value)

    assert bytes ==
             ~s({"cases":[\n{"z":[2.0,"\\n","]},{"]},\n{"a":1}\n],"format":"fixture"}\n)

    assert :binary.replace(bytes, "\n", "", [:global]) == compact

    assert {:ok, empty} = Canonicalization.from_plain(%{plain | "cases" => []})
    assert {:ok, ~s({"cases":[],"format":"fixture"}\n)} = CaseJson.encode_file(empty)
    assert {:error, %Error{code: :invalid_type}} = CaseJson.encode_file(:null)
  end

  test "the corpus loader rejects alternate whitespace even with matching digests" do
    compact = Builder.build()
    path = "cases/foundation.json"
    assert {:ok, original} = Corpus.load(compact)
    assert {:ok, value} = Json.decode(Map.fetch!(compact, path))
    assert {:ok, bytes} = CaseJson.encode_file(value)
    assert {:ok, lined} = compact |> Builder.replace_case_bytes(bytes) |> Corpus.load()
    assert lined.cases == original.cases

    for malformed <- [
          Map.fetch!(compact, path) <> "\n",
          String.trim_trailing(bytes, "\n"),
          "\n" <> bytes,
          String.replace(bytes, "\n", "\r\n"),
          String.replace(bytes, ~s("class":), ~s("class": ), global: false),
          String.replace(bytes, ",\n", ",", global: false)
        ] do
      assert {:error, %Error{code: :corpus_case_invalid}} =
               compact |> Builder.replace_case_bytes(malformed) |> Corpus.load()
    end
  end
end
