defmodule CharterAgreementProtocol.PackageGate do
  @moduledoc false

  @root Path.expand("..", __DIR__)
  @forbidden_prefixes ["scripts/", "test/", "verifier/"]

  def run do
    Mix.start()

    Mix.Project.in_project(:charter_agreement_protocol, @root, fn _project ->
      verify_project!()
      files = declared_files!()
      verify_package_inputs!(files)
      verify_hex_files!(files)
    end)
  end

  defp declared_files! do
    project = Mix.Project.config()
    app = to_string(project[:app])
    name = to_string(project[:package][:name] || project[:app])

    declaration =
      @root |> Path.join(".github/hex-packages.json") |> File.read!() |> JSON.decode!()

    with %{^name => entry} when map_size(declaration) == 1 <- declaration,
         %{"app" => ^app, "directory" => ".", "files" => files, "requirements" => reqs} <- entry,
         true <- reqs == %{} and is_list(files) do
      Enum.sort(files)
    else
      _ -> raise("Hex declaration must name the root Mix application and its package files")
    end
  end

  defp verify_hex_files!(expected) do
    # Refuse a missing Hex archive before Mix can try compiling to find the task.
    Mix.Task.get!("hex.build")
    id = Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
    output = Path.join(System.tmp_dir!(), "cap-hex-files-#{id}")

    try do
      {details, status} =
        System.cmd("mix", ["hex.build", "--unpack", "--output", output],
          cd: @root,
          stderr_to_stdout: true
        )

      if status != 0, do: raise("Hex package unpack failed\n#{details}")

      actual =
        output
        |> Path.join("**/*")
        |> Path.wildcard(match_dot: true)
        |> Enum.reject(&File.dir?/1)
        |> Enum.map(&Path.relative_to(&1, output))
        |> Enum.reject(&(&1 == "hex_metadata.config"))
        |> Enum.sort()

      unless actual == expected do
        missing = expected -- actual
        extra = actual -- expected
        raise("Hex file declaration drift missing=#{inspect(missing)} extra=#{inspect(extra)}")
      end
    after
      File.rm_rf!(output)
    end
  end

  defp verify_project! do
    project = Mix.Project.config()

    if String.contains?(File.read!(Path.join(@root, "mix.exs")), "hex.publish"),
      do: raise("publication toolpath present")

    Enum.each(project[:deps], fn dependency ->
      {name, options} = normalize_dependency(dependency)

      unless Keyword.get(options, :runtime) == false and
               Enum.sort(List.wrap(Keyword.get(options, :only))) == [:dev, :test] and
               not Keyword.has_key?(options, :path) and not Keyword.has_key?(options, :git) do
        raise("non-release dependency boundary: #{name}")
      end
    end)
  end

  defp normalize_dependency({name, requirement, options}) when is_binary(requirement),
    do: {name, options}

  defp normalize_dependency({name, options}) when is_list(options), do: {name, options}

  defp verify_package_inputs!(inputs) do
    if inputs == [], do: raise("empty package boundary")

    # The verifier pin ships: a released archive names the TypeScript commit
    # its agreement gates ran, and the TypeScript release job reads it there.
    unless "priv/verifier-source.json" in inputs,
      do: raise("the verifier source pin is not a package input")

    # Only tracked source ships: credentials, build output and local tool
    # state are never tracked, so none of them can become a package input.
    tracked = tracked_files()

    Enum.each(inputs, fn relative ->
      unless MapSet.member?(tracked, relative),
        do: raise("untracked package input: #{relative}")

      if Enum.any?(@forbidden_prefixes, &String.starts_with?(relative, &1)),
        do: raise("forbidden package input: #{relative}")

      case File.lstat!(Path.join(@root, relative)).type do
        :regular -> :ok
        other -> raise("non-regular package input #{relative}: #{other}")
      end
    end)
  end

  defp tracked_files do
    case System.cmd("git", ["ls-files", "-z"], cd: @root, stderr_to_stdout: true) do
      {output, 0} -> output |> String.split(<<0>>, trim: true) |> MapSet.new()
      {output, status} -> raise("git ls-files exited #{status}: #{output}")
    end
  end
end

CharterAgreementProtocol.PackageGate.run()
