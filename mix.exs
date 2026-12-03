defmodule CharterAgreementProtocol.MixProject do
  use Mix.Project

  @version "2.0.0"
  @source_url "https://github.com/baselabs/charter_agreement_protocol"

  def project do
    [
      app: :charter_agreement_protocol,
      version: @version,
      # Lockstep rule: this range, config/config.exs's supported_otp set,
      # .tool-versions, and the CI matrix lanes move together in ONE commit.
      # Aligned with the signer sibling (charter_agreement_signer ~> 1.19):
      # the range admits 1.19.x and 1.20.x (the tested lines; ~> 1.19 is
      # "< 2.0.0"), and anything below 1.19.0 (e.g. 1.18.x) is refused by Mix
      # with Mix.ElixirVersionError before anything compiles.
      elixir: "~> 1.19",
      deps: deps(),
      elixirc_paths: elixirc_paths(Mix.env()),
      package: package(),
      docs: docs(),
      aliases: aliases(),
      escript: [main_module: CharterAgreementProtocol.Conformance.Cli.Main],
      name: "Charter Agreement Protocol",
      description:
        "Portable, non-authorizing charter-agreement format and verification protocol.",
      source_url: @source_url,
      homepage_url: @source_url,
      test_coverage: [
        summary: [threshold: 100],
        ignore_modules: [
          CharterAgreementProtocol.AcceptanceFixture,
          CharterAgreementProtocol.ChainFixture,
          CharterAgreementProtocol.CharterRevisionFixture,
          CharterAgreementProtocol.ConformanceTest.Builder,
          CharterAgreementProtocol.Conformance.Cli,
          CharterAgreementProtocol.Conformance.Cli.Main,
          CharterAgreementProtocol.DescriptorFixture,
          CharterAgreementProtocol.ReceiptFixture,
          CharterAgreementProtocol.TerminationFixture
        ]
      ],
      test_ignore_filters: [&String.starts_with?(&1, "test/support/")],
      dialyzer: [plt_core_path: "_build/plts", plt_local_path: "_build/plts"]
    ]
  end

  def cli do
    [preferred_envs: [audit: :test, ci: :test, gate: :test, quality: :test]]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  def application do
    [extra_applications: [:crypto]]
  end

  defp deps do
    [
      # Exact identity contracts with the charter-family siblings the fixture
      # and conformance battery is certified against; the 0.1 -> 0.7 and
      # 0.1 -> 0.4 breaking-family jumps are deliberate slices of their own,
      # never a currency rider.
      {:agent_blueprint_protocol, "== 0.1.1", only: [:dev, :test], runtime: false},
      {:bounded_authority_protocol, "== 0.8.0", only: [:dev, :test], runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.40.3", only: [:dev, :test], runtime: false},
      {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false},
      {:stream_data, "~> 1.4", only: [:dev, :test], runtime: false}
    ]
  end

  defp package do
    [
      maintainers: ["rjpalermo"],
      # hex.pm's published-package secret scan does not read this
      # repository's .gitleaks.toml. Both ignored paths are deterministic
      # PUBLIC test data, never credentials: the conformance corpus is
      # signed fixtures shipped since 0.1.0 (the `jwt` rule fires on every
      # base64url JWS segment), and capability.ex pins the known-answer
      # verification vectors (the `github-app-token` rule once matched a
      # random `ghs_` substring INSIDE the ML-DSA-87 signature vector —
      # interior bytes of a public signature, not a token; the line carries
      # an inline gitleaks:allow with the same rationale).
      secret_scan: [
        ignore: [
          "lib/charter_agreement_protocol/capability.ex",
          "priv/conformance/**"
        ]
      ],
      files: [
        "lib",
        "priv/conformance",
        "priv/release-metadata.json",
        "priv/verifier-source.json",
        ".formatter.exs",
        "mix.exs",
        "spec",
        "README.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "IPR.md",
        "LICENSE",
        "NOTICE",
        "SECURITY.md",
        "usage-rules.md",
        "documentation",
        "docs/adr"
      ],
      licenses: ["Apache-2.0"],
      links: %{
        "GitHub" => @source_url,
        "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md",
        "Security policy" => "#{@source_url}/blob/main/SECURITY.md"
      }
    ]
  end

  defp docs do
    [
      formatters: ["html", "markdown"],
      main: "readme",
      redirects: %{"errata" => "compatibility#verification-errata"},
      source_ref: "baselabs_charter_agreement_protocol-v#{@version}",
      source_url: @source_url,
      extras: [
        {"README.md", title: "Home"},
        "documentation/tutorials/getting-started.md",
        "documentation/tutorials/produce-and-verify.md",
        "documentation/tutorials/charter-tour.livemd",
        "documentation/tutorials/fork-repair.livemd",
        "documentation/how-to/integration.md",
        "documentation/how-to/recipes.md",
        "documentation/how-to/upgrading-verification-identity.md",
        "documentation/how-to/implementing.md",
        "documentation/topics/design/overview.md",
        "documentation/topics/verification/verification.md",
        "documentation/topics/verification/receipts.md",
        "documentation/topics/extensions/extensions.md",
        "documentation/topics/verification/security-model.md",
        "documentation/topics/design/design-decisions.md",
        "documentation/topics/design/faq.md",
        "documentation/reference/cheatsheet.cheatmd",
        "documentation/reference/artifacts.md",
        "documentation/reference/limits-and-profiles.md",
        "documentation/reference/error-codes.md",
        "documentation/reference/conformance.md",
        "documentation/reference/glossary.md",
        "documentation/topics/extensions/indexed-price.md",
        {"docs/adr/0001-no-versioning-rule.md", filename: "no-versioning-rule"},
        {"docs/adr/0002-conformance-release-candidate.md",
         filename: "conformance-release-candidate"},
        {"docs/adr/0003-algorithm-name-agility.md", filename: "algorithm-name-agility"},
        {"docs/adr/0004-ml-dsa-admission.md", filename: "ml-dsa-admission"},
        {"docs/adr/0005-dependency-currency-gate.md", filename: "dependency-currency-gate"},
        {"docs/adr/0006-supported-otp-set.md", filename: "supported-otp-set"},
        {"docs/adr/0007-release-identity.md", filename: "release-identity"},
        {"docs/adr/0008-pre-sign-check.md", filename: "pre-sign-check"},
        {"docs/adr/0009-receipt-inspection.md", filename: "receipt-inspection"},
        {"docs/adr/0010-verification-contract.md", filename: "verification-contract"},
        "spec/core.md",
        "spec/requirements.md",
        "spec/security-considerations.md",
        "spec/privacy-considerations.md",
        "spec/registry-policy.md",
        "spec/evolution.md",
        {"spec/schemas/README.md", [filename: "schemas", title: "Wire grammar schemas"]},
        {"spec/changelog.md", filename: "specification-changelog"},
        "CHANGELOG.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "IPR.md",
        "documentation/reference/compatibility.md",
        "documentation/reference/standards-submissions.md",
        "usage-rules.md"
      ],
      groups_for_extras: [
        Tutorials: ~r"^documentation/tutorials/",
        "How-to guides": ~r"^documentation/how-to/",
        Topics: ~r"^documentation/topics/",
        Reference: ~r"^documentation/reference/",
        "Design records": ~r"^docs/adr/",
        Specification: ~r"^spec/",
        Project: ["CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md", "IPR.md", "usage-rules.md"]
      ],
      nest_modules_by_prefix: [CharterAgreementProtocol],
      groups_for_modules: [
        "Start here": [
          CharterAgreementProtocol
        ],
        Facts: [
          CharterAgreementProtocol.ChainFacts,
          CharterAgreementProtocol.RevisionFacts,
          CharterAgreementProtocol.AcceptanceFacts,
          CharterAgreementProtocol.DescriptorFacts,
          CharterAgreementProtocol.TerminationFacts,
          CharterAgreementProtocol.ReceiptFacts,
          CharterAgreementProtocol.ReceiptInspection,
          CharterAgreementProtocol.ForkEvidence,
          CharterAgreementProtocol.AcceptanceEquivocation,
          CharterAgreementProtocol.Facts
        ],
        "Options and identity": [
          CharterAgreementProtocol.Limits,
          CharterAgreementProtocol.Capability,
          CharterAgreementProtocol.Capability.Profile,
          CharterAgreementProtocol.Algorithm,
          CharterAgreementProtocol.ReleaseIdentity,
          CharterAgreementProtocol.SpecificationIdentity,
          CharterAgreementProtocol.Error
        ],
        Artifacts: [
          CharterAgreementProtocol.PartyDescriptor,
          CharterAgreementProtocol.DescriptorChain,
          CharterAgreementProtocol.CharterRevision,
          CharterAgreementProtocol.Acceptance,
          CharterAgreementProtocol.TerminationNotice,
          CharterAgreementProtocol.Receipt,
          CharterAgreementProtocol.ArtifactSet
        ],
        "Verification and signing": [
          CharterAgreementProtocol.Chain,
          CharterAgreementProtocol.Signature,
          CharterAgreementProtocol.SigningInput,
          CharterAgreementProtocol.SigningPlan,
          CharterAgreementProtocol.CompactJws
        ],
        Encoding: [
          CharterAgreementProtocol.Base64Url,
          CharterAgreementProtocol.Json,
          CharterAgreementProtocol.Canonicalization,
          CharterAgreementProtocol.Digest,
          CharterAgreementProtocol.Timestamp,
          CharterAgreementProtocol.Schema
        ],
        Extensions: [
          CharterAgreementProtocol.Extension,
          CharterAgreementProtocol.ExtensionRegistry
        ],
        Conformance: [
          CharterAgreementProtocol.Conformance.Corpus,
          CharterAgreementProtocol.Conformance.Runner,
          CharterAgreementProtocol.Conformance.Report,
          CharterAgreementProtocol.Conformance.Cli,
          CharterAgreementProtocol.RequirementMap
        ]
      ],
      before_closing_body_tag: &before_closing_body_tag/1
    ]
  end

  # Renders the Mermaid diagrams in the guides (the overview's artifact map).
  defp before_closing_body_tag(:html) do
    """
    <script defer src="https://cdn.jsdelivr.net/npm/mermaid@10.9.1/dist/mermaid.min.js"></script>
    <script>
      let initialized = false;
      window.addEventListener("exdoc:loaded", () => {
        if (!initialized) {
          mermaid.initialize({startOnLoad: false, theme: document.body.className.includes("dark") ? "dark" : "default"});
          initialized = true;
        }
        let id = 0;
        for (const codeEl of document.querySelectorAll("pre code.mermaid")) {
          const preEl = codeEl.parentElement;
          const graphDefinition = codeEl.textContent;
          const graphEl = document.createElement("div");
          const graphId = "mermaid-graph-" + id++;
          mermaid.render(graphId, graphDefinition).then(({svg, bindFunctions}) => {
            graphEl.innerHTML = svg;
            bindFunctions?.(graphEl);
            preEl.insertAdjacentElement("afterend", graphEl);
            preEl.remove();
          });
        }
      });
    </script>
    """
  end

  defp before_closing_body_tag(_format), do: ""

  defp aliases do
    [
      ci: [
        "cmd python3 scripts/covering_parity.py check",
        "gate",
        "proof.setup",
        "test --seed 42"
      ],
      gate: ["edit.check", "toolchain.check", "workflow.check", "history.check"],
      "edit.check": [
        "format --check-formatted --no-compile",
        "package.check",
        "deps.check",
        "currency.check",
        "deps.audit",
        "credo --strict"
      ],
      "deps.check": [
        "deps.get --check-locked",
        "deps.unlock --check-unused",
        "cmd mix hex.audit"
      ],
      audit: ["deps.check", "deps.audit"],
      "conformance.verify": "run --no-start scripts/check_conformance.exs",
      "historical.check": "run --no-start scripts/check_historical_differential.exs",
      "historical.reverse": "run --no-start scripts/check_reverse_differential.exs",
      "conformance.mutations": "run --no-start scripts/check_conformance_mutations.exs",
      "verifier.source": "run --no-start scripts/materialize_verifier_source.exs",
      "verifier.agreement": "run --no-start scripts/check_verifier_agreement.exs",
      "differential.check": "run --no-start scripts/check_differential.exs",
      "package.check": "cmd elixir scripts/package_gate.exs",
      "release.candidate": ["package.check", "release.archive"],
      "release.archive": "run --no-start scripts/check_release_candidate.exs",
      "currency.check": "cmd elixir scripts/check_currency.exs",
      "toolchain.check": "cmd scripts/toolchain.sh --self-test",
      "workflow.check":
        "cmd go run github.com/rhysd/actionlint/cmd/actionlint@914e7df21a07ef503a81201c76d2b11c789d3fca",
      "history.check":
        "cmd go run github.com/zricethezav/gitleaks/v8@83d9cd684c87d95d656c1458ef04895a7f1cbd8e git --config .gitleaks.toml --redact --no-banner",
      "proof.setup": ["compile --warnings-as-errors", "verifier.source"],
      "proof.check": [
        "conformance.verify",
        "historical.check",
        "historical.reverse",
        "verifier.agreement",
        "differential.check",
        "dialyzer",
        "docs --warnings-as-errors",
        "release.archive"
      ],
      quality: [
        "edit.check",
        "proof.setup",
        "test --cover --seed 42",
        "proof.check",
        "conformance.mutations"
      ]
    ]
  end
end
