defmodule CharterAgreementProtocol.ReleaseIdentity do
  @moduledoc """
  The release facts a consumer can pin instead of a package version. They
  are non-authorizing release metadata.

  Every value here is also written to `priv/release-metadata.json`, and the
  release check confirms the file matches these functions. The manifest only
  grows: ignore members you do not know. Removing or retyping a member
  changes `manifest_version/0` in a breaking release. A released identity is
  never edited; a correction is a new release.

  ## Verification semantics

  `verification_semantics/0` identifies verification behavior for every
  artifact set and caller-built context, under any valid
  `CharterAgreementProtocol.Limits`, on
  a runtime that supports every algorithm, with no profile. The value
  changes from one release to the next when any of these happen:

  - an input that got a verdict now gets the other verdict (valid to
    invalid, or invalid to valid, including newly admitted algorithms or
    revisions);
  - the error code for an input changes;
  - a `CharterAgreementProtocol.Limits.default/0` value changes;
  - an input that got a verdict now raises.

  These do not change it: error subjects and details, runtime capability
  results, a crash that becomes a typed error, and facts-record fields.

  Store this value with your verification results. An unchanged value after
  an upgrade means the release declares no verdict or error-code change for
  any input; `compatibility/0` holds the corpus evidence. A release that only
  adds conformance cases keeps the value and records a new corpus digest.
  """

  @compatibility [
    %{
      package_versions: ["0.1.0"],
      verification_semantics: 1,
      census_digest: "sha-256:ORUavQBNHFZG8XEAsunlHaHXDMMaNMW2ggImIotd-n4",
      protocol_revisions: [1],
      transitions: []
    },
    %{
      package_versions: ["0.2.0", "0.2.1"],
      verification_semantics: 2,
      census_digest: "sha-256:nLE8UwbYxyIRG147jhJoQLHf0RpsA4dw8X5ATpJvKK8",
      protocol_revisions: [1, 2],
      transitions: [
        %{
          class: :admission,
          direction: :red_to_green,
          description:
            "Revision-2 artifacts and the Ed25519 name admitted at revision 2 (RFC 9864 alg-name bundle); legacy (EdDSA, 1) fixtures stay literally pinned"
        }
      ]
    },
    %{
      package_versions: ["0.3.0", "0.3.1", "0.3.2"],
      verification_semantics: 3,
      census_digest: "sha-256:9t3IsUcPMqtZiJE9wlYchjDJNoSpO4RbOte26RqgEqc",
      protocol_revisions: [1, 2, 3],
      transitions: [
        %{
          class: :admission,
          direction: :red_to_green,
          description:
            "ML-DSA-44/65/87 admitted at revision 3; (EdDSA, 3) admitted; mixed-algorithm key sets legal (ml-dsa-admission ADR)"
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          description:
            "Seven timestamp members gained a 1..64 string-byte floor: long-fraction spellings the 0.2.x codec accepted now reject at the schema stage"
        },
        %{
          class: :resource_boundary,
          direction: :green_to_red,
          description:
            "max_artifact_set_bytes added to Limits (64 MiB default): previously verifiable oversized views now limit_exceeded under default limits"
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          description: "Improper-list inputs return typed errors instead of raising ArgumentError"
        }
      ]
    },
    %{
      package_versions: ["0.4.0", "0.4.1"],
      verification_semantics: 4,
      census_digest: "sha-256:bp_w7EUDVgwU5hNWLwUrIVeWKSas3xbaLLcN6Sn6Ev8",
      protocol_revisions: [1, 2, 3],
      transitions: [
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          description:
            "PartyDescriptor effective_from gains the 1..64 string-byte floor its seven sibling timestamp members took in 0.3.0 — the last live timestamp asymmetry"
        }
      ]
    },
    %{
      package_versions: ["0.5.0"],
      verification_semantics: 5,
      census_digest: "sha-256:ivfIdXDtMDpq5ElpaVgRr8gqRVXsmMMr2oeXyuH4bw4",
      protocol_revisions: [1, 2, 3],
      transitions: [
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          description:
            "A charter's parties must be distinct parties: a revision naming one descriptor for two roles rejects (revision_invalid), and a chain view whose revision parties resolve to one descriptor history, or that holds a history no revision names, rejects (chain_invalid)"
        }
      ]
    },
    %{
      package_versions: ["0.6.0", "1.0.0"],
      verification_semantics: 6,
      census_digest: "sha-256:ZpJFSZnj2-4PGcOdggkwK62YFtCRmQfr_7kKnuwtKL0",
      protocol_revisions: [1, 2, 3],
      transitions: [
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          description:
            "Ed25519 public keys are fully decoded on admission: signatures using the identity and order-two negative-zero encodings return signature_invalid instead of ok; keys with no curve point are rejected, and signing preparation returns signing_key_invalid for all three encodings instead of ok"
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          description:
            "Limits structs with missing fields and profiles with improper algorithm lists return invalid_limits or invalid_profile instead of raising"
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          description:
            "Every retained and descriptive field type in caller-built revisions, descriptor facts, descriptor chains and chain facts is checked; malformed fields that 0.5.0 ignored and accepted now return invalid_type"
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          description:
            "Caller-built receipt revisions with a non-integer revision_number and chain facts with an invalid chain_topology or non-atom not_verified entries now return invalid_type instead of ok"
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          description:
            "Caller-built acceptance and termination descriptor chains with an invalid topology, and revisions with non-binary supersedes entries, now return invalid_type instead of ok"
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          description:
            "Malformed retained context fields, including improper lineage lists and non-binary envelope message or signature fields, return invalid_type instead of raising"
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          description:
            "Wrong context terms and malformed caller-built context field types use invalid_type consistently where receipt_invalid or descriptor_chain_invalid previously named an unusable context"
        }
      ]
    },
    %{
      package_versions: ["1.3.0"],
      verification_semantics: 7,
      census_digest: "sha-256:qQdzVwtF1oEBE94goFskvz9gidt4rnJZSWeOvpQrTlk",
      protocol_revisions: [1, 2, 3, 8],
      transitions: [
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "receipt.inspect",
          description: "Inspect verified receipt signatures, retained bytes, and view agreement.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "valid",
              cases: ~w(
                receipt-inspect-artifact-byte-exact
                receipt-inspect-empty-profile
                receipt-inspect-missing-revisions
                receipt-inspection-contested-ed25519
                receipt-inspection-different-deployment-ed25519
                receipt-inspection-grant-differs-ed25519
                receipt-inspection-grant-differs-mldsa65
                receipt-inspection-host-without-digest-ed25519
                receipt-inspection-matched-ed25519
                receipt-inspection-matched-mldsa65
                receipt-inspection-terminated-ed25519
                receipt-inspection-unrecognized-ed25519
                receipt-inspection-unrecognized-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_profile",
              to: "valid",
              cases: ["receipt-inspect-missing-algorithms"]
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "receipt.inspect",
          description:
            "Return the typed grant digest, signature, or limit refusal reached by inspection.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "digest_encoding_invalid",
              cases: ["receipt-inspection-bad-grant-digest-ed25519"]
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "signature_invalid",
              cases: ["receipt-inspection-bad-signature-ed25519"]
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "limit_exceeded",
              cases: ~w(
                receipt-inspect-artifact-byte-over-limit
                receipt-inspect-empty-revisions-top-limits-artifact-bytes
                receipt-inspect-empty-revisions-top-limits-bytes
                receipt-inspect-empty-revisions-top-limits-items
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "acceptance.verify",
          description:
            "Admit signer-scoped descriptor evidence and apply its pinned artifact rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                signer-scope-acceptance-empty-ed25519
                signer-scope-acceptance-empty-mldsa65
                signer-scope-acceptance-historical-ed25519
                signer-scope-acceptance-historical-mldsa65
                signer-scope-acceptance-matched-ed25519
                signer-scope-acceptance-matched-mldsa65
                signer-scope-acceptance-outside-ed25519
                signer-scope-acceptance-outside-mldsa65
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "chain.verify",
          description:
            "Admit signer-scoped descriptor evidence and apply its pinned artifact rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "valid",
              cases: ~w(
                signer-scope-chain-matched-ed25519
                signer-scope-chain-matched-mldsa65
                signer-scope-chain-outside-ed25519
                signer-scope-chain-outside-mldsa65
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "descriptor_publication.verify",
          description:
            "Admit signer-scoped descriptor evidence and apply its pinned artifact rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "valid",
              cases: ~w(
                signer-scope-publication-matched-ed25519
                signer-scope-publication-matched-mldsa65
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "descriptor_publication.verify",
          description: "Return the typed signer-scope or claims error reached after admission.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "descriptor_chain_invalid",
              cases: ~w(
                signer-scope-publication-outside-ed25519
                signer-scope-publication-outside-mldsa65
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "governing_revision",
          description:
            "Admit signer-scoped descriptor evidence and apply its pinned artifact rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "valid",
              cases: ~w(
                signer-scope-governing-matched-ed25519
                signer-scope-governing-matched-mldsa65
                signer-scope-governing-outside-ed25519
                signer-scope-governing-outside-mldsa65
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "party_descriptor.verify",
          description:
            "Admit signer-scoped descriptor evidence and apply its pinned artifact rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "valid",
              cases: ~w(
                signer-scope-descriptor-genesis-ed25519
                signer-scope-descriptor-genesis-mldsa65
                signer-scope-successor-matched-ed25519
                signer-scope-successor-matched-mldsa65
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "party_descriptor.verify",
          description: "Return the typed signer-scope or claims error reached after admission.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "cardinality_violation",
              cases: ~w(
                signer-scope-grammar-role-count-ed25519
                signer-scope-grammar-role-count-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "descriptor_chain_invalid",
              cases: ~w(
                signer-scope-successor-outside-ed25519
                signer-scope-successor-outside-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "descriptor_invalid",
              cases: ~w(
                signer-scope-grammar-key-retired-ed25519
                signer-scope-grammar-key-retired-mldsa65
                signer-scope-grammar-key-undeclared-ed25519
                signer-scope-grammar-key-undeclared-mldsa65
                signer-scope-grammar-kind-type-ed25519
                signer-scope-grammar-kind-type-mldsa65
                signer-scope-grammar-kind-unknown-ed25519
                signer-scope-grammar-kind-unknown-mldsa65
                signer-scope-grammar-kinds-duplicate-ed25519
                signer-scope-grammar-kinds-duplicate-mldsa65
                signer-scope-grammar-kinds-unsorted-ed25519
                signer-scope-grammar-kinds-unsorted-mldsa65
                signer-scope-grammar-roles-duplicate-ed25519
                signer-scope-grammar-roles-duplicate-mldsa65
                signer-scope-grammar-roles-unsorted-ed25519
                signer-scope-grammar-roles-unsorted-mldsa65
                signer-scope-grammar-signers-duplicate-ed25519
                signer-scope-grammar-signers-duplicate-mldsa65
                signer-scope-grammar-signers-unsorted-ed25519
                signer-scope-grammar-signers-unsorted-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "invalid_type",
              cases: ~w(
                signer-scope-grammar-array-type-ed25519
                signer-scope-grammar-array-type-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "nested_invalid",
              cases: ~w(
                signer-scope-grammar-kind-count-ed25519
                signer-scope-grammar-kind-count-mldsa65
                signer-scope-grammar-kinds-missing-ed25519
                signer-scope-grammar-kinds-missing-mldsa65
                signer-scope-grammar-kinds-type-ed25519
                signer-scope-grammar-kinds-type-mldsa65
                signer-scope-grammar-role-byte-bound-ed25519
                signer-scope-grammar-role-byte-bound-mldsa65
                signer-scope-grammar-role-empty-ed25519
                signer-scope-grammar-role-empty-mldsa65
                signer-scope-grammar-role-member-ed25519
                signer-scope-grammar-role-member-mldsa65
                signer-scope-grammar-role-missing-ed25519
                signer-scope-grammar-role-missing-mldsa65
                signer-scope-grammar-role-type-ed25519
                signer-scope-grammar-role-type-mldsa65
                signer-scope-grammar-signer-count-ed25519
                signer-scope-grammar-signer-count-mldsa65
                signer-scope-grammar-signer-member-ed25519
                signer-scope-grammar-signer-member-mldsa65
                signer-scope-grammar-signer-missing-thumbprint-ed25519
                signer-scope-grammar-signer-missing-thumbprint-mldsa65
                signer-scope-grammar-signers-missing-ed25519
                signer-scope-grammar-signers-missing-mldsa65
                signer-scope-grammar-signers-type-ed25519
                signer-scope-grammar-signers-type-mldsa65
                signer-scope-grammar-thumbprint-grammar-ed25519
                signer-scope-grammar-thumbprint-grammar-mldsa65
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "receipt.verify",
          description:
            "Admit signer-scoped descriptor evidence and apply its pinned artifact rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "valid",
              cases: ~w(
                signer-scope-receipt-matched-ed25519
                signer-scope-receipt-matched-mldsa65
                signer-scope-receipt-outside-ed25519
                signer-scope-receipt-outside-mldsa65
                signer-scope-receipt-unverified-unrecognized-revision-ed25519
                signer-scope-receipt-unverified-unrecognized-revision-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                signer-scope-receipt-unverified-bare-revision-ed25519
                signer-scope-receipt-unverified-bare-revision-mldsa65
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "signing.prepare",
          description:
            "Admit signer-scoped descriptor evidence and apply its pinned artifact rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "valid",
              cases: ~w(
                signer-scope-prepare-receipt-matched-ed25519
                signer-scope-prepare-receipt-matched-mldsa65
                signer-scope-prepare-successor-matched-ed25519
                signer-scope-prepare-successor-matched-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "signing_input_invalid",
              to: "valid",
              cases: ~w(
                signer-scope-prepare-acceptance-matched-ed25519
                signer-scope-prepare-acceptance-matched-mldsa65
                signer-scope-prepare-termination-matched-ed25519
                signer-scope-prepare-termination-matched-mldsa65
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "signing.prepare",
          description: "Return the typed signer-scope or claims error reached after admission.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "descriptor_chain_invalid",
              cases: ~w(
                signer-scope-prepare-successor-outside-ed25519
                signer-scope-prepare-successor-outside-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "signing_refused",
              cases: ~w(
                signer-scope-prepare-receipt-outside-ed25519
                signer-scope-prepare-receipt-outside-mldsa65
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "signing_input_invalid",
              to: "signing_refused",
              cases: ~w(
                signer-scope-prepare-acceptance-outside-ed25519
                signer-scope-prepare-acceptance-outside-mldsa65
                signer-scope-prepare-termination-outside-ed25519
                signer-scope-prepare-termination-outside-mldsa65
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "termination.verify",
          description:
            "Admit signer-scoped descriptor evidence and apply its pinned artifact rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                signer-scope-termination-empty-ed25519
                signer-scope-termination-empty-mldsa65
                signer-scope-termination-historical-ed25519
                signer-scope-termination-historical-mldsa65
                signer-scope-termination-matched-ed25519
                signer-scope-termination-matched-mldsa65
                signer-scope-termination-outside-ed25519
                signer-scope-termination-outside-mldsa65
              )
            }
          ]
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          operation: "receipt.verify",
          description:
            "Legacy successor eligibility requires an accepted predecessor. Signing also " <>
              "requires accepted supersession targets.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "valid",
              to: "receipt_claims_mismatch",
              cases: ~w(
                receipt-legacy-successor-without-accepted-parent
              )
            }
          ]
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          operation: "signing.prepare",
          description:
            "Legacy successor eligibility requires an accepted predecessor. Signing also " <>
              "requires accepted supersession targets.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "valid",
              to: "signing_refused",
              cases: ~w(
                signing-legacy-successor-without-accepted-parent
                signing-legacy-supersession-target-still-proposed
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "verify_chain",
          description:
            "The TypeScript public chain API checks list items and bounds in list order.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["npm:1.0.0"],
              from: "limit_exceeded",
              to: "invalid_type",
              cases: ~w(
                chain-item-type-before-item-limit
                chain-item-type-before-list-byte-limit
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "assemble_compact",
          description:
            "TypeScript compact assembly checks for an algorithm field before registry " <>
              "lookup.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["npm:1.0.0"],
              from: "algorithm_unsupported",
              to: "signing_input_invalid",
              cases: ~w(
                api-assemble-missing-alg
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "descriptor_chain.verify",
          description: "Revision-8 descriptor histories reach topology or commitment validation.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "descriptor_chain_invalid",
              to: "valid",
              cases: ~w(
                descriptor-publication-chain-fork
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "party_descriptor.verify",
          description: "Revision-8 descriptors reach key and commitment checks.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "valid",
              cases: ~w(
                descriptor-publication-successor
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "party_descriptor.verify",
          description: "Revision-8 descriptors reach key and commitment checks.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "descriptor_commitment_mismatch",
              cases: ~w(
                descriptor-publication-different-active
                descriptor-publication-downgrade
                descriptor-publication-extra-active
                descriptor-publication-missing-active
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "descriptor_invalid",
              cases: ~w(
                descriptor-publication-active-material-alias
                descriptor-publication-noncanonical-commitment
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "signing.prepare",
          description:
            "Descriptor signing checks the admitted revision-8 predecessor and its key " <>
              "commitment.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "valid",
              cases: ~w(
                descriptor-publication-sign-successor
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "signing.prepare",
          description:
            "Descriptor signing checks the admitted revision-8 predecessor and its key " <>
              "commitment.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "descriptor_commitment_mismatch",
              cases: ~w(
                descriptor-publication-sign-opening-mismatch
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "chain.verify",
          description:
            "The TypeScript verifier evaluates the acceptance list before checking " <>
              "duplicate coordinates.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "acceptance_claims_mismatch",
              cases: ~w(
                chain-legacy-duplicate-before-claims-binding
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "acceptance_invalid",
              cases: ~w(
                chain-legacy-duplicate-before-claims-coordinates
                chain-legacy-duplicate-before-key-resolution
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "compact_invalid",
              cases: ~w(
                chain-malformed-vote-before-legacy-duplicate
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "constraint_violation",
              cases: ~w(
                chain-legacy-duplicate-before-claims-constraint
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "invalid_type",
              cases: ~w(
                chain-legacy-duplicate-before-claims-type
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "limit_exceeded",
              cases: ~w(
                chain-legacy-duplicate-before-compact-limit
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "missing_required",
              cases: ~w(
                chain-legacy-duplicate-before-claims-required
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "non_canonical_bytes",
              cases: ~w(
                chain-legacy-duplicate-before-payload-bytes
                chain-legacy-duplicate-before-payload-syntax
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "protected_header_invalid",
              cases: ~w(
                chain-legacy-duplicate-before-protected-type
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "signature_invalid",
              cases: ~w(
                chain-legacy-duplicate-before-signature-encoding
                chain-legacy-duplicate-before-signature-length
                chain-legacy-duplicate-before-signature-validity
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "timestamp_invalid",
              cases: ~w(
                chain-legacy-duplicate-before-claims-timestamp
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "unknown_member",
              cases: ~w(
                chain-legacy-duplicate-before-claims-unknown
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "chain.verify_profile",
          description:
            "The TypeScript verifier evaluates the acceptance list before checking " <>
              "duplicate coordinates.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "algorithm_outside_profile",
              cases: ~w(
                chain-legacy-duplicate-before-algorithm-profile
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "chain_invalid",
              to: "revision_outside_profile",
              cases: ~w(
                chain-legacy-duplicate-before-revision-profile
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "chain.verify",
          description:
            "The chain-expanded-histories cases and " <>
              "chain-many-histories-first-party-error expose errors past the old history " <>
              "count.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "acceptance_claims_mismatch",
              cases: ~w(
                chain-expanded-histories-before-acceptance-binding
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "acceptance_invalid",
              cases: ~w(
                chain-expanded-histories-before-acceptance-claims-coordinates
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "cardinality_violation",
              cases: ~w(
                chain-expanded-histories-before-revision-cardinality-violation
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "compact_invalid",
              cases: ~w(
                chain-expanded-histories-before-acceptance-compact
                chain-expanded-histories-before-termination-compact
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "constraint_violation",
              cases: ~w(
                chain-expanded-histories-before-acceptance-claims-constraint
                chain-expanded-histories-before-revision-constraint-violation
                chain-expanded-histories-before-termination-claims-constraint
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "cross_field_invalid",
              cases: ~w(
                chain-expanded-histories-before-revision-cross-field-invalid
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "descriptor_chain_invalid",
              cases: ~w(
                chain-expanded-histories-before-history-shape
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "descriptor_key_invalid",
              cases: ~w(
                chain-many-histories-first-party-error
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "duplicate_member",
              cases: ~w(
                chain-expanded-histories-before-revision-duplicate-member
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "extension_criticality_conflict",
              cases: ~w(
                chain-expanded-histories-before-revision-extension-criticality-conflict
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "extension_duplicate",
              cases: ~w(
                chain-expanded-histories-before-revision-extension-duplicate
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "extension_namespace_invalid",
              cases: ~w(
                chain-expanded-histories-before-revision-extension-namespace-invalid
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "extension_retired",
              cases: ~w(
                chain-expanded-histories-before-revision-extension-retired
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "extension_scope_invalid",
              cases: ~w(
                chain-expanded-histories-before-revision-extension-scope-invalid
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "extension_unknown_critical",
              cases: ~w(
                chain-expanded-histories-before-revision-extension-unknown-critical
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "invalid_syntax",
              cases: ~w(
                chain-expanded-histories-before-revision-syntax
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "invalid_type",
              cases: ~w(
                chain-expanded-histories-before-acceptance-claims-type
                chain-expanded-histories-before-revision-invalid-type
                chain-expanded-histories-before-termination-claims-type
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "limit_exceeded",
              cases: ~w(
                chain-expanded-histories-before-revision-byte-limit
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "missing_required",
              cases: ~w(
                chain-expanded-histories-before-acceptance-claims-required
                chain-expanded-histories-before-revision-missing-required
                chain-expanded-histories-before-termination-claims-required
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "nested_invalid",
              cases: ~w(
                chain-expanded-histories-before-revision-nested-invalid
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "non_canonical_bytes",
              cases: ~w(
                chain-expanded-histories-before-revision-non-canonical-bytes
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "protected_header_invalid",
              cases: ~w(
                chain-expanded-histories-before-acceptance-header
                chain-expanded-histories-before-termination-header
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "revision_invalid",
              cases: ~w(
                chain-expanded-histories-before-revision-revision-invalid
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "signature_invalid",
              cases: ~w(
                chain-expanded-histories-before-acceptance-signature
                chain-expanded-histories-before-termination-signature
                chain-expanded-histories-before-termination-signature-length
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "termination_claims_mismatch",
              cases: ~w(
                chain-expanded-histories-before-termination-binding
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "termination_invalid",
              cases: ~w(
                chain-expanded-histories-before-termination-claims-coordinates
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "timestamp_invalid",
              cases: ~w(
                chain-expanded-histories-before-acceptance-claims-timestamp
                chain-expanded-histories-before-revision-timestamp-invalid
                chain-expanded-histories-before-termination-claims-timestamp
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "trailing_bytes",
              cases: ~w(
                chain-expanded-histories-before-revision-trailing
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "unknown_member",
              cases: ~w(
                chain-expanded-histories-before-acceptance-claims-unknown
                chain-expanded-histories-before-revision-unknown-member
                chain-expanded-histories-before-termination-claims-unknown
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "chain.verify_profile",
          description:
            "The chain-expanded-histories cases and " <>
              "chain-many-histories-first-party-error expose errors past the old history " <>
              "count.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "algorithm_outside_profile",
              cases: ~w(
                chain-expanded-histories-before-artifact-profile
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "revision_outside_profile",
              cases: ~w(
                chain-expanded-histories-before-revision-profile
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "chain.verify_profile",
          description:
            "The TypeScript verifier finishes descendants before the next descriptor " <>
              "branch.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "revision_outside_profile",
              to: "descriptor_chain_invalid",
              cases: ~w(
                chain-history-descendant-before-next-branch
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "governing_revision",
          description:
            "Invalid UTC calendar components return a governing input error before " <>
              "conversion.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "timestamp_invalid",
              to: "governing_invalid",
              cases: ~w(
                api-governing-invalid-day
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "chain.verify_profile",
          description: "Capability profiles recognize revision 8 as a range endpoint.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_profile",
              to: "valid",
              cases: ~w(
                chain-profile-endpoint-eight-admits-legacy-view
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "descriptor_publication.verify",
          description: "Admit descriptor publication verification through the corpus dispatcher.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "valid",
              cases: ~w(
                descriptor-publication-legacy-history
                descriptor-publication-mldsa-opening
                descriptor-publication-opened
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "descriptor_publication.verify",
          description: "Descriptor publication verification returns errors from its own checks.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "algorithm_outside_profile",
              cases: ~w(
                descriptor-publication-algorithm-profile
                descriptor-publication-mldsa-policy
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "descriptor_commitment_mismatch",
              cases: ~w(
                descriptor-publication-opening-mismatch
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "descriptor_publication_invalid",
              cases: ~w(
                descriptor-publication-duplicate
                descriptor-publication-equal-effective-time
                descriptor-publication-missing-genesis
                descriptor-publication-non-direct
                descriptor-publication-noncanonical
                descriptor-publication-reversed
                descriptor-publication-signed-fork
                descriptor-publication-unknown-member
                descriptor-publication-wrong-current
                descriptor-publication-wrong-party
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "limit_exceeded",
              cases: ~w(
                descriptor-publication-artifact-limit
                descriptor-publication-compact-byte-limit
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "revision_outside_profile",
              cases: ~w(
                descriptor-publication-document-profile
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_profile",
              to: "revision_outside_profile",
              cases: ~w(
                descriptor-publication-history-profile
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "signature_invalid",
              cases: ~w(
                descriptor-publication-corrupt-signature
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "chain.verify",
          description:
            "Set verification applies revision-8 roster, assignment, predecessor, and " <>
              "vote rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "valid",
              cases: ~w(
                assignment-all-parties-assented
                assignment-all-roles-at-once
                assignment-proposed-missing-assignor
                assignment-proposed-missing-remaining-party
                quorum-genesis-met
                quorum-genesis-pending
                quorum-narrowed-pending
                quorum-narrowed-predecessor-role
                quorum-no-accepted-ancestor
                quorum-unsigned-hop-cannot-lower-threshold
                quorum-unsigned-predecessor-blocks-governance
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "valid",
              cases: ~w(
                assignment-mldsa65-revision-eight-complete
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                quorum-mixed-accepted-predecessors
                quorum-mixed-unsigned-genesis
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "governing_revision",
          description:
            "Set verification applies revision-8 roster, assignment, predecessor, and " <>
              "vote rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "valid",
              cases: ~w(
                quorum-termination-duplicate-role
                quorum-termination-ineligible-role
                quorum-termination-instants-stay-separate
                quorum-termination-reasons-stay-separate
                quorum-termination-two-roles
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                quorum-mixed-accepted-predecessors-governing
                quorum-mixed-unsigned-genesis-governing
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "chain.verify",
          description:
            "Set verification applies revision-8 roster, assignment, predecessor, and " <>
              "vote rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "compact_invalid",
              cases: ~w(
                assignment-malformed-vote-before-duplicate
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "chain_invalid",
              cases: ~w(
                quorum-revision-downgrade
                quorum-roster-history-missing
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "signing.prepare",
          description:
            "Set verification applies revision-8 roster, assignment, predecessor, and " <>
              "vote rules.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "signing_refused",
              cases: ~w(
                signing-quorum-legacy-hop-without-predecessor
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "charter_revision.decode",
          description:
            "Revision-8 quorum thresholds are checked for integer tokens ahead of " <>
              "canonical bytes and schema checks.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "missing_required",
              to: "invalid_type",
              cases: ~w(
                charter-revision-termination-quorum-fractional-threshold
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "non_canonical_bytes",
              to: "invalid_type",
              cases: ~w(
                charter-revision-acceptance-quorum-integral-float
                charter-revision-assignment-quorum-integral-float
                charter-revision-termination-quorum-integral-float
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "invalid_type",
              cases: ~w(
                charter-revision-acceptance-quorum-fractional-threshold
                charter-revision-assignment-quorum-fractional-threshold
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "receipt.verify",
          description:
            "Receipt verification resolves the issuing role in a quorum or assignment " <>
              "view.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "valid",
              cases: ~w(
                assignment-receipt-contested-holder
                assignment-receipt-latest-holder-after-close
                assignment-receipt-new-holder
                assignment-receipt-predecessor-resumes
                receipt-matches-accepted-quorum
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "signing.prepare",
          description:
            "Receipt verification resolves the issuing role in a quorum or assignment " <>
              "view.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "valid",
              cases: ~w(
                signing-receipt-revision-eight-chain
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "receipt.verify",
          description:
            "Receipt verification resolves the issuing role in a quorum or assignment " <>
              "view.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "chain_invalid",
              to: "receipt_claims_mismatch",
              cases: ~w(
                assignment-receipt-expired-holder
                assignment-receipt-former-holder
                assignment-receipt-former-holder-after-close
              )
            }
          ]
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          operation: "equivocation",
          description:
            "Incomplete caller-built host records return typed errors through public " <>
              "verification and signing.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "raised",
              to: "acceptance_equivocation_invalid",
              cases: ~w(
                api-equivocation-missing-digest
              )
            }
          ]
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          operation: "governing_revision",
          description:
            "Incomplete caller-built host records return typed errors through public " <>
              "verification and signing.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "raised",
              to: "governing_invalid",
              cases: ~w(
                api-governing-missing-year
              )
            }
          ]
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          operation: "descriptor_digest",
          description:
            "Incomplete caller-built host records return typed errors through public " <>
              "verification and signing.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "raised",
              to: "invalid_type",
              cases: ~w(
                api-descriptor-digest-missing-envelope
              )
            }
          ]
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          operation: "revision_digest",
          description:
            "Incomplete caller-built host records return typed errors through public " <>
              "verification and signing.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "raised",
              to: "invalid_type",
              cases: ~w(
                api-revision-digest-missing-bytes
              )
            }
          ]
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          operation: "acceptance_signing_input",
          description:
            "Incomplete caller-built host records return typed errors through public " <>
              "verification and signing.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "raised",
              to: "invalid_type",
              cases: ~w(
                api-signing-set-missing-list
              )
            }
          ]
        },
        %{
          class: :typed_error,
          direction: :crash_to_typed,
          operation: "assemble_compact",
          description:
            "Incomplete caller-built host records return typed errors through public " <>
              "verification and signing.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "raised",
              to: "signing_input_invalid",
              cases: ~w(
                api-assemble-missing-alg
              )
            }
          ]
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          operation: "equivocation",
          description:
            "Caller-built host records must contain valid fields for equivocation, " <>
              "governing queries, and signing claims.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "valid",
              to: "acceptance_equivocation_invalid",
              cases: ~w(
                api-equivocation-nil-digest
              )
            }
          ]
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          operation: "governing_revision",
          description:
            "Caller-built host records must contain valid fields for equivocation, " <>
              "governing queries, and signing claims.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "valid",
              to: "governing_invalid",
              cases: ~w(
                api-governing-nil-zone-abbreviation
              )
            }
          ]
        },
        %{
          class: :verdict_narrowing,
          direction: :green_to_red,
          operation: "descriptor_signing_input",
          description:
            "Caller-built host records must contain valid fields for equivocation, " <>
              "governing queries, and signing claims.",
          witnesses: [
            %{
              entry_point: "public_api",
              baselines: ["hex:1.0.0"],
              from: "valid",
              to: "signing_input_invalid",
              cases: ~w(
                api-signing-claims-enumerable-struct
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "signing.prepare",
          description: "Recognize replacement signing requests in preparation.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "valid",
              cases: ~w(
                signing-assignment-departing-party
                signing-mldsa65-assignment-assignor
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "signing.prepare",
          description: "Replacement signing checks the departing party binding and marker.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "acceptance_claims_mismatch",
              cases: ~w(
                signing-assignment-wrong-assignor-binding
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "invalid_type",
              to: "signing_refused",
              cases: ~w(
                signing-assignment-empty-claims
                signing-assignment-marker-required
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "charter_revision.decode",
          description:
            "Revision-8 charter decoding admits the roster and quorum schema and checks " <>
              "rule semantics.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                quorum-three-party-roster
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "charter_revision.decode",
          description:
            "Revision-8 charter decoding admits the roster and quorum schema and checks " <>
              "rule semantics.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "missing_required",
              cases: ~w(
                charter-revision-replacement-container-missing-required
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "revision_invalid",
              cases: ~w(
                assignment-assent-role-outside-candidate-rule
                assignment-role-outside-candidate-rule
                quorum-arbiter-outside-acceptance-rule
                quorum-nonstring-role
                quorum-roles-are-ordered
                quorum-threshold-exceeds-roster
                quorum-votes-must-be-distinct
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "chain.verify",
          description:
            "The TypeScript verifier preserves the initial descriptor signature or key " <>
              "error.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "descriptor_chain_invalid",
              to: "descriptor_key_invalid",
              cases: ~w(
                chain-root-key-error-before-revision
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["npm:1.0.0"],
              from: "descriptor_chain_invalid",
              to: "signature_invalid",
              cases: ~w(
                chain-root-signature-before-revision
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "signing.prepare",
          description:
            "Signing preparation admits revision-8 acceptance and termination emission " <>
              "and checks replacement intent.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "signing_input_invalid",
              to: "valid",
              cases: ~w(
                signing-assignment-incoming-party
                signing-mldsa65-quorum-acceptance
                signing-mldsa65-quorum-termination
                signing-quorum-accepted-supersession-target
                signing-quorum-predecessor-role
                signing-quorum-termination-second-role
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "signing.prepare",
          description:
            "Signing preparation admits revision-8 acceptance and termination emission " <>
              "and checks replacement intent.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "signing_input_invalid",
              to: "signing_refused",
              cases: ~w(
                signing-assignment-marker-unexpected
                signing-legacy-ordinary-acceptance-with-marker
                signing-quorum-ineligible-termination-role
                signing-quorum-proposed-supersession-target
                signing-quorum-unaccepted-predecessor
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "receipt.verify",
          description:
            "Bare revision-8 receipt verification admits descriptive context. " <>
              "Preparation requires a verified set.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                receipt-bare-revision-eight-descriptive
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "receipt.verify",
          description:
            "Bare revision-8 receipt verification admits descriptive context. " <>
              "Preparation requires a verified set.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "protected_header_invalid",
              cases: ~w(
                receipt-rejects-revision-eight-envelope
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "signing.prepare",
          description:
            "Bare revision-8 receipt verification admits descriptive context. " <>
              "Preparation requires a verified set.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "signing_refused",
              cases: ~w(
                signing-receipt-bare-revision-eight-refused
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "acceptance.verify",
          description:
            "Standalone vote verification can decode the revision-8 charter and reach " <>
              "the vote checks.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                assignment-assignor-pairing
                assignment-mldsa65-revision-eight-assignor
                quorum-mldsa65-revision-eight-vote
              )
            }
          ]
        },
        %{
          class: :admission,
          direction: :red_to_green,
          operation: "termination.verify",
          description:
            "Standalone vote verification can decode the revision-8 charter and reach " <>
              "the vote checks.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "valid",
              cases: ~w(
                quorum-mldsa65-revision-eight-termination
                quorum-termination-pairing
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "acceptance.verify",
          description:
            "Standalone vote verification can decode the revision-8 charter and reach " <>
              "the vote checks.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "acceptance_claims_mismatch",
              cases: ~w(
                assignment-rejects-assignee-marker
                assignment-rejects-marker-role-mismatch
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "acceptance_invalid",
              cases: ~w(
                quorum-acceptance-envelope-unresolved-key
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "signature_invalid",
              cases: ~w(
                quorum-acceptance-envelope-signature-validity
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "termination.verify",
          description:
            "Standalone vote verification can decode the revision-8 charter and reach " <>
              "the vote checks.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "signature_invalid",
              cases: ~w(
                quorum-termination-envelope-signature-validity
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "unknown_member",
              to: "termination_invalid",
              cases: ~w(
                quorum-termination-envelope-unresolved-key
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "acceptance.verify",
          description:
            "Revision-8 vote envelopes reach signature length, claims validation and " <>
              "binding.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "acceptance_claims_mismatch",
              cases: ~w(
                quorum-acceptance-rejects-legacy-binding
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "acceptance_invalid",
              cases: ~w(
                quorum-acceptance-envelope-claims-coordinates
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "constraint_violation",
              cases: ~w(
                quorum-acceptance-envelope-claims-constraint
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "invalid_type",
              cases: ~w(
                quorum-acceptance-envelope-claims-type
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "missing_required",
              cases: ~w(
                quorum-acceptance-envelope-claims-required
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "signature_invalid",
              cases: ~w(
                quorum-acceptance-envelope-signature-length
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "timestamp_invalid",
              cases: ~w(
                quorum-acceptance-envelope-claims-timestamp
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "unknown_member",
              cases: ~w(
                quorum-acceptance-envelope-claims-unknown
              )
            }
          ]
        },
        %{
          class: :error_code_change,
          direction: :red_to_red,
          operation: "termination.verify",
          description:
            "Revision-8 vote envelopes reach signature length, claims validation and " <>
              "binding.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "constraint_violation",
              cases: ~w(
                quorum-termination-envelope-claims-constraint
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "invalid_type",
              cases: ~w(
                quorum-termination-envelope-claims-type
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "missing_required",
              cases: ~w(
                quorum-termination-envelope-claims-required
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "signature_invalid",
              cases: ~w(
                quorum-termination-envelope-signature-length
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "termination_claims_mismatch",
              cases: ~w(
                quorum-termination-rejects-legacy-binding
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "termination_invalid",
              cases: ~w(
                quorum-termination-envelope-claims-coordinates
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "timestamp_invalid",
              cases: ~w(
                quorum-termination-envelope-claims-timestamp
              )
            },
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "protected_header_invalid",
              to: "unknown_member",
              cases: ~w(
                quorum-termination-envelope-claims-unknown
              )
            }
          ]
        },
        %{
          class: :output_change,
          direction: :green_to_green,
          operation: "chain.verify",
          description: "A signed legacy successor of an unsigned genesis remains proposed.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "valid",
              to: "valid",
              cases: ~w(
                legacy-signed-successor-of-unsigned-genesis
              ),
              outputs: %{
                "before" => %{
                  "accepted_revision_digests" => [
                    "sha-256:xl40k5Q85s00eHs3IbvsHyIHc38aCd_DxhpNuKbNIn8"
                  ],
                  "charter_id" => "sha-256:BXFSer6GFfvVXCLJP72w9CgV5q50EnyKCq23CnjVQmI",
                  "superseded_revision_digests" => [],
                  "topology" => "linear"
                },
                "after" => %{
                  "accepted_revision_digests" => [],
                  "charter_id" => "sha-256:BXFSer6GFfvVXCLJP72w9CgV5q50EnyKCq23CnjVQmI",
                  "superseded_revision_digests" => [],
                  "topology" => "linear"
                }
              }
            }
          ]
        },
        %{
          class: :output_change,
          direction: :green_to_green,
          operation: "governing_revision",
          description: "An ineligible legacy successor leaves no governing revision.",
          witnesses: [
            %{
              entry_point: "corpus_runner",
              baselines: ["hex:1.0.0", "npm:1.0.0"],
              from: "valid",
              to: "valid",
              cases: ~w(
                legacy-unsigned-predecessor-leaves-no-governing-revision
              ),
              outputs: %{
                "before" => %{
                  "governing_revisions" => ["sha-256:xl40k5Q85s00eHs3IbvsHyIHc38aCd_DxhpNuKbNIn8"]
                },
                "after" => %{
                  "governing_revisions" => ["none"]
                }
              }
            }
          ]
        }
      ]
    }
  ]

  @receipt_fork_output %{
    "chain_conflict" => "fork_evidenced",
    "decision" => "accepted",
    "deployment_digest_matched" => true,
    "governing_match" => "undetermined",
    "optional_extensions_retained" => [],
    "outcome" => "effect_committed",
    "receipt_digest" => "sha-256:uI00Qi5xSUdZS0ypbEnI5UuKCR7ZEdm4DPtjvhp8DEU",
    "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
    "revision_number" => 1
  }

  @receipt_fork_transition %{
    class: :output_change,
    direction: :green_to_green,
    operation: "receipt.verify",
    description: "Expose the fork in a receipt for an accepted revision.",
    witnesses: [
      %{
        entry_point: "corpus_runner",
        baselines: ["hex:1.0.0", "npm:1.0.0"],
        from: "valid",
        to: "valid",
        cases: ["receipt-accepted-revision-in-fork"],
        outputs: %{
          "before" => Map.replace!(@receipt_fork_output, "chain_conflict", "none"),
          "after" => @receipt_fork_output
        }
      }
    ]
  }

  @previous_release List.last(@compatibility)
  @receipt_release %{
    @previous_release
    | package_versions: ["1.3.1"],
      census_digest: "sha-256:qwJDdhxX8U8-e8jJnXRckxlI-JIjvy1YOPBf1KVBqFI",
      transitions: @previous_release.transitions ++ [@receipt_fork_transition]
  }
  @compatibility @compatibility ++ [@receipt_release]

  @verification_contract_transitions [
    %{
      class: :verdict_narrowing,
      direction: :green_to_red,
      operation: "chain.verify",
      description: "Check caller pins against accepted charter revisions.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["chain-expect-head-mismatch"],
          from: "valid",
          to: "chain_head_mismatch"
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["chain-expect-minimum-mismatch"],
          from: "valid",
          to: "chain_revision_below_minimum"
        }
      ]
    },
    %{
      class: :admission,
      direction: :red_to_green,
      operation: "descriptor_chain.verify",
      description: "Enforce descriptor floors and checkpoints, and report post-fork positions.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-publication-chain-fork"],
          from: "descriptor_chain_invalid",
          to: "valid"
        }
      ]
    },
    %{
      class: :error_code_change,
      direction: :red_to_red,
      operation: "descriptor_chain.verify",
      description: "Enforce descriptor floors and checkpoints, and report post-fork positions.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-checkpoint-missing"],
          from: "descriptor_chain_invalid",
          to: "descriptor_checkpoint_mismatch"
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-possession-no-downgrade"],
          from: "descriptor_chain_invalid",
          to: "descriptor_revision_downgrade"
        }
      ]
    },
    %{
      class: :output_change,
      direction: :green_to_green,
      operation: "descriptor_chain.verify",
      description: "Enforce descriptor floors and checkpoints, and report post-fork positions.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-chain-signed-sibling-fork"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "branches" => %{
                "sha-256:2Nz4vpMXy-kXxC_U94-cKBQuU_nknEoI6rf6t4rQOSI" =>
                  "sha-256:2Nz4vpMXy-kXxC_U94-cKBQuU_nknEoI6rf6t4rQOSI",
                "sha-256:o2XMA5n5wwlo6-4VJMJ8fI3D3mC6cCOsA2bNQgpZWis" =>
                  "sha-256:o2XMA5n5wwlo6-4VJMJ8fI3D3mC6cCOsA2bNQgpZWis"
              },
              "fork_point" => "sha-256:1ynn3VZQs_pAZVjrnDn-DzEUMc8gJV0FMFV3SFONZIU",
              "positions" => %{
                "sha-256:1ynn3VZQs_pAZVjrnDn-DzEUMc8gJV0FMFV3SFONZIU" => "superseded",
                "sha-256:2Nz4vpMXy-kXxC_U94-cKBQuU_nknEoI6rf6t4rQOSI" => "contested",
                "sha-256:o2XMA5n5wwlo6-4VJMJ8fI3D3mC6cCOsA2bNQgpZWis" => "contested"
              },
              "sibling_descriptors" => [
                "sha-256:2Nz4vpMXy-kXxC_U94-cKBQuU_nknEoI6rf6t4rQOSI",
                "sha-256:o2XMA5n5wwlo6-4VJMJ8fI3D3mC6cCOsA2bNQgpZWis"
              ],
              "topology" => "forked"
            },
            "before" => %{
              "positions" => %{
                "sha-256:1ynn3VZQs_pAZVjrnDn-DzEUMc8gJV0FMFV3SFONZIU" => "contested",
                "sha-256:2Nz4vpMXy-kXxC_U94-cKBQuU_nknEoI6rf6t4rQOSI" => "contested",
                "sha-256:o2XMA5n5wwlo6-4VJMJ8fI3D3mC6cCOsA2bNQgpZWis" => "contested"
              },
              "sibling_descriptors" => [
                "sha-256:2Nz4vpMXy-kXxC_U94-cKBQuU_nknEoI6rf6t4rQOSI",
                "sha-256:o2XMA5n5wwlo6-4VJMJ8fI3D3mC6cCOsA2bNQgpZWis"
              ],
              "topology" => "forked"
            }
          }
        }
      ]
    },
    %{
      class: :admission,
      direction: :red_to_green,
      operation: "descriptor_publication.verify",
      description: "Verify revision-9 publications and an expected party identity.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-publication-possession-history"],
          from: "invalid_type",
          to: "valid"
        }
      ]
    },
    %{
      class: :error_code_change,
      direction: :red_to_red,
      operation: "descriptor_publication.verify",
      description: "Verify revision-9 publications and an expected party identity.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-publication-party-pin-mismatch"],
          from: "invalid_type",
          to: "descriptor_party_mismatch"
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-publication-legacy-wrapper-refused"],
          from: "invalid_type",
          to: "descriptor_publication_invalid"
        }
      ]
    },
    %{
      class: :admission,
      direction: :red_to_green,
      operation: "party_descriptor.verify",
      description: "Verify canonical descriptor claims and their possession signatures.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-possession-opens-promise"],
          from: "protected_header_invalid",
          to: "valid"
        }
      ]
    },
    %{
      class: :error_code_change,
      direction: :red_to_red,
      operation: "party_descriptor.verify",
      description: "Verify canonical descriptor claims and their possession signatures.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["descriptor-possession-binds-claims"],
          from: "protected_header_invalid",
          to: "descriptor_possession_invalid"
        }
      ]
    },
    %{
      class: :admission,
      direction: :red_to_green,
      operation: "receipt.decode",
      description: "Decode canonical receipt claims without chain context.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-claims-decode"],
          from: "invalid_type",
          to: "valid"
        }
      ]
    },
    %{
      class: :error_code_change,
      direction: :red_to_red,
      operation: "receipt.decode",
      description: "Decode canonical receipt claims without chain context.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-claims-decode-framing"],
          from: "invalid_type",
          to: "compact_invalid"
        }
      ]
    },
    %{
      class: :admission,
      direction: :red_to_green,
      operation: "receipt.inspect",
      description: "Identify the exact signed receipt compact.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-inspect-missing-algorithms"],
          from: "invalid_profile",
          to: "valid"
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: [
            "receipt-inspect-artifact-byte-exact",
            "receipt-inspect-empty-profile",
            "receipt-inspect-missing-revisions",
            "receipt-inspection-contested-ed25519",
            "receipt-inspection-different-deployment-ed25519",
            "receipt-inspection-grant-differs-ed25519",
            "receipt-inspection-grant-differs-mldsa65",
            "receipt-inspection-host-without-digest-ed25519",
            "receipt-inspection-matched-ed25519",
            "receipt-inspection-matched-mldsa65",
            "receipt-inspection-terminated-ed25519",
            "receipt-inspection-unrecognized-ed25519",
            "receipt-inspection-unrecognized-mldsa65"
          ],
          from: "invalid_type",
          to: "valid"
        }
      ]
    },
    %{
      class: :admission,
      direction: :red_to_green,
      operation: "receipt.verify",
      description:
        "Verify receipt signatures and report the named revision and view fork separately.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: [
            "assignment-receipt-contested-holder",
            "assignment-receipt-latest-holder-after-close",
            "assignment-receipt-new-holder",
            "assignment-receipt-predecessor-resumes",
            "receipt-matches-accepted-quorum"
          ],
          from: "chain_invalid",
          to: "valid"
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: [
            "signer-scope-receipt-matched-ed25519",
            "signer-scope-receipt-matched-mldsa65",
            "signer-scope-receipt-outside-ed25519",
            "signer-scope-receipt-outside-mldsa65",
            "signer-scope-receipt-unverified-unrecognized-revision-ed25519",
            "signer-scope-receipt-unverified-unrecognized-revision-mldsa65"
          ],
          from: "protected_header_invalid",
          to: "valid"
        }
      ]
    },
    %{
      class: :error_code_change,
      direction: :red_to_red,
      operation: "receipt.verify",
      description:
        "Verify receipt signatures and report the named revision and view fork separately.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-profile-revision-only-algorithm-outside"],
          from: "algorithm_outside_profile",
          to: "signature_unverifiable"
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-profile-revision-only-revision-outside"],
          from: "revision_outside_profile",
          to: "signature_unverifiable"
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: [
            "receipt-bare-revision-eight-descriptive",
            "receipt-rejects-revision-eight-envelope",
            "signer-scope-receipt-unverified-bare-revision-ed25519",
            "signer-scope-receipt-unverified-bare-revision-mldsa65"
          ],
          from: "unknown_member",
          to: "signature_unverifiable"
        }
      ]
    },
    %{
      class: :output_change,
      direction: :green_to_green,
      operation: "receipt.verify",
      description:
        "Verify receipt signatures and report the named revision and view fork separately.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-partial-view-missing-revision"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => false,
              "governing_match" => "mismatch",
              "named_revision" => "absent_above_head",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:F9hU14FT7VoLVcWLxt59RMiThodd507LFDEIhpch8Yg",
              "revision_digest" => "sha-256:kkvNA6mMTl4q91lBYkjT3lIhMfbNeyuMKh5CePdOmWI",
              "revision_number" => 2,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => false,
              "governing_match" => "mismatch",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:F9hU14FT7VoLVcWLxt59RMiThodd507LFDEIhpch8Yg",
              "revision_digest" => "sha-256:kkvNA6mMTl4q91lBYkjT3lIhMfbNeyuMKh5CePdOmWI",
              "revision_number" => 2
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-hidden-sibling-conflict"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => false,
              "governing_match" => "mismatch",
              "named_revision" => "absent_at_or_below_head",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:fElnkJv2iqzX-8N4FYreOG7CJGI70UAEGtdPXzn5seo",
              "revision_digest" => "sha-256:b5pTy0xzzAFNR7GeNqjBrOZMr9of4pa4NRSKzL0aPmA",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "fork_evidenced",
              "decision" => "accepted",
              "deployment_digest_matched" => false,
              "governing_match" => "mismatch",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:fElnkJv2iqzX-8N4FYreOG7CJGI70UAEGtdPXzn5seo",
              "revision_digest" => "sha-256:b5pTy0xzzAFNR7GeNqjBrOZMr9of4pa4NRSKzL0aPmA",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-partial-view-missing-acceptance"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => false,
              "governing_match" => "mismatch",
              "named_revision" => "proposed",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:F9hU14FT7VoLVcWLxt59RMiThodd507LFDEIhpch8Yg",
              "revision_digest" => "sha-256:kkvNA6mMTl4q91lBYkjT3lIhMfbNeyuMKh5CePdOmWI",
              "revision_number" => 2,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => false,
              "governing_match" => "mismatch",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:F9hU14FT7VoLVcWLxt59RMiThodd507LFDEIhpch8Yg",
              "revision_digest" => "sha-256:kkvNA6mMTl4q91lBYkjT3lIhMfbNeyuMKh5CePdOmWI",
              "revision_number" => 2
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-observed-after-occurrence"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "issuer_time_ordering" => "before",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:JoRc8t1bVU1oPm2nc-9amuozGLa4DDTepUgxIbgd3sU",
              "revision_digest" => "sha-256:vLo_Yj0MvD0Zt2vQVuQT98skrV7AM10cRZOIR8RX_9E",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:JoRc8t1bVU1oPm2nc-9amuozGLa4DDTepUgxIbgd3sU",
              "revision_digest" => "sha-256:vLo_Yj0MvD0Zt2vQVuQT98skrV7AM10cRZOIR8RX_9E",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-indexed-price-observation-quarantine"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [
                "com.example/pricing-indexed-observation",
                "org.invalid/receipt-evidence"
              ],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:oK3j8nOIWNDbBCqEhTQegNwh5ov1uzPLZ7DGccofobg",
              "revision_digest" => "sha-256:vLo_Yj0MvD0Zt2vQVuQT98skrV7AM10cRZOIR8RX_9E",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "optional_extensions_retained" => [
                "com.example/pricing-indexed-observation",
                "org.invalid/receipt-evidence"
              ],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:oK3j8nOIWNDbBCqEhTQegNwh5ov1uzPLZ7DGccofobg",
              "revision_digest" => "sha-256:vLo_Yj0MvD0Zt2vQVuQT98skrV7AM10cRZOIR8RX_9E",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-before-termination-instant"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:BMqUPLjwE5BCuzszynHGE7T0O0We8tT4DGPWBwvjtN4",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:BMqUPLjwE5BCuzszynHGE7T0O0We8tT4DGPWBwvjtN4",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-complete-successor-view"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:F9hU14FT7VoLVcWLxt59RMiThodd507LFDEIhpch8Yg",
              "revision_digest" => "sha-256:kkvNA6mMTl4q91lBYkjT3lIhMfbNeyuMKh5CePdOmWI",
              "revision_number" => 2,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:F9hU14FT7VoLVcWLxt59RMiThodd507LFDEIhpch8Yg",
              "revision_digest" => "sha-256:kkvNA6mMTl4q91lBYkjT3lIhMfbNeyuMKh5CePdOmWI",
              "revision_number" => 2
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-signed-governing-match"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:JoRc8t1bVU1oPm2nc-9amuozGLa4DDTepUgxIbgd3sU",
              "revision_digest" => "sha-256:vLo_Yj0MvD0Zt2vQVuQT98skrV7AM10cRZOIR8RX_9E",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:JoRc8t1bVU1oPm2nc-9amuozGLa4DDTepUgxIbgd3sU",
              "revision_digest" => "sha-256:vLo_Yj0MvD0Zt2vQVuQT98skrV7AM10cRZOIR8RX_9E",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-mldsa65-rev3-valid"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:kVem6HhqBQCMtxW6i5JSUBpBktWfnSjY06pk01LRe2Q",
              "revision_digest" => "sha-256:67C7UYk5Pg3P9hZup4zb_zuLcY2VoqqoITX-Z2q3R3Y",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:kVem6HhqBQCMtxW6i5JSUBpBktWfnSjY06pk01LRe2Q",
              "revision_digest" => "sha-256:67C7UYk5Pg3P9hZup4zb_zuLcY2VoqqoITX-Z2q3R3Y",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-profile-narrow-valid"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:rxsNtvgTZQfg4rtv1eWnAX5uvPavgX-1mzgVB14ntJw",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:rxsNtvgTZQfg4rtv1eWnAX5uvPavgX-1mzgVB14ntJw",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-outcome-indeterminate"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "indeterminate",
              "receipt_digest" => "sha-256:HyF3mg7NKG2d21QlLKxaHzT1oGjRhO4u73i7CTCZqa4",
              "revision_digest" => "sha-256:vLo_Yj0MvD0Zt2vQVuQT98skrV7AM10cRZOIR8RX_9E",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "match",
              "optional_extensions_retained" => [],
              "outcome" => "indeterminate",
              "receipt_digest" => "sha-256:HyF3mg7NKG2d21QlLKxaHzT1oGjRhO4u73i7CTCZqa4",
              "revision_digest" => "sha-256:vLo_Yj0MvD0Zt2vQVuQT98skrV7AM10cRZOIR8RX_9E",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-after-termination-instant"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "mismatch",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:M_38vF65GbxoApU4KFVus05kBlTyqpHvMzDa03vd6_0",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "mismatch",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:M_38vF65GbxoApU4KFVus05kBlTyqpHvMzDa03vd6_0",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: [
            "receipt-after-termination-mismatch",
            "receipt-artifact-byte-exact",
            "receipt-verify-empty-profile",
            "receipt-verify-missing-algorithms",
            "receipt-verify-missing-revisions"
          ],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "mismatch",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:uI00Qi5xSUdZS0ypbEnI5UuKCR7ZEdm4DPtjvhp8DEU",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "mismatch",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:uI00Qi5xSUdZS0ypbEnI5UuKCR7ZEdm4DPtjvhp8DEU",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-at-termination-instant"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "mismatch",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:wUlTVf0I0WN7lQ_OSjD8Aiqk8YjJdIowTcNxbx7Qn-4",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1,
              "view_fork" => "none"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "mismatch",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:wUlTVf0I0WN7lQ_OSjD8Aiqk8YjJdIowTcNxbx7Qn-4",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1
            }
          }
        },
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-accepted-revision-in-fork"],
          from: "valid",
          to: "valid",
          outputs: %{
            "after" => %{
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "undetermined",
              "named_revision" => "accepted",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:uI00Qi5xSUdZS0ypbEnI5UuKCR7ZEdm4DPtjvhp8DEU",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1,
              "view_fork" => "forked"
            },
            "before" => %{
              "chain_conflict" => "none",
              "decision" => "accepted",
              "deployment_digest_matched" => true,
              "governing_match" => "undetermined",
              "optional_extensions_retained" => [],
              "outcome" => "effect_committed",
              "receipt_digest" => "sha-256:uI00Qi5xSUdZS0ypbEnI5UuKCR7ZEdm4DPtjvhp8DEU",
              "revision_digest" => "sha-256:j9vaSLLwxMwF1zzLniUdZwUUAB6aTGEvwMRzP526s3o",
              "revision_number" => 1
            }
          }
        }
      ]
    },
    %{
      class: :verdict_narrowing,
      direction: :green_to_red,
      operation: "receipt.verify",
      description: "Require a receipt verification key from an accepted revision.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ["receipt-legacy-successor-without-accepted-parent"],
          from: "valid",
          to: "signature_invalid"
        }
      ]
    },
    %{
      class: :verdict_narrowing,
      direction: :green_to_red,
      operation: "signing.prepare",
      description: "Require an accepted chain revision for receipt preparation.",
      witnesses: [
        %{
          entry_point: "corpus_runner",
          baselines: ["hex:1.0.0", "npm:1.0.0"],
          cases: ~w(
            signing-bare-revision-receipt
            signing-two-key-receipt-first
            signing-two-key-receipt-second
          ),
          from: "valid",
          to: "signing_refused"
        }
      ]
    }
  ]

  @changed_verification_cases MapSet.new(
                                for transition <- @verification_contract_transitions,
                                    witness <- transition.witnesses,
                                    id <- witness.cases,
                                    do: id
                              )

  @retained_transitions Enum.flat_map(@receipt_release.transitions, fn transition ->
                          witnesses =
                            transition
                            |> Map.fetch!(:witnesses)
                            |> Enum.flat_map(fn witness ->
                              remaining =
                                Enum.reject(
                                  witness.cases,
                                  &MapSet.member?(@changed_verification_cases, &1)
                                )

                              if remaining == [], do: [], else: [%{witness | cases: remaining}]
                            end)

                          if witnesses == [], do: [], else: [%{transition | witnesses: witnesses}]
                        end)

  @verification_contract_release %{
    package_versions: ["2.0.0"],
    verification_semantics: 8,
    census_digest: "sha-256:ATJJwOEiK-53ZZTsEzeEF3VKxU2rCQeFA48rl12kLO8",
    protocol_revisions: [1, 2, 3, 8, 9],
    transitions: @retained_transitions ++ @verification_contract_transitions
  }
  @compatibility @compatibility ++ [@verification_contract_release]

  @manifest_version 1
  @verification_semantics 8

  @typedoc "One recorded compatibility change between releases."
  @type transition :: %{
          required(:class) =>
            :admission
            | :verdict_narrowing
            | :resource_boundary
            | :typed_error
            | :error_code_change
            | :output_change,
          required(:direction) =>
            :green_to_red | :red_to_green | :crash_to_typed | :red_to_red | :green_to_green,
          required(:description) => binary(),
          optional(:operation) => binary(),
          optional(:witnesses) => [witness()]
        }

  @typedoc "Case IDs and exact normalized outcomes for named published baselines."
  @type witness :: %{
          required(:entry_point) => binary(),
          required(:baselines) => [binary()],
          required(:cases) => [binary()],
          required(:from) => binary(),
          required(:to) => binary(),
          optional(:outputs) => %{required(binary()) => term()}
        }

  @typedoc "One row of the compatibility table."
  @type release_row :: %{
          required(:package_versions) => [binary()],
          required(:verification_semantics) => pos_integer(),
          required(:census_digest) => binary(),
          required(:protocol_revisions) => [pos_integer()],
          required(:transitions) => [transition()]
        }

  @doc "The release manifest's schema version. New members never change it."
  @spec manifest_version() :: pos_integer()
  def manifest_version, do: @manifest_version

  @doc "The verification-semantics value this package implements. See the module doc."
  @spec verification_semantics() :: pos_integer()
  def verification_semantics, do: @verification_semantics

  @doc """
  The verification-semantics value of every released package.

  Each row lists package versions, their semantics value, the digest of
  their conformance corpus, the protocol revisions they verify, and the
  verdict changes since the previous row. Releases before the manifest
  existed are included as CAP's classification of what they already did;
  their published manifests are not rewritten.
  """
  @spec verification_semantics_history() :: [release_row()]
  def verification_semantics_history, do: @compatibility

  @doc """
  The compatibility table: one row per conformance corpus.

  One semantics value can span several rows. A release that adds cases
  without changing any verdict keeps the semantics value and adds a row with
  an empty `transitions` list. Each transition names its class, its
  direction and what changed. New rows name the case IDs and outcomes that
  must differ when replayed under the published baselines. The evidence is
  finite and covers the named inputs.
  """
  @spec compatibility() :: [release_row()]
  def compatibility, do: @compatibility
end
