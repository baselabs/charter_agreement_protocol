# Requirements matrix

CAP never authorizes.

GENERATED from `CharterAgreementProtocol.RequirementMap` — do not edit by
hand. `mix conformance.verify` checks this render is fresh and that
coverage is bidirectional: every requirement carries evidence, and every
corpus cell and named source mutation is bound to at least one
requirement. Regenerate with `mix run scripts/render_requirements.exs`.

## Bound evidence

- Requirements: 126
- Corpus cells: 123
- Named mutations: 106

## Requirements

### CAP-INSPECTION-provenance

- Corpus: `receipt.inspect:valid`, `receipt.inspect:signature_invalid`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`
- Mutation: `inspection-signature-bypass`

### CAP-INSPECTION-signed-bytes

- Corpus: `receipt.inspect:valid`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`
- Mutation: `inspection-payload-digest-drift`

### CAP-INSPECTION-grant-digest

- Corpus: `receipt.inspect:valid`, `receipt.inspect:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`
- Mutation: `inspection-grant-comparison-bypass`

### CAP-INSPECTION-governing-agreement

- Corpus: `receipt.inspect:valid`, `receipt.inspect:chain_fork`, `receipt.inspect:terminated`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`
- Mutation: `inspection-governing-differences-drop`

### CAP-DESCRIPTOR-signer-scopes

- Corpus: `party_descriptor.verify:valid`, `party_descriptor.verify:invalid_constraint`, `party_descriptor.verify:unknown_member`, `descriptor_chain.verify:chain_invalid`, `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.SignerScopeTest`
- Mutation: `scope-successor-kind-bypass`

### CAP-SCOPE-artifact-facts

- Corpus: `acceptance.verify:valid`, `termination.verify:valid`, `receipt.verify:valid`
- Gate: `CharterAgreementProtocol.SignerScopeTest`
- Mutation: `scope-artifact-kind-bypass`

### CAP-SCOPE-vote-credit

- Corpus: `chain.verify:valid`, `governing_revision:terminated`
- Gate: `CharterAgreementProtocol.SignerScopeTest`
- Mutation: `scope-assignment-assent-bypass`
- Mutation: `scope-termination-count-bypass`

### CAP-SCOPE-producer-refusal

- Corpus: `signing.prepare:valid`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.SignerScopeTest`
- Mutation: `scope-receipt-preparation-bypass`

### CAP-QUORUM-roster-and-votes

- Corpus: `charter_revision.decode:valid`, `charter_revision.decode:invalid_constraint`, `chain.verify:valid`, `chain.verify:chain_invalid`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-CHAIN-accepted-predecessor

- Corpus: `chain.verify:valid`, `chain.verify:chain_invalid`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-QUORUM-termination-grouping

- Corpus: `governing_revision:precedence_selection`, `governing_revision:terminated`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-ASSIGNMENT-declared-positions

- Corpus: `chain.verify:valid`, `chain.verify:chain_invalid`, `charter_revision.decode:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-ASSIGNMENT-assent

- Corpus: `chain.verify:valid`, `acceptance.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-ASSIGNMENT-signing

- Corpus: `signing.prepare:valid`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-ASSIGNMENT-receipt-owner

- Corpus: `receipt.verify:valid`, `receipt.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-DESCRIPTOR-commitment-member

- Corpus: `party_descriptor.verify:unknown_member`, `party_descriptor.verify:valid`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-DESCRIPTOR-commitment-emission

- Corpus: `signing.prepare:valid`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-DESCRIPTOR-key-thumbprint

- Corpus: `descriptor_publication.verify:valid`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`
- Mutation: `next-key-algorithm-omitted`
- Mutation: `next-key-id-included`

### CAP-DESCRIPTOR-distinct-key-material

- Corpus: `party_descriptor.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-DESCRIPTOR-complete-key-set

- Corpus: `descriptor_publication.verify:valid`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`
- Mutation: `next-key-prefix-dropped`
- Mutation: `next-key-retired-included`

### CAP-DESCRIPTOR-opening-revision

- Corpus: `party_descriptor.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`
- Mutation: `next-key-downgrade-accepted`

### CAP-DESCRIPTOR-complete-key-opening

- Corpus: `party_descriptor.verify:invalid_constraint`, `descriptor_chain.verify:chain_invalid`, `descriptor_chain.verify:descriptor_fork`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`
- Mutation: `next-key-opening-skip`

### CAP-PUBLICATION-closed-document

- Corpus: `descriptor_publication.verify:invalid_type`, `descriptor_publication.verify:unknown_member`, `descriptor_publication.verify:non_canonical_bytes`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-PUBLICATION-coordinate-grammar

- Corpus: `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-PUBLICATION-bounded-history

- Corpus: `descriptor_publication.verify:maximum_plus_one`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-PUBLICATION-content-digest

- Corpus: `descriptor_publication.verify:valid`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-PUBLICATION-history-order

- Corpus: `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-PUBLICATION-verify-history

- Corpus: `descriptor_publication.verify:signature_invalid`, `descriptor_publication.verify:profile_revision_outside`, `descriptor_publication.verify:profile_algorithm_outside`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`
- Mutation: `publication-history-profile-skip`

### CAP-PUBLICATION-profile-revision

- Corpus: `descriptor_publication.verify:profile_revision_outside`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-PUBLICATION-party-binding

- Corpus: `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-PUBLICATION-linear-history

- Corpus: `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`
- Mutation: `publication-selects-fork`

### CAP-PUBLICATION-next-head

- Corpus: `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`

### CAP-PUBLICATION-direct-pair

- Corpus: `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`
- Mutation: `publication-link-skip`

### CAP-PUBLICATION-effective-order

- Corpus: `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.DescriptorPublicationTest`
- Mutation: `publication-effective-order-skip`

### CAP-CHAIN-repair-acceptance

- Corpus: `governing_revision:precedence_selection`
- Gate: `CharterAgreementProtocol.Conformance.RunnerReportCliTest`

### CAP-CHAIN-termination-time-precision

- Corpus: `governing_revision:terminated`, `receipt.verify:terminated`
- Gate: `CharterAgreementProtocol.Conformance.RunnerReportCliTest`

### CAP-CHAIN-termination-equal-instants

- Corpus: `governing_revision:terminated`
- Gate: `CharterAgreementProtocol.Conformance.RunnerReportCliTest`

### CAP-CONFORMANCE-source-identity

- Corpus: `receipt.verify:valid`
- Gate: `CharterAgreementProtocol.Conformance.RunnerReportCliTest`

### CAP-CONFORMANCE-full-corpus

- Corpus: `governing_revision:precedence_selection`
- Gate: `CharterAgreementProtocol.Conformance.RunnerReportCliTest`

### CAP-CONFORMANCE-limited-corpus

- Corpus: `party_descriptor.verify:valid`, `signing.prepare:valid`
- Gate: `CharterAgreementProtocol.CapabilityLaneTest`

### CAP-SIGNING-declared-key-preparation

- Corpus: `signing.prepare:valid`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`

### CAP-SIGNING-emission-pairs

- Corpus: `signing.prepare:valid`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.SigningInputTest`
- Mutation: `signing-legacy-emission-pair-relaxed`

### CAP-SIGNING-declared-key-refusal

- Corpus: `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`

### CAP-SIGNING-declared-key-snapshot

- Corpus: `signing.prepare:valid`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`

### CAP-RECEIPT-partial-view

- Corpus: `receipt.verify:valid`, `receipt.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Conformance.RunnerReportCliTest`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-CONFORMANCE-runner-inputs

- Corpus: `base64url.decode:invalid_type`, `json.decode:invalid_type`, `canonicalization.encode:invalid_type`, `digest.hash:invalid_type`, `schema.validate:invalid_type`, `party_descriptor.verify:invalid_type`, `descriptor_chain.verify:invalid_type`, `descriptor_publication.verify:invalid_type`, `charter_revision.decode:invalid_type`, `acceptance.verify:invalid_type`, `acceptance.equivocation:invalid_type`, `termination.verify:invalid_type`, `chain.verify:invalid_type`, `chain.verify_profile:invalid_type`, `governing_revision:invalid_type`, `receipt.verify:invalid_type`, `receipt.decode:invalid_type`, `receipt.inspect:invalid_type`, `signing.prepare:invalid_type`
- Gate: `CharterAgreementProtocol.Conformance.RunnerPropertyTest`
- Mutation: `runner-null-axis-default`

### CAP-CONFORMANCE-number-tokens

- Corpus: `signing.prepare:invalid_type`, `chain.verify_profile:invalid_type`
- Gate: `CharterAgreementProtocol.Conformance.CaseJsonTest`
- Mutation: `case-float-token-collapse`

### CAP-JSON-integer-claims

- Corpus: `signing.prepare:invalid_type`, `party_descriptor.verify:invalid_type`, `acceptance.verify:invalid_type`, `termination.verify:invalid_type`, `receipt.verify:invalid_type`, `charter_revision.decode:invalid_type`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`

### CAP-JSON-check-order

- Corpus: `json.decode:invalid_type`
- Gate: `CharterAgreementProtocol.Conformance.RunnerPropertyTest`
- Mutation: `json-syntax-before-container-limits`

### CAP-CHAIN-check-order

- Corpus: `chain.verify:invalid_type`, `chain.verify:chain_invalid`, `signing.prepare:invalid_type`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`
- Gate: `CharterAgreementProtocol.Conformance.RunnerPropertyTest`
- Mutation: `chain-empty-before-set-checks`

### CAP-SIGNING-retained-input-totality

- Corpus: `signing.prepare:invalid_type`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-retained-envelope-guard-skip`
- Mutation: `signing-retained-list-guard-skip`
- Mutation: `signing-retained-lineage-guard-skip`
- Mutation: `signing-retained-shape-skip`
- Mutation: `termination-context-code-revert`
- Mutation: `termination-lineage-code-revert`
- Mutation: `acceptance-lineage-code-revert`
- Mutation: `retained-revision-fields-skip`

### CAP-SIGNING-prepare-order

- Corpus: `signing.prepare:invalid_type`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-limits-order-skip`
- Mutation: `signing-profile-order-skip`
- Mutation: `signing-context-type-skip`
- Mutation: `runner-option-member-code-revert`

### CAP-SIGNING-caller-limits

- Corpus: `signing.prepare:exact_bound`, `signing.prepare:maximum_plus_one`, `receipt.verify:maximum_plus_one`, `receipt.inspect:maximum_plus_one`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-build-default-limits`
- Mutation: `signing-set-limits-skip`
- Mutation: `signing-finish-default-limits`
- Mutation: `receipt-caller-limits-skip`

### CAP-SIGNING-key-shape

- Corpus: `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-key-shape-skip`
- Mutation: `signing-strict-point-skip`
- Mutation: `ed25519-list-only-admission`

### CAP-SIGNING-snapshot-membership

- Corpus: `signing.prepare:valid`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Gate: `CharterAgreementProtocol.Conformance.CorpusTest`
- Mutation: `signing-snapshot-match-skip`
- Mutation: `signing-receipt-first-key-only`

### CAP-SIGNING-set-context

- Corpus: `signing.prepare:chain_invalid`, `signing.prepare:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-unheld-code-collapse`
- Mutation: `signing-termination-code-collapse`
- Mutation: `signing-refusal-skip`

### CAP-SIGNING-set-profile

- Corpus: `signing.prepare:valid`, `signing.prepare:profile_algorithm_outside`, `signing.prepare:profile_revision_outside`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-set-profile-skip`
- Mutation: `signing-set-profile-narrow`
- Mutation: `signing-termination-profile-skip`

### CAP-SIGNING-runtime-support

- Corpus: `signing.prepare:valid`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-runtime-support-invert`
- Mutation: `signing-runtime-cache-skip`
- Mutation: `provider-runtime-query-rescue-skip`
- Mutation: `provider-known-answer-rescue-skip`
- Mutation: `provider-library-query-rescue-skip`

### CAP-SIGNING-shared-preparation

- Corpus: `signing.prepare:valid`, `signing.prepare:chain_invalid`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-shared-prepare-skip`

### CAP-SIGNING-finish-verification

- Corpus: `signing.prepare:valid`
- Gate: `CharterAgreementProtocol.Architecture.PreSignCheckTest`
- Mutation: `signing-finish-verify-skip`
- Mutation: `signing-finish-reproduction-skip`

### CAP-CANONICALIZATION-ecmascript-number

- Corpus: `canonicalization.encode:valid`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`
- Mutation: `jcs-number-defeat`

### CAP-BASE64URL-unpadded-only

- Corpus: `base64url.decode:invalid_encoding`
- Gate: `CharterAgreementProtocol.Architecture.ConstantTimeCompareShapeTest`
- Mutation: `padding-acceptance`

### CAP-DIGEST-domain-separation

- Corpus: `digest.hash:valid`
- Gate: `CharterAgreementProtocol.Architecture.PortfolioIdentityCensusTest`
- Mutation: `separator-collapse`

### CAP-SCHEMA-closed-members

- Corpus: `schema.validate:unknown_member`, `acceptance.verify:unknown_member`, `termination.verify:unknown_member`, `receipt.verify:unknown_member`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`
- Mutation: `unknown-member-acceptance`

### CAP-PARTY-DESCRIPTOR-signature-required

- Corpus: `party_descriptor.verify:signature_invalid`
- Gate: `CharterAgreementProtocol.Architecture.SigningBoundaryTest`
- Mutation: `chain-signature-skip`

### CAP-DIGEST-equality-required

- Corpus: `digest.hash:digest_mismatch`
- Gate: `CharterAgreementProtocol.Architecture.ConstantTimeCompareShapeTest`
- Mutation: `digest-equality-skip`

### CAP-REVISION-fail-closed

- Corpus: `party_descriptor.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.AlgorithmNameAgilityTest`
- Mutation: `alg-binding-defeat`

### CAP-ALG-registry-binding

- Corpus: `party_descriptor.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.AlgorithmNameAgilityTest`
- Mutation: `alg-binding-defeat`

### CAP-ALG-mldsa-registry-rows

- Corpus: `party_descriptor.verify:valid`, `chain.verify:valid`
- Gate: `CharterAgreementProtocol.Architecture.AlgorithmNameAgilityTest`
- Mutation: `mldsa-binding-defeat`

### CAP-RELEASE-historical-certification

- Corpus: `chain.verify_profile:profile_narrow_valid`
- Gate: `CharterAgreementProtocol.Architecture.ProfileContractTest`

### CAP-PROFILE-admission-axes

- Corpus: `chain.verify_profile:profile_algorithm_outside`, `chain.verify_profile:profile_revision_outside`
- Gate: `CharterAgreementProtocol.Architecture.ProfileContractTest`
- Mutation: `profile-gate-defeat`
- Mutation: `profile-revision-gate-defeat`

### CAP-PROFILE-context-admission

- Corpus: `party_descriptor.verify:profile_algorithm_outside`, `party_descriptor.verify:profile_revision_outside`, `acceptance.verify:profile_algorithm_outside`, `acceptance.verify:profile_revision_outside`, `termination.verify:profile_algorithm_outside`, `termination.verify:profile_revision_outside`, `receipt.verify:profile_algorithm_outside`, `receipt.verify:profile_revision_outside`
- Gate: `CharterAgreementProtocol.Architecture.ContextProfileTest`
- Mutation: `context-descriptor-profile-skip`
- Mutation: `context-revision-profile-skip`
- Mutation: `context-order-swapped`
- Mutation: `termination-descriptor-profile-skip`
- Mutation: `chain-receipt-context-profile-skip`
- Mutation: `chain-receipt-admission-skip`
- Mutation: `predecessor-profile-code-swallowed`
- Mutation: `termination-order-swapped`
- Mutation: `descriptor-admission-before-key-skip`
- Mutation: `revision-only-receipt-profile-skip`

### CAP-PROFILE-narrow-verification

- Corpus: `chain.verify_profile:profile_narrow_valid`, `party_descriptor.verify:profile_narrow_valid`, `acceptance.verify:profile_narrow_valid`, `termination.verify:profile_narrow_valid`, `receipt.verify:profile_narrow_valid`
- Gate: `CharterAgreementProtocol.Architecture.ProfileContractTest`

### CAP-DESCRIPTOR-timestamp-floor

- Corpus: `party_descriptor.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.EffectiveFromContractTest`

### CAP-PARTY-DESCRIPTOR-key-grammar-gate

- Corpus: `party_descriptor.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.AlgorithmNameAgilityTest`
- Mutation: `mldsa-key-grammar-gate-defeat`

### CAP-SIGNATURE-mldsa-lengths

- Corpus: `party_descriptor.verify:signature_invalid`
- Gate: `CharterAgreementProtocol.Architecture.AlgorithmNameAgilityTest`

### CAP-SIGNATURE-ed25519-verification

- Corpus: `acceptance.verify:signature_invalid`, `party_descriptor.verify:signature_invalid`, `party_descriptor.verify:valid`
- Gate: `CharterAgreementProtocol.Architecture.SigningBoundaryTest`
- Mutation: `ed25519-defeat`
- Mutation: `ed25519-list-only-admission`
- Mutation: `ed25519-r-check-skip`
- Mutation: `ed25519-canonical-y-skip`
- Mutation: `ed25519-native-power-skip`

### CAP-COMPACT-JWS-type-isolation

- Corpus: `termination.verify:signature_invalid`, `party_descriptor.verify:unknown_member`
- Gate: `CharterAgreementProtocol.Architecture.PortfolioIdentityCensusTest`
- Mutation: `typ-confusion`

### CAP-TERMINATION-reason-closed

- Corpus: `termination.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`
- Mutation: `reason-code-uncheck`

### CAP-CHAIN-highest-precedence

- Corpus: `governing_revision:precedence_selection`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`
- Mutation: `precedence-lowest`

### CAP-FACTS-union-complete

- Corpus: `receipt.verify:valid`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`
- Mutation: `facts-union-suppression`

### CAP-CHAIN-fork-topology

- Corpus: `chain.verify:chain_fork`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`
- Mutation: `fork-topology-suppressed`

### CAP-CHAIN-contested-refusal

- Corpus: `receipt.verify:chain_fork`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`
- Mutation: `contested-tie-resolved`

### CAP-ACCEPTANCE-exact-claims

- Corpus: `acceptance.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`
- Mutation: `acceptance-claims-mismatch-accept`

### CAP-PARTY-DESCRIPTOR-predecessor-binding

- Corpus: `descriptor_chain.verify:chain_invalid`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`
- Mutation: `prev-binding-skip`

### CAP-RECEIPT-revision-number-match

- Corpus: `receipt.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`
- Mutation: `receipt-number-crosscheck-skip`

### CAP-RECEIPT-conflict-visible

- Corpus: `receipt.verify:chain_fork`
- Gate: `CharterAgreementProtocol.ReceiptTest`
- Gate: `CharterAgreementProtocol.Architecture.TermEvaluationVocabularyTest`
- Mutation: `receipt-conflict-silenced`

### CAP-ACCEPTANCE-equivocation-refusal

- Corpus: `acceptance.equivocation:equivocation`
- Gate: `CharterAgreementProtocol.Architecture.SigningBoundaryTest`
- Mutation: `equivocation-guard-removed`

### CAP-SIGNING-branch-freshness

- Corpus: `descriptor_chain.verify:descriptor_fork`
- Gate: `CharterAgreementProtocol.Architecture.SigningBoundaryTest`
- Mutation: `stale-branch-guard-removed`

### CAP-PARTY-DESCRIPTOR-superseded-visible

- Corpus: `descriptor_chain.verify:descriptor_superseded`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`
- Mutation: `superseded-descriptor-silent-accept`

### CAP-CHAIN-supersession-applied

- Corpus: `chain.verify:supersession`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`
- Mutation: `supersession-ignore`

### CAP-CONFORMANCE-expectations-bound

- Corpus: `base64url.decode:valid`
- Gate: `CharterAgreementProtocol.Architecture.ReleaseGateTest`
- Mutation: `corpus-expectation-flip`

### CAP-ACCEPTANCE-valid-pairing

- Corpus: `acceptance.verify:valid`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`

### CAP-BASE64URL-exact-boundary

- Corpus: `base64url.decode:exact_bound`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-CANONICALIZATION-noncanonical-rejected

- Corpus: `canonicalization.encode:non_canonical_bytes`, `canonicalization.encode:invalid_encoding`, `canonicalization.encode:invalid_type`, `charter_revision.decode:non_canonical_bytes`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`
- Mutation: `revision-canonical-bytes-skip`

### CAP-CHAIN-valid-topology

- Corpus: `chain.verify:valid`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`

### CAP-CHARTER-REVISION-valid-genesis

- Corpus: `charter_revision.decode:valid`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`

### CAP-CHARTER-REVISION-closed-members

- Corpus: `charter_revision.decode:unknown_member`, `charter_revision.decode:extension_unknown_critical`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-CHARTER-REVISION-claim-constraints

- Corpus: `charter_revision.decode:invalid_constraint`, `charter_revision.decode:invalid_type`, `charter_revision.decode:missing_required`, `charter_revision.decode:invalid_cardinality`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-DESCRIPTOR-CHAIN-signature-required

- Corpus: `descriptor_chain.verify:signature_invalid`
- Gate: `CharterAgreementProtocol.Architecture.SigningBoundaryTest`

### CAP-DIGEST-bytes-only

- Corpus: `digest.hash:invalid_type`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-JSON-decoder-closed-grammar

- Corpus: `json.decode:valid`, `json.decode:invalid_type`, `json.decode:invalid_encoding`, `charter_revision.decode:invalid_encoding`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-JSON-number-boundaries

- Corpus: `json.decode:exact_bound`, `json.decode:boundary_near`, `json.decode:maximum_plus_one`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-PARTY-DESCRIPTOR-valid-genesis

- Corpus: `party_descriptor.verify:valid`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`

### CAP-RECEIPT-signature-required

- Corpus: `receipt.verify:signature_invalid`
- Gate: `CharterAgreementProtocol.Architecture.SigningBoundaryTest`

### CAP-RECEIPT-outcome-indeterminate

- Corpus: `receipt.verify:outcome_indeterminate`, `receipt.verify:valid`
- Gate: `CharterAgreementProtocol.Architecture.TermEvaluationVocabularyTest`

### CAP-RECEIPT-extension-roundtrip

- Corpus: `receipt.verify:extension_optional_roundtrip`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`

### CAP-SCHEMA-valid-decode

- Corpus: `schema.validate:valid`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-SCHEMA-constraint-closed

- Corpus: `schema.validate:invalid_constraint`, `schema.validate:invalid_type`, `schema.validate:invalid_cardinality`, `schema.validate:missing_required`, `schema.validate:maximum_plus_one`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-TERMINATION-valid-notice

- Corpus: `termination.verify:valid`
- Gate: `CharterAgreementProtocol.Architecture.FactsConstructionTest`

### CAP-ACCEPTANCE-EQUIVOCATION-pairing-required

- Corpus: `acceptance.equivocation:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.SigningBoundaryTest`

### CAP-CHAIN-input-nonempty

- Corpus: `chain.verify:chain_invalid`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`

### CAP-CHAIN-artifact-set-bounds

- Corpus: `chain.verify:exact_bound`, `chain.verify:maximum_plus_one`, `chain.verify:invalid_type`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`
- Mutation: `artifact-set-bytes-ceiling-skip`

### CAP-CHAIN-distinct-parties

- Corpus: `charter_revision.decode:invalid_constraint`, `chain.verify:chain_invalid`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`
- Mutation: `distinct-descriptors-skip`
- Mutation: `party-histories-skip`
- Mutation: `two-party-history-count-relaxed`

### CAP-CHAIN-termination-closes

- Corpus: `governing_revision:terminated`, `receipt.verify:terminated`
- Gate: `CharterAgreementProtocol.Architecture.ChainRoutingShapeTest`
- Mutation: `termination-close-ignored`

### CAP-EXTENSION-envelope-closed

- Corpus: `charter_revision.decode:extension_invalid`, `receipt.verify:extension_invalid`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-PARTY-DESCRIPTOR-decode-shape

- Corpus: `party_descriptor.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-COMPACT-JWS-envelope-well-formed

- Corpus: `party_descriptor.verify:invalid_encoding`, `receipt.verify:invalid_encoding`
- Gate: `CharterAgreementProtocol.Architecture.PublicContractCoverageTest`

### CAP-DESCRIPTOR-possession

- Corpus: `party_descriptor.verify:valid`, `party_descriptor.verify:signature_invalid`
- Gate: `CharterAgreementProtocol.VerificationContractTest`
- Mutation: `possession-transcript-unbound`

### CAP-DESCRIPTOR-revision-floor

- Corpus: `descriptor_chain.verify:chain_invalid`, `descriptor_publication.verify:valid`
- Gate: `CharterAgreementProtocol.VerificationContractTest`

### CAP-DESCRIPTOR-checkpoint

- Corpus: `descriptor_chain.verify:chain_invalid`, `descriptor_publication.verify:invalid_constraint`
- Gate: `CharterAgreementProtocol.VerificationContractTest`

### CAP-CHAIN-descriptor-contest

- Corpus: `descriptor_chain.verify:descriptor_fork`
- Gate: `CharterAgreementProtocol.VerificationContractTest`

### CAP-CHAIN-expected-revision

- Corpus: `chain.verify:chain_invalid`
- Gate: `CharterAgreementProtocol.VerificationContractTest`

### CAP-RECEIPT-claims-decode

- Corpus: `receipt.decode:valid`, `receipt.decode:invalid_encoding`
- Gate: `CharterAgreementProtocol.ReceiptTest`

### CAP-RECEIPT-issuer-time

- Corpus: `receipt.verify:valid`
- Gate: `CharterAgreementProtocol.VerificationContractTest`

### CAP-FACTS-envelope-digest

- Corpus: `receipt.decode:valid`, `receipt.inspect:valid`
- Gate: `CharterAgreementProtocol.VerificationContractTest`
