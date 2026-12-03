# ZIP 248 consensus rules

Version 7 transactions are enabled on experimental NU8 networks. NU8 also
accepts versions 5 and 6 with the active branch ID. It does not re-enable v4.

Zebra uses the [ZIP 248 draft][] matching the [pinned SDK][]. The SDK interprets
the wire bytes and calculates identifiers and signature digests. Zebra checks
the transaction against the active network, the outputs being spent, and the
block and its parent. Each layer must enforce its rules even when a later layer
also checks the same invariant.

[ZIP 248 draft]: https://github.com/zcash/zips/blob/c235d3fd6bf735ad6d7aacf015167c25a6660207/zips/zip-0248.rst
[pinned SDK]: https://github.com/zcash/librustzcash/tree/a1c15b934debb68875ef7ab19a01249836a75eca

| Rules | Enforcement | Regression tests |
| --- | --- | --- |
| Canonical framing, maps sorted without duplicates, canonical field encodings and lengths, zero deltas omitted, variant agreement, required effecting and authorizing bundles | SDK `read_and_validate_v7` at the `zebra-chain` deserialization boundary | `full_validator_rejects_unsupported_and_noncanonical_wire_entries`, `coinbase_vector_round_trips_and_matches_pinned_digests` |
| Registered and activated bundle/variant pairs, permitted map columns, no retained unsupported data, no ZIP 233 bundle | SDK full-validator decode and typed v7 consensus rules | `full_validator_rejects_unsupported_and_noncanonical_wire_entries` and the SDK's `TransactionBytes::validate_v7` tests |
| Input/output conditions and bundle flags; coinbase spends prohibited, Orchard coinbase prohibited, Orchard cross-address and inflows prohibited | SDK typed rules, also checked by common transaction verification along with the inherited Orchard and Ironwood rules | SDK `TransactionBytes::validate_v7` tests, `v7_coinbase_placement_and_block_context` |
| Balanced delta map, fee signs, matching shielded deltas, coinbase delta relative to its declared amounts | SDK typed v7 rules at decode and in `check_common_consensus_rules` for locally constructed transactions | SDK `TransactionBytes::validate_v7` tests, `v7_mixed_block_gross_fees_and_negative_coinbase_delta` |
| NU8 activation, matching branch ID, expiry and finality, including cached mempool transactions | Common transaction rules, `check_block_context_rules`, and verification epochs; the cache also matches witnessed transaction identity | `nu8_epoch_prevents_reuse_across_activation_and_rewind`, `eligible_hits_recheck_expiry_height_and_lock_time`, `v7_coinbase_placement_and_block_context` |
| Transparent input/output difference uses actual spent UTXOs; a non-coinbase's explicit fee must equal the value remaining after balancing its actual bundle flows | `ValueBalance::transaction_fee` in both transaction services and again with the contextual chain's UTXOs when computing pool changes | `v7_mixed_block_gross_fees_and_negative_coinbase_delta` |
| Executed transparent signature operations require `SIGHASH_ALL`; v7 shielded proofs and per-input and binding signatures must validate | `zebra-script` selects the v7 interpreter rule; consensus dispatches the prepared SDK contexts to Sapling, Orchard and Ironwood verifiers | `checksig_rejects_non_all_even_when_a_false_result_would_pass`, `multisig_checks_candidates_skipped_after_an_early_failure`, and SDK `zakura_vectors_match_byte_and_typed_digests_and_all_signatures` |
| Exactly one coinbase in first position; encoded height and expiry match the block; the height is one more than the parent | `coinbase_is_first`, `check_block_context_rules` and the state's contextual height check | `v7_coinbase_placement_and_block_context`, `test_sequential_height_check` |
| Coinbase fee delta equals gross aggregate fees across transaction formats; apply the ZIP 235 floor once per block, allowing a negative coinbase delta | Semantic fee aggregation and `subsidy::miner_fees_are_valid`; state uses the same payout checks when reissuance is active | `v7_mixed_block_gross_fees_and_negative_coinbase_delta` |
| Exact subsidy and deferred deposit, prescribed funding outputs and lockbox disbursements; NSM-funded issuance uses the exact parent | Shared subsidy and payout checks, invoked in semantic verification before reissuance and in contextual state from reissuance | `v7_coinbase_uses_parent_subsidy_and_rewinds_pools`, `reserve_funded_payouts_follow_reissuance_and_parent` |
| Mature and unspent prevouts, no repeated nullifiers, active anchors, inherited script and shielded resource limits | Existing transaction, block and contextual state checks on interpreted bundles, including on the mempool reuse path | `reject_immature_coinbase_utxo_spend`, `reject_duplicate_orchard_nullifiers_in_block`, `check_sapling_anchors`, `reused_signature_operations_count_toward_the_block_limit` |
| NU8 blocks cannot bypass semantic checks through checkpoint sync | `init_checkpoint_list` excludes NU8 and later blocks from checkpoint sync and the startup audit; network parameter validation requires historical checkpoint coverage before NU8 | `checkpoint_sync_and_startup_audit_stop_before_nu8` |

The v7 delta map is a transaction accounting structure, not a set of chain
balances. Chain pool changes use actual transparent and shielded transfers. The
deferred pool and the NSM reserve are updated separately. ZIP 235's fee
contribution does not activate the registered ZIP 233 bundle.

The wire codec preserves full nonzero `u32` coinbase heights, but consensus
still uses Zebra's supported chain height range. The smaller expiry limit for
non-coinbase transactions is not a limit on the encoded v7 coinbase height.
