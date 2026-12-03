# NU8 node acceptance and testnet runbook

The local fixture uses real zebrad processes, RPC, P2P handshakes, and block verification. It does not use public peers, preloaded databases, or an Equihash solver. Its PoW-disabled settings are **only** for a loopback fixture.

## Automated local acceptance

Build the assembled branch with the `zcash_unstable="nu8"` cfg. If your build already sets Rust flags, append the cfg using the same mechanism; don't replace those flags. With no existing `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS`:

```sh
RUSTFLAGS='--cfg zcash_unstable="nu8"' \
  cargo nextest run --locked -p zebrad --test zebrad-tests \
  -E 'test(/^integration::nu8::/)'
```

The tests run the same two-node scenario on genuinely configured Testnet and on Regtest. They:

1. Start with empty state and OS-assigned loopback P2P/RPC ports. On configured Testnet, submit the checked-in Testnet genesis block to node A only. Node B must obtain it from A. Regtest inserts its own genesis.
2. Generate to the pre-NU8 epoch, validate a template via proposal mode, submit it, and require both nodes to reach its exact hash. Genesis is the only checkpoint; these blocks are verified semantically.
3. Restart B from its own state without peers and build divergent branches beginning at NU8. Require a v7 coinbase in NU8 templates and submit those blocks via RPC. A has the longer branch.
4. Restart A from its own state and reconnect it to the still-running B. Require B to switch to A's activation block and then follow a newly submitted post-NU8 block without submitting anything to B.
5. Start an empty replacement observer and require it to fetch the winning chain through NU8 over P2P.

The activation fixture uses the synchronous non-finalized state backup debug option so a recently observed tip is on disk when a test child stops.

The separate `regtest_signed_spend` test mines a v7 coinbase to a deterministic test key and builds a v7 P2PKH spend with the pinned SDK. It checks rejection one block before maturity, rejection of a truncated transaction, and the specific `SIGHASH_ALL` error for a disallowed signature hash type. After maturity, it submits the valid spend to node A only, requires it to enter both mempools, and checks that B includes the exact transaction bytes in a valid block. Both nodes must remove the mined transaction from their mempools. It also checks the spend and resulting UTXOs after restarting B and rolling the block out and back in. This proves P2P transaction delivery, but does not distinguish unsolicited inventory gossip from mempool-crawler discovery. It uses the Regtest-only opt-in for unshielded coinbase spends; configured Testnet retains the shielding rule. The fixture key is public and must not be used on a shared network.

These tests do not demonstrate shielded non-coinbase transactions or PoW-enabled mining interoperability.

## Manual local configured Testnet

Keep the sample [`local-testnet.toml`](local-testnet.toml) on loopback. Set `ZEBRAD` to the absolute path to a NU8-enabled binary. Run each node from a different new working directory so the relative `state.cache_dir` paths cannot alias:

```sh
REPO="$PWD" # Run from the repository root.
LOCAL="$(mktemp -d)"
mkdir "$LOCAL/a" "$LOCAL/b"
cp "$REPO/zebrad/tests/nu8/local-testnet.toml" "$LOCAL/a/zebrad.toml"
cp "$LOCAL/a/zebrad.toml" "$LOCAL/b/zebrad.toml"
(cd "$LOCAL/a" && exec "$ZEBRAD" -c zebrad.toml start) >"$LOCAL/a.log" 2>&1 &
A_PID=$!
```

Read A's addresses from `Opened Zcash protocol endpoint at …` and `Opened RPC endpoint at …` in `a.log`. Set `A_P2P` and `A_RPC` to the corresponding `127.0.0.1:<port>` values. In B's config change `initial_testnet_peers = []` to a one-element array containing `A_P2P`, then launch B and read its RPC endpoint into `B_RPC`.

```sh
(cd "$LOCAL/b" && exec "$ZEBRAD" -c zebrad.toml start) >"$LOCAL/b.log" 2>&1 &
B_PID=$!

rpc() {
  curl --silent --show-error --fail-with-body --max-time 15 \
    --header 'Content-Type: application/json' \
    --data-binary "{\"jsonrpc\":\"1.0\",\"id\":\"nu8\",\"method\":\"$2\",\"params\":$3}" \
    "http://$1"
}

# Confirm B is connected to A before bootstrapping. Never submit the fixture to B.
rpc "$B_RPC" getpeerinfo '[]'
GENESIS="$(tr -d '[:space:]' < "$REPO/zebra-test/src/vectors/block-test-0-000-000.txt")"
rpc "$A_RPC" submitblock "[\"$GENESIS\"]"
rpc "$B_RPC" getblock '["0",0]'
```

Wait until B's `getblock` returns the genesis hex. `getblockchaininfo` alone is not proof that genesis was fetched: an empty node can report the configured genesis hash. Check every RPC for an absent or null `error`; stop and inspect logs if either node doesn't reach the expected state in two minutes.

```sh
rpc "$A_RPC" generate '[9]'
rpc "$A_RPC" getblockchaininfo '[]'
rpc "$A_RPC" getblocktemplate '[]'
rpc "$A_RPC" generate '[1]'
rpc "$A_RPC" getblock '["10",2]'
rpc "$B_RPC" getblock '["10",2]'
```

The template after block 9 should have height 10 and `coinbasetxn.data` beginning with `07000080` (the little-endian v7 header). After activation, the two block responses must have the same hash and a coinbase transaction with version 7. To rerun the restart/reorg scenario, use the automated test. Stop manual nodes with `kill -TERM "$B_PID" "$A_PID"` and keep the fixture logs for diagnosis.

## Joining an existing team-operated NU8 network

Do not repurpose the loopback fixture: its magic, schedule, subsidy settings, seed list, and disabled PoW are not a deployment profile. Obtain the team's exact experimental revisions and verify compatibility before connecting. The SDK and ZIP baseline for this branch are:

- librustzcash `a1c15b934debb68875ef7ab19a01249836a75eca`
- ZIP amendment `c235d3fd6bf735ad6d7aacf015167c25a6660207`

Obtain or confirm the following from the operator:

| Input | Role |
| --- | --- |
| Network name, four-byte wire magic, genesis hash and genesis block availability | Network identity and bootstrap. The magic must be distinct from public Testnet. |
| Seed hosts and P2P ports | Populate `initial_testnet_peers` with only peers for this chain. |
| Activation schedule, especially `NU8`, and exact branch/version identifiers | Nodes and miners must agree. A matching height alone is insufficient. |
| Checkpoints for the same chain | Use explicit checkpoints or an operator-supplied file. Leave NU8 blocks to semantic validation when demonstrating consensus compatibility. |
| Difficulty limit, PoW policy, target schedule, subsidy and funding streams, lockbox settings and NSM configuration | Do not copy local overrides. Omission can select public Testnet defaults. |
| Supported miner build, payout address, RPC endpoint and access policy | Keep RPC local or use the team's authenticated access arrangement. Keep each node's state and peer cache separate. |

Set `network = "Testnet"` and use `[network.testnet_parameters]` and its `activation_heights` table with those values. Start with a new state directory; don't reuse a cache from public Testnet or a different experimental chain. Check `getpeerinfo`, then compare genesis and successive `getblockhash` values against team checkpoints. Near activation, compare `getblockchaininfo` current/next branch IDs, and verify the exact NU8 block hash and its raw coinbase with another operator.

On a PoW-enabled network, `generate` and `generatetoaddress` are expected to reject requests. A miner must build a candidate from `getblocktemplate` using the matching NU8 format and commitments. While the candidate's parent is still the tip, send the full serialized block hex as `[{"mode":"proposal","data":"<block hex>"}]` to `getblocktemplate`; a null result means the proposal is valid, **not** that Equihash has been solved. Solve the header for the advertised target and submit the solved full block hex to `submitblock`. Check for a null result, then verify the resulting hash and height on both the local node and a peer. Use a fresh template if the parent changes.
