# Local end-to-end setup

## Prerequisites

- Rust stable (≥ 1.85): the workspace pins `rust-toolchain.toml`.
- Git.
- For the **live** path only: a buildable `btq-core` (C/C++ autotools). On
  macOS arm64:
  ```bash
  xcode-select --install
  brew install automake libtool boost pkg-config libevent
  ```

## One command

```bash
./scripts/e2e-local.sh
```

This script:

1. runs `scripts/setup-external.sh` to check out the pinned upstream revisions;
2. builds `btq-core` if `btqd` is not already present;
3. starts a `btqd` regtest node on port `28543`;
4. waits for RPC readiness;
5. runs `cargo test -p rgb-pq-e2e -- --nocapture --test-threads=1` with the node configured;
6. exercises Dilithium2 signing, NIA transfer and consignment acceptance with separate issuer and recipient wallets;
7. stops the node cleanly;
8. stores logs under `./run/e2e.log`;
9. exits non-zero on failure.

If the node cannot build or start, the script runs the offline flow and
reports its status. Live test failures exit non-zero.

The live tests share one node and `live_reorg_simulation` invalidates a
block, which is why they run with `--test-threads=1`:

| Test | Checks |
|---|---|
| `local_e2e_flow` | live Opret transfer plus the offline flow |
| `live_close_with_opret_commitment` | Dilithium2 close with the RGB Opret DBC and the RGB-PQ payload; the transfer is accepted only with the matching PQ seal proof |
| `live_p2mr_ret_commitment` | the same with a two-leaf P2MR-ret tree |
| `live_rejects_non_pq_seal_closures` | a `{Dilithium, OP_TRUE}` tree is closed on the node through both leaves; the resolver rejects each close as a PQ seal |
| `live_reorg_simulation` | the resolver reports `ClosedValid`, `Unconfirmed` after `invalidateblock`, then `ClosedValid` once the close is mined again |
| `live_dilithium_rotation` | a fresh Dilithium2 key owns a new P2MR output that is closed through its PQ leaf |

## Running the offline flow only

```bash
RGBPQ_SKIP_LIVE=1 ./scripts/e2e-local.sh
# or directly:
cargo run -p rgb-pq-e2e
```

## Running the live flow against an existing node

Use a disposable `btqd` regtest node with `-txindex=1`, `-fallbackfee=0.0001`,
`-acceptnonstdtxn=1` and `-datacarriersize=256`. The Opret test needs the node
to accept a standard RGB DBC and a seal-bound RGB-PQ payload in two OP_RETURN
outputs. The P2MR-ret test also exercises the old output's precommitment.
[P2MR-ret placement and RGB DBC](p2mr-ret-dbc.md)

```bash
RGBPQ_BTQ_RPC=http://127.0.0.1:28543 \
RGBPQ_BTQ_USER=btq \
RGBPQ_BTQ_PASS=btqpass \
RGBPQ_BTQ_CHAIN=bitcoin-quantum-regtest \
  cargo test -p rgb-pq-e2e -- --nocapture --test-threads=1
```

## Logs and artifacts

- Node data dir: `run/btq-regtest/`
- Run log: `run/e2e.log`
