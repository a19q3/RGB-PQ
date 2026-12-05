# P2MR-ret placement and RGB DBC

A general RGB transfer should place its P2MR-ret commitment in an output of
the transaction that closes the seal. The existing P2MR-ret construction
places a precommitment in the output being spent. It can prove what that
output committed to at creation time. [RGB single-use seals](https://black-paper.rgb.tech/consensus-layer/3.-client-side-validation/3.2.-single-use-seals)

## What an old output can commit to

The old output's SegWit v2 witness program is the root of the PQ spend leaf
and an unspendable leaf carrying the chain ID and expected MPC. The resolver
reconstructs that root from both leaves, checks inclusion against the root
on chain, and checks that the closing transaction consumes the outpoint.

An old-output precommitment fixes the future transition when creating the
seal. Later changes to the recipient, allocation or batch normally change
the bundle ID or MPC. A straightforward NIA transfer can also be circular.
The issuance seal includes the funding txid, which contributes to the
genesis and the transition's input reference. Those identifiers determine
the MPC that would have to be embedded in the funding transaction before
its txid could be computed.

## What a closing output must prove

RGB validates the MPC proof for the contract ID and bundle ID and checks
the DBC against the transaction spending the previous assignment. The
pinned validator selects the first applicable OP_RETURN or P2TR output and
recognizes Opret and Tapret. The P2MR-ret live test exercises the old-output
precommitment with a fixture MPC and uses a standard Opret DBC for the
actual RGB transfer. [Pinned RGB validator](https://github.com/rgb-protocol/rgb-consensus/blob/6dc95fa4c1a21dc3f1f9746932666cbd7793f765/src/validation/validator.rs#L433-L492)

For a future P2MR DBC, specify one deterministic commitment location in
the closing transaction and unambiguous rules for transactions containing
OP_RETURN, P2TR and P2MR outputs together. A proof should open the canonical
commitment leaf for the convolved MPC and reconstruct the selected output's
SegWit v2 root. A restricted tree shape with fixed leaf placement is a
starting point. An inclusion path in an arbitrary tree proves membership
and leaves uniqueness of the commitment unresolved. [RGB DBC](https://docs.rgb.info/commitment-layer/deterministic-bitcoin-commitments-dbc)

When the same closing transaction creates the recipient seal, use an RGB
witness-relative output reference so the transition can be committed before
the final txid is known. Finalize the commitment before signing the closing
transaction. Before proposing a new DBC method and proof encoding upstream,
test wrong MPCs, alternative branches, mixed commitment locations and
multi-contract batches against the deterministic selection rule.
Keep the existing Opret DBC for RGB consignment validation in the meantime.
[RGB seal definitions](https://github.com/rgb-protocol/rgb-consensus/blob/6dc95fa4c1a21dc3f1f9746932666cbd7793f765/src/seals/txout/blind.rs#L174-L183)
