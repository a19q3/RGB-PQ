use std::time::{SystemTime, UNIX_EPOCH};

use amplify::confinement::{NonEmptyOrdMap, NonEmptyVec};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::script::Builder;
use bitcoin::{Amount, OutPoint, Transaction, TxOut, Witness};
use rgb_pq_chain::BtqRpcClient;
use rgb_pq_commit::{
    build_p2mr_ret_tree_for_seal, compute_tapbranch_hash, embed_opret_commitment, tree_json,
    MpcCommitment,
};
use rgb_pq_core::{CommitmentError, InvalidSealCloseReason};
use rgb_pq_resolver::{BtqWitnessResolver, SealResolver, SealState};
use rgb_pq_rgb::{
    accept_pq_transfer, chain_net_for, issue_and_import, load_nia_kit, transfer_nia_btq,
    DemoAssetSpec, PqSealProof,
};
use rgb_pq_seal::{BtqOutpoint, BtqP2mrSeal, CommitmentLocator, PqSigAlgo};
use rgb_pq_tx::commit::append_opret_commitment;
use rgb_pq_tx::{compute_tapleaf_hash, seal_from_p2mr, single_leaf_tree, BtqTxOps};
use rgbcore::commit_verify::{mpc, CommitId, TryCommitVerify};
use rgbcore::validation::ValidationConfig;
use rgbcore::{KnownTransition, Operation, OutputSeal, TransitionBundle};
use rgbstd::containers::{Fascia, PubWitness, SealWitness};
use rgbstd::persistence::{ContractStateRead, Stock};
use serde_json::json;

/// Close a Dilithium2 P2MR seal and accept the RGB transfer on the recipient.
/// The close carries both the RGB Opret DBC and the RGB-PQ seal-bound payload.
pub fn run_live_flow(client: &mut BtqRpcClient) -> usize {
    run_transfer(client, None)
}

/// Exercise the original P2MR-ret precommitment alongside a Dilithium2 RGB
/// transfer. The RGB consignment uses its own Opret DBC in the spending tx.
pub fn run_live_p2mr_ret_flow(client: &mut BtqRpcClient) -> usize {
    run_transfer(client, Some([0xb9; 32]))
}

fn run_transfer(client: &mut BtqRpcClient, precommitment: Option<MpcCommitment>) -> usize {
    let mut steps = 0;
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let recipient_wallet = format!("rgbpq-recipient-{suffix}");
    create_wallet(client, &recipient_wallet);
    let (_, recipient_leaf) = BtqTxOps::new(client)
        .new_dilithium_pkh_leaf()
        .expect("recipient Dilithium2 key");
    let recipient = client
        .call("getnewp2mraddress", &[single_leaf_tree(&recipient_leaf)])
        .expect("recipient P2MR address");
    let recipient_address = recipient["address"].as_str().expect("recipient address");
    let recipient_script = recipient["scriptPubKey"]
        .as_str()
        .expect("recipient scriptPubKey");

    create_wallet(client, &format!("rgbpq-issuer-{suffix}"));
    let ops = BtqTxOps::new(client);
    let miner = client.call("getnewaddress", &[]).expect("mining address");
    let miner = miner.as_str().expect("mining address string");
    ops.generate(110, miner).expect("mature issuer funds");

    let (_, leaf_hex) = ops.new_dilithium_pkh_leaf().expect("issuer Dilithium2 key");
    assert_ne!(leaf_hex, recipient_leaf);
    let leaf = hex::decode(&leaf_hex).expect("issuer leaf hex");
    let leaf_hash = compute_tapleaf_hash(&leaf);
    let (tree, root) = if let Some(mpc) = precommitment {
        let tree = build_p2mr_ret_tree_for_seal(client.chain(), mpc, &leaf);
        let commitment_hex = hex::encode(tree.commitment_leaf.script);
        (tree_json(&leaf_hex, &commitment_hex), tree.root)
    } else {
        (single_leaf_tree(&leaf_hex), leaf_hash)
    };
    let issuer = ops
        .create_fund_p2mr_tree(tree, 0.5, "rgbpq-issuer")
        .expect("fund issuer P2MR");
    assert_eq!(issuer.merkle_root_hex, hex::encode(root));
    let recipient_funding = client
        .call("sendtoaddress", &[recipient_address.into(), 0.5.into()])
        .expect("fund recipient P2MR");
    ops.generate(1, miner)
        .expect("confirm the P2MR funding transactions");
    let issuer_out = p2mr_outpoint(client, &issuer.funding_txid, &issuer.script_pubkey_hex);
    let recipient_out = p2mr_outpoint(
        client,
        recipient_funding.as_str().expect("recipient funding txid"),
        recipient_script,
    );
    let mut seal = seal_from_p2mr(
        client.chain(),
        &issuer,
        issuer_out.vout,
        leaf_hash,
        PqSigAlgo::Dilithium2,
    )
    .expect("issuer P2MR seal");
    steps += 1;

    let chain_net = chain_net_for(&seal);
    let kit = crate::nia_kit_path();
    let spec = DemoAssetSpec::demo();
    let amount = spec.supply;
    let (mut stock, contract_id) =
        issue_and_import(&kit, chain_net, spec, issuer_out.txid, issuer_out.vout)
            .expect("issue and import NIA to the issuer P2MR output");
    steps += 1;
    let transition = transfer_nia_btq(
        &stock,
        contract_id,
        recipient_out.txid,
        recipient_out.vout,
        amount,
    )
    .expect("transfer NIA to the recipient P2MR output");
    let opid = transition.id();
    let bundle = TransitionBundle {
        input_map: NonEmptyOrdMap::try_from_iter(
            transition.inputs().into_iter().map(|prev| (prev, opid)),
        )
        .expect("RGB bundle input map"),
        known_transitions: NonEmptyVec::with(KnownTransition::new(opid, transition)),
    };
    let mut source = mpc::MultiSource::default();
    source
        .messages
        .insert(contract_id.into(), bundle.bundle_id().into())
        .unwrap();
    let mpc_tree = mpc::MerkleTree::try_commit(&source).expect("RGB MPC tree");
    let mpc_block = mpc::MerkleBlock::from(&mpc_tree);
    let mpc = mpc_block.commit_id().to_byte_array();

    let (unsigned, input_txid, input_vout) = ops
        .create_p2mr_spend(&issuer.p2mr_id, recipient_address, 0.2, 0.0001)
        .expect("create issuer P2MR spend");
    assert_eq!(input_txid, issuer_out.txid.to_string());
    assert_eq!(input_vout, issuer_out.vout);
    let mut tx: Transaction = deserialize(&hex::decode(&unsigned).unwrap()).expect("decode close");
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: Builder::new().push_opcode(OP_RETURN).into_script(),
    });
    let dbc_proof = embed_opret_commitment(&mut tx, mpc).expect("embed RGB Opret DBC");
    let mut unsigned = hex::encode(serialize(&tx));
    if precommitment.is_some() {
        seal.commitment_locator = CommitmentLocator::P2mrRetLeaf;
    } else {
        seal.commitment_locator = CommitmentLocator::OpretVout(tx.output.len() as u32);
        unsigned = append_opret_commitment(&unsigned, &seal, mpc).expect("embed RGB-PQ payload");
    }
    steps += 1;

    let signed = ops
        .sign_p2mr_tx(&unsigned, &issuer.p2mr_id)
        .expect("sign with issuer Dilithium2 key");
    assert_dilithium_authorization(client, &signed, issuer_out, &leaf);
    steps += 1;
    let close = ops.broadcast(&signed).expect("broadcast RGB close");
    ops.generate(1, miner).expect("confirm RGB close");
    let close_id = close.parse().expect("close txid");
    let resolver = SealResolver::new(client).with_expected_mpc(precommitment.unwrap_or(mpc));
    let resolved = resolver
        .resolve_with_spending_txid(&seal, close_id)
        .expect("resolve seal");
    let SealState::ClosedValid { inclusion, .. } = resolved else {
        panic!("RGB close must resolve as valid, got {resolved:?}");
    };
    steps += 1;
    let proved = client
        .call("verifytxoutproof", &[inclusion.proof_hex.into()])
        .expect("verify BTQ transaction inclusion");
    assert_eq!(proved, json!([close]));
    steps += 1;

    let fascia = Fascia::new(
        SealWitness::new(PubWitness::new(close_id), mpc_block, dbc_proof.into()),
        NonEmptyOrdMap::with_key_value(contract_id, bundle),
    );
    stock
        .consume_fascia(fascia, BtqWitnessResolver::new(client, client.chain()))
        .expect("consume RGB fascia");
    let consignment = stock
        .transfer(
            contract_id,
            [OutputSeal::new(recipient_out)],
            [],
            [opid],
            Some(close_id),
        )
        .expect("export RGB transfer consignment");

    client.set_wallet(Some(&recipient_wallet));
    let receiver_kit = load_nia_kit(&kit).expect("recipient's trusted NIA kit");
    let validation = ValidationConfig {
        chain_net,
        trusted_typesystem: receiver_kit.types.clone(),
        ..Default::default()
    };
    let mut receiver = Stock::in_memory();
    receiver
        .import_kit(receiver_kit)
        .expect("import recipient's NIA kit");
    let mut unrelated_seal = seal.clone();
    unrelated_seal.outpoint = BtqOutpoint::from_bitcoin(recipient_out);
    let mut wrong_leaf = seal.clone();
    wrong_leaf.script_leaf_hash[0] ^= 1;
    for proof in [None, Some(&unrelated_seal), Some(&wrong_leaf)] {
        let proof = proof.map(|seal| PqSealProof {
            seal,
            p2mr_ret_precommitment: precommitment,
        });
        assert!(accept_pq_transfer(
            &mut receiver,
            consignment.clone(),
            proof.as_slice(),
            client,
            &validation,
        )
        .is_err());
        assert!(receiver.contract_state(contract_id).is_err());
    }
    let proof = PqSealProof {
        seal: &seal,
        p2mr_ret_precommitment: precommitment,
    };
    let mut invalid_consignment = consignment.clone();
    invalid_consignment.transfer = false;
    assert!(accept_pq_transfer(
        &mut receiver,
        invalid_consignment,
        std::slice::from_ref(&proof),
        client,
        &validation,
    )
    .is_err());
    assert!(receiver.contract_state(contract_id).is_err());
    // Extra or duplicated proofs are rejected too: the proofs must match the
    // consumed outpoints exactly.
    let unrelated = PqSealProof {
        seal: &unrelated_seal,
        p2mr_ret_precommitment: precommitment,
    };
    for proofs in [[proof, unrelated], [proof, proof]] {
        assert!(accept_pq_transfer(
            &mut receiver,
            consignment.clone(),
            &proofs,
            client,
            &validation,
        )
        .is_err());
    }
    assert!(receiver.contract_state(contract_id).is_err());
    accept_pq_transfer(&mut receiver, consignment, &[proof], client, &validation)
        .expect("verify consumed PQ seals and accept the RGB transfer");
    let state = receiver
        .contract_state(contract_id)
        .expect("received RGB state");
    let received = state
        .fungible_all()
        .find(|allocation| allocation.seal.to_outpoint() == recipient_out)
        .expect("received allocation on recipient Dilithium2 P2MR");
    assert_eq!(received.state.as_u64(), amount);
    assert_eq!(received.witness, Some(close_id));
    println!("[e2e] accepted {amount} units of {contract_id} at {recipient_out} via {close}");
    steps + 1
}

/// Consensus-valid closes of outputs that are not exclusively Dilithium-owned
/// must never pass as PQ seals, however the seal is labelled. This is the
/// known counterexample on a real node: a tree with a Dilithium leaf next to
/// an `OP_TRUE` leaf.
pub fn run_live_non_pq_rejection_flow(client: &mut BtqRpcClient) -> usize {
    let mut steps = 0;
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    create_wallet(client, &format!("rgbpq-mixed-{suffix}"));
    let ops = BtqTxOps::new(client);
    let miner = client.call("getnewaddress", &[]).expect("mining address");
    let miner = miner.as_str().expect("mining address string");
    ops.generate(110, miner).expect("mature funds");

    let (_, leaf_hex) = ops.new_dilithium_pkh_leaf().expect("Dilithium2 key");
    let pq_hash = compute_tapleaf_hash(&hex::decode(&leaf_hex).expect("leaf hex"));
    let op_true = [0x51];
    let op_true_hash = compute_tapleaf_hash(&op_true);
    // Control block for the OP_TRUE leaf: its sibling is the Dilithium leaf.
    let mut op_true_control = vec![0xc1];
    op_true_control.extend(pq_hash);
    let tree = tree_json(&leaf_hex, "51");
    let root = compute_tapbranch_hash(&pq_hash, &op_true_hash);
    let mpc = [0xa5; 32];
    let resolver = SealResolver::new(client).with_expected_mpc(mpc);

    // 1. The seal is labelled Dilithium2, yet anyone can close it through the
    //    OP_TRUE leaf: no key and no signature.
    let mixed = ops
        .create_fund_p2mr_tree(tree.clone(), 0.5, "mixed-branch")
        .expect("fund mixed-branch P2MR");
    assert_eq!(mixed.merkle_root_hex, hex::encode(root));
    ops.generate(1, miner).expect("confirm funding");
    let outpoint = p2mr_outpoint(client, &mixed.funding_txid, &mixed.script_pubkey_hex);
    let mut seal = seal_from_p2mr(
        client.chain(),
        &mixed,
        outpoint.vout,
        pq_hash,
        PqSigAlgo::Dilithium2,
    )
    .expect("seal labelled Dilithium2");
    let unsigned = unsigned_opret_close(&ops, &mixed.p2mr_id, &mut seal, miner, mpc);
    let mut tx: Transaction =
        deserialize(&hex::decode(&unsigned).unwrap()).expect("decode unsigned close");
    tx.input
        .iter_mut()
        .find(|input| input.previous_output == outpoint)
        .expect("mixed-branch input")
        .witness = Witness::from_slice(&[op_true.as_slice(), op_true_control.as_slice()]);
    let anyone = ops
        .broadcast(&hex::encode(serialize(&tx)))
        .expect("BTQ accepts the OP_TRUE close");
    ops.generate(1, miner).expect("confirm OP_TRUE close");
    assert_eq!(
        invalid_close(&resolver, &seal, &anyone),
        InvalidSealCloseReason::WrongOwnershipPath
    );
    steps += 1;

    // 2. The owner's own Dilithium spend of the same tree still reveals the
    //    extra branch, so the output is not exclusively Dilithium-owned.
    let mixed = ops
        .create_fund_p2mr_tree(tree, 0.5, "mixed-branch-owner")
        .expect("fund second mixed-branch P2MR");
    ops.generate(1, miner).expect("confirm funding");
    let outpoint = p2mr_outpoint(client, &mixed.funding_txid, &mixed.script_pubkey_hex);
    seal.outpoint = BtqOutpoint::from_bitcoin(outpoint);
    let unsigned = unsigned_opret_close(&ops, &mixed.p2mr_id, &mut seal, miner, mpc);
    let signed = ops
        .sign_p2mr_tx(&unsigned, &mixed.p2mr_id)
        .expect("sign through the Dilithium leaf");
    let owner = ops.broadcast(&signed).expect("broadcast Dilithium close");
    ops.generate(1, miner).expect("confirm Dilithium close");
    assert_eq!(
        invalid_close(&resolver, &seal, &owner),
        InvalidSealCloseReason::WrongOwnershipPath
    );
    steps += 1;

    // 3. Relabelling the tree as P2MR-ret does not authenticate it: the
    //    sibling is the OP_TRUE leaf, not the expected commitment leaf.
    seal.commitment_locator = CommitmentLocator::P2mrRetLeaf;
    assert!(matches!(
        invalid_close(&resolver, &seal, &owner),
        InvalidSealCloseReason::Commitment(CommitmentError::Malformed(_))
    ));
    steps += 1;

    println!(
        "[e2e-pq] BTQ confirmed closes {anyone} and {owner} of a {{Dilithium, OP_TRUE}} tree; the resolver rejects both as PQ seals"
    );
    steps
}

/// Create an unsigned close of `seal` that carries the RGB-PQ Opret
/// commitment to `mpc`, and point the seal's locator at it.
pub(crate) fn unsigned_opret_close(
    ops: &BtqTxOps,
    p2mr_id: &str,
    seal: &mut BtqP2mrSeal,
    dest: &str,
    mpc: MpcCommitment,
) -> String {
    let (unsigned, _, _) = ops
        .create_p2mr_spend(p2mr_id, dest, 0.2, 0.0001)
        .expect("create P2MR spend");
    let tx: Transaction =
        deserialize(&hex::decode(&unsigned).unwrap()).expect("decode unsigned spend");
    seal.commitment_locator = CommitmentLocator::OpretVout(tx.output.len() as u32);
    append_opret_commitment(&unsigned, seal, mpc).expect("embed RGB-PQ payload")
}

/// Resolve a close that must be invalid and return the reason.
pub(crate) fn invalid_close(
    resolver: &SealResolver<BtqRpcClient>,
    seal: &BtqP2mrSeal,
    close: &str,
) -> InvalidSealCloseReason {
    let state = resolver
        .resolve_with_spending_txid(seal, close.parse().expect("close txid"))
        .expect("resolve close");
    let SealState::ClosedInvalid { reason, .. } = state else {
        panic!("close {close} must not be a valid PQ seal, got {state:?}");
    };
    reason
}

pub(crate) fn create_wallet(client: &mut BtqRpcClient, name: &str) {
    client.set_wallet(None);
    client
        .call("createwallet", &[name.into()])
        .expect("create E2E wallet");
    client.set_wallet(Some(name));
}

pub(crate) fn p2mr_outpoint(client: &BtqRpcClient, txid: &str, script: &str) -> OutPoint {
    let tx = client
        .get_raw_tx(txid)
        .expect("funding RPC")
        .expect("funding tx");
    let tx = tx.decode().expect("decode P2MR funding tx");
    let script = hex::decode(script).expect("P2MR scriptPubKey");
    let vout = tx
        .output
        .iter()
        .position(|out| out.script_pubkey.as_bytes() == script)
        .expect("funding tx must contain the P2MR output");
    OutPoint::new(tx.compute_txid(), vout as u32)
}

fn assert_dilithium_authorization(
    client: &BtqRpcClient,
    signed: &str,
    issuer: OutPoint,
    leaf: &[u8],
) {
    let mut tx: Transaction =
        deserialize(&hex::decode(signed).unwrap()).expect("decode signed close");
    let input = tx
        .input
        .iter_mut()
        .find(|input| input.previous_output == issuer)
        .expect("issuer P2MR input");
    let mut witness = input.witness.to_vec();
    assert_eq!(witness.len(), 4, "Dilithium PKH P2MR witness");
    assert_eq!(witness[0].len(), PqSigAlgo::Dilithium2.sig_len() + 1);
    assert_eq!(witness[1].len(), PqSigAlgo::Dilithium2.pk_len());
    assert_eq!(witness[2], leaf);
    witness[0][0] ^= 1;
    input.witness = Witness::from_slice(&witness);
    let rejected = client
        .call("testp2mrtransaction", &[hex::encode(serialize(&tx)).into()])
        .expect("test invalid Dilithium2 signature against BTQ");
    assert_eq!(rejected[0]["allowed"].as_bool(), Some(false), "{rejected}");
}
