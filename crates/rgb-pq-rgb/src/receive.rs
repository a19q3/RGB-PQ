use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{OutPoint, Txid};
use rgb_pq_chain::BtqChainBackend;
use rgb_pq_commit::MpcCommitment;
use rgb_pq_core::{RgbPqError, RgbPqResult};
use rgb_pq_resolver::{BtqWitnessResolver, SealResolver, SealState};
use rgb_pq_seal::BtqP2mrSeal;
use rgbcore::validation::ValidationConfig;
use rgbcore::{Assignments, AssignmentsRef, ExposedSeal, Operation, Opout};
use rgbstd::containers::{ConsignmentExt, Transfer};
use rgbstd::persistence::{IndexProvider, StashProvider, StateProvider, Stock};

/// The seal metadata needed to verify a consumed RGB outpoint.
#[derive(Clone, Copy, Debug)]
pub struct PqSealProof<'a> {
    /// Seal whose outpoint is spent by the RGB witness.
    pub seal: &'a BtqP2mrSeal,
    /// Expected precommitment fixed when a P2MR-ret output was funded.
    /// Opret seals derive their expected MPC from the RGB anchor.
    pub p2mr_ret_precommitment: Option<MpcCommitment>,
}

/// Validate an RGB transfer and every consumed PQ seal before importing it.
///
/// Use an independently verified BTQ backend and a trusted RGB validation
/// config. Supply one proof per distinct consumed outpoint in the disclosed
/// RGB history. The recipient supplies the expected P2MR-ret precommitments
/// and the seal confirmation policies it accepts.
pub fn accept_pq_transfer(
    stock: &mut Stock<impl StashProvider, impl StateProvider, impl IndexProvider>,
    transfer: Transfer,
    proofs: &[PqSealProof<'_>],
    backend: &impl BtqChainBackend,
    config: &ValidationConfig,
) -> RgbPqResult<()> {
    let rgb_error = RgbPqError::RgbValidation;
    let rgb_resolver = BtqWitnessResolver::new(backend, backend.network_id());
    let valid = transfer
        .validate(&rgb_resolver, config)
        .map_err(|err| rgb_error(format!("consignment invalid: {err}")))?;

    let mut seals = BTreeMap::new();
    for proof in proofs {
        let outpoint = proof
            .seal
            .outpoint
            .to_bitcoin()
            .ok_or_else(|| rgb_error("invalid PQ seal outpoint".into()))?;
        if seals.insert(outpoint, proof).is_some() {
            return Err(rgb_error(format!("duplicate PQ seal proof for {outpoint}")));
        }
    }

    let genesis = &valid.genesis;
    let mut operations = BTreeMap::from([(genesis.id(), (genesis.assignments(), None))]);
    let mut checked = BTreeSet::new();
    let contract = valid.contract_id();
    for bundle in &valid.bundles {
        let witness = bundle.witness_id();
        let mpc = bundle
            .anchor
            .convolve(contract, bundle.bundle.bundle_id())
            .map_err(|err| rgb_error(format!("invalid RGB anchor for {witness}: {err}")))?
            .to_byte_array();
        for known in &bundle.bundle.known_transitions {
            for input in known.transition.inputs() {
                let (assignments, anchor) = operations
                    .get(&input.op)
                    .copied()
                    .ok_or_else(|| rgb_error(format!("missing RGB operation for {input}")))?;
                let outpoint = match assignments {
                    AssignmentsRef::Genesis(assignments) => {
                        revealed_outpoint(assignments, input, anchor)
                    }
                    AssignmentsRef::Graph(assignments) => {
                        revealed_outpoint(assignments, input, anchor)
                    }
                }
                .ok_or_else(|| rgb_error(format!("missing RGB input seal for {input}")))?;
                if !checked.insert((outpoint, witness)) {
                    continue;
                }
                let proof = seals.remove(&outpoint).ok_or_else(|| {
                    rgb_error(format!(
                        "missing PQ seal proof for {outpoint} spent by {witness}"
                    ))
                })?;
                let expected = if proof.seal.commitment_locator.is_p2mr_ret() {
                    proof.p2mr_ret_precommitment.ok_or_else(|| {
                        rgb_error(format!("missing P2MR-ret precommitment for {outpoint}"))
                    })?
                } else {
                    mpc
                };
                let state = SealResolver::new(backend)
                    .with_expected_mpc(expected)
                    .resolve_with_spending_txid(proof.seal, witness)?;
                match state {
                    SealState::ClosedValid { .. } => {}
                    SealState::ClosedInvalid { reason, .. } => return Err(reason.into()),
                    state => {
                        return Err(rgb_error(format!(
                            "PQ seal {outpoint} is not closed by {witness}: {state:?}"
                        )));
                    }
                }
            }
            operations.insert(known.opid, (known.transition.assignments(), Some(witness)));
        }
    }
    if checked.is_empty() || !seals.is_empty() {
        return Err(rgb_error(
            "PQ seal proofs do not match the RGB transfer inputs".into(),
        ));
    }

    stock
        .accept_transfer(valid, rgb_resolver)
        .map_err(super::stock_err)
}

fn revealed_outpoint(
    assignments: &Assignments<impl ExposedSeal>,
    input: Opout,
    witness: Option<Txid>,
) -> Option<OutPoint> {
    let seal = assignments
        .get(&input.ty)?
        .revealed_seal_at(input.no)
        .ok()??;
    Some(seal.with_witness_id(witness)?.to_outpoint())
}
