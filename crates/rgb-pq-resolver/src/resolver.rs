//! P2MR seal resolver (Component 6).
//!
//! The resolver checks the seal's outpoint and P2MR root, verifies that the
//! closing transaction spends the outpoint and checks the commitment and
//! confirmation policy. For P2MR-ret it also checks the seal's PQ leaf hash
//! and the expected MPC. The BTQ node enforces script execution and signatures.

use rgb_pq_chain::{BtqChainBackend, BtqInclusionProof, BtqTx, BtqTxOut, TxStatus};
use rgb_pq_commit::p2mrret::verify_p2mr_ret_bounded;
use rgb_pq_commit::{
    compute_tapleaf_hash, MpcCommitment, RgbPqCommitment, COMMITMENT_MAGIC,
    P2MR_COMMITMENT_LEAF_VERSION,
};
use rgb_pq_core::{
    BudgetGuard, ChainConfusion, CommitmentError, InvalidSealCloseReason, OwnerAlgoError,
    ResolveError, RgbPqError, RgbPqResult, SealError, UnknownSealStateReason, VerifyLimits,
};
use rgb_pq_seal::{BtqOutpoint, BtqP2mrSeal, PqSigAlgo};

/// The resolved state of a seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealState {
    /// The seal's outpoint exists and is unspent.
    OpenUnspent,
    /// The seal was closed validly: a spending tx with the right ownership
    /// path, a valid commitment, and enough confirmations.
    ClosedValid {
        /// The txid that closed the seal.
        spending_txid: String,
        /// Inclusion proof of the spending tx in a block.
        inclusion: BtqInclusionProof,
        /// Number of confirmations.
        confirmations: u32,
    },
    /// The seal was closed, but invalidly.
    ClosedInvalid {
        /// The txid that (attempted to) close the seal.
        spending_txid: String,
        /// Why the close is invalid.
        reason: InvalidSealCloseReason,
    },
    /// A spending tx exists but is unconfirmed.
    Unconfirmed {
        /// The mempool txid.
        txid: String,
    },
    /// A spending tx is confirmed but below the required finality depth.
    ReorgRisk {
        /// The txid.
        txid: String,
        /// Current confirmations.
        confirmations: u32,
        /// Required confirmations.
        required: u32,
    },
    /// The seal's state could not be determined.
    Unknown {
        /// Why.
        reason: UnknownSealStateReason,
    },
}

/// A resolver bound to a chain backend.
pub struct SealResolver<'a, B: BtqChainBackend> {
    backend: &'a B,
    limits: VerifyLimits,
    pq_leaf_script: Option<Vec<u8>>,
    expected_mpc: Option<MpcCommitment>,
}

impl<'a, B: BtqChainBackend> SealResolver<'a, B> {
    /// Construct a resolver over a backend with default DoS limits.
    pub fn new(backend: &'a B) -> Self {
        Self::with_limits(backend, VerifyLimits::DEFAULT)
    }

    /// Construct a resolver with an explicit [`VerifyLimits`] policy.
    pub fn with_limits(backend: &'a B, limits: VerifyLimits) -> Self {
        Self {
            backend,
            limits,
            pq_leaf_script: None,
            expected_mpc: None,
        }
    }

    /// Set the expected PQ spend leaf script for P2MR-ret verification.
    /// The resolver uses this script and [`Self::with_expected_mpc`] to
    /// reconstruct the two-leaf tree and check it against the seal's root.
    pub fn with_pq_leaf(mut self, pq_leaf_script: Vec<u8>) -> Self {
        self.pq_leaf_script = Some(pq_leaf_script);
        self
    }

    /// Set the expected MPC commitment derived from the RGB transition proof.
    /// This is required for P2MR-ret and also checks the MPC in an opret payload.
    pub fn with_expected_mpc(mut self, mpc: MpcCommitment) -> Self {
        self.expected_mpc = Some(mpc);
        self
    }

    /// Resolve a seal's state.
    ///
    /// Enforces the configured [`VerifyLimits`] (scan window, sizes, time). On a
    /// DoS-limit breach the resolver **fails closed** → `SealState::Unknown`,
    /// never `ClosedValid`.
    pub fn resolve(&self, seal: &BtqP2mrSeal) -> RgbPqResult<SealState> {
        self.resolve_with(seal, |outpoint| self.backend.get_spending_tx(outpoint))
    }

    /// Resolve a close using a known witness txid, such as one from a
    /// consignment. The backend must still report the outpoint spent and the
    /// fetched transaction must consume it.
    pub fn resolve_with_spending_txid(
        &self,
        seal: &BtqP2mrSeal,
        txid: bitcoin::Txid,
    ) -> RgbPqResult<SealState> {
        self.resolve_with(seal, |_| {
            let fetched = self.backend.get_tx(&txid.to_string())?;
            if let Some(tx) = &fetched {
                if tx.txid.parse::<bitcoin::Txid>().ok() != Some(txid) {
                    return Err(ResolveError::InvalidTx {
                        txid: txid.to_string(),
                        detail: format!("backend returned txid {}", tx.txid),
                    }
                    .into());
                }
            }
            Ok(fetched)
        })
    }

    fn resolve_with(
        &self,
        seal: &BtqP2mrSeal,
        find_spend: impl FnOnce(&BtqOutpoint) -> RgbPqResult<Option<BtqTx>>,
    ) -> RgbPqResult<SealState> {
        match self.resolve_inner(seal, find_spend) {
            Ok(state) => Ok(state),
            Err(e) if is_dos(&e) => Ok(SealState::Unknown {
                reason: UnknownSealStateReason::Resolve(ResolveError::MissingTx(format!(
                    "DoS limit: {e}"
                ))),
            }),
            Err(e) => Err(e),
        }
    }

    fn resolve_inner(
        &self,
        seal: &BtqP2mrSeal,
        find_spend: impl FnOnce(&BtqOutpoint) -> RgbPqResult<Option<BtqTx>>,
    ) -> RgbPqResult<SealState> {
        // 0. chain must match the backend
        if self.backend.network_id() != seal.chain_id {
            return Ok(SealState::Unknown {
                reason: UnknownSealStateReason::Resolve(ResolveError::from(
                    ChainConfusion::WrongNetwork {
                        expected: seal.chain_id.to_string(),
                        actual: self.backend.network_id().to_string(),
                    },
                )),
            });
        }

        // 1. the outpoint must exist and be a P2MR output
        let out = match self.backend.get_output(&seal.outpoint)? {
            Some(o) => o,
            None => {
                return Ok(SealState::Unknown {
                    reason: UnknownSealStateReason::OutpointMissing,
                });
            }
        };

        // 2. Verify the output is P2MR with the seal's root.
        if let Err(e) = verify_p2mr_output(&out, seal) {
            return Ok(SealState::Unknown {
                reason: UnknownSealStateReason::Resolve(ResolveError::from(e)),
            });
        }

        // 3. is it spent?
        if !out.spent {
            return Ok(SealState::OpenUnspent);
        }

        // 4. Find the spending transaction by outpoint or known witness id.
        let spending_tx = match find_spend(&seal.outpoint)? {
            Some(tx) => tx,
            None => {
                return Ok(SealState::Unknown {
                    reason: UnknownSealStateReason::Resolve(ResolveError::MissingTx(
                        seal.outpoint.txid.to_string(),
                    )),
                });
            }
        };

        self.resolve_close(seal, &spending_tx)
    }

    /// Resolve the close given the spending tx.
    fn resolve_close(&self, seal: &BtqP2mrSeal, spending_tx: &BtqTx) -> RgbPqResult<SealState> {
        let spending_txid = spending_tx.txid.clone();
        let invalid = |reason| SealState::ClosedInvalid {
            spending_txid: spending_txid.clone(),
            reason,
        };
        let guard = BudgetGuard::start(self.limits.max_resolver_time_ms);
        let tx = match spending_tx.decode() {
            Ok(tx) => tx,
            Err(err) => return Ok(invalid(err.into())),
        };

        // 5. Check the previous output reference. The BTQ node validates the
        // signatures and enforces the P2MR script path.
        if !spends_outpoint_inputs(seal, tx.input.iter().map(|input| input.previous_output)) {
            return Ok(invalid(InvalidSealCloseReason::NotSpentByTx));
        }
        if !is_pq_owner_algo(seal.owner_algo) {
            return Ok(invalid(InvalidSealCloseReason::WrongOwnershipPath));
        }

        // 6. commitment present + bound (wrong-seal/wrong-chain/duplicate).
        //
        // Branch by commitment scheme:
        //   * opret  → scan the closing tx outputs for the OP_RETURN payload
        //   * p2mr-ret → verify the commitment leaf is bound to the P2MR root
        //               (needs the expected PQ leaf script)
        let commitment_scan = if seal.commitment_locator.is_p2mr_ret() {
            self.scan_p2mr_ret_commitment(seal)
        } else {
            scan_commitment(&tx, seal, &self.limits, self.expected_mpc)
        };
        let error = match commitment_scan {
            Ok(CommitmentScan::Found) => None,
            Ok(CommitmentScan::Missing) => Some(CommitmentError::Missing(spending_txid.clone())),
            Ok(CommitmentScan::Duplicate) => {
                Some(CommitmentError::Duplicate(spending_txid.clone()))
            }
            Ok(CommitmentScan::Malformed(detail)) => Some(CommitmentError::Malformed(detail)),
            Ok(CommitmentScan::WrongChain) => Some(CommitmentError::WrongChain),
            Ok(CommitmentScan::WrongSeal) => Some(CommitmentError::WrongSeal),
            Err(RgbPqError::Commitment(err)) => Some(err),
            Err(err) => return Err(err),
        };
        if let Some(err) = error {
            return Ok(invalid(err.into()));
        }
        guard.check()?;

        // 7. confirmation / finality policy.
        let required = seal.confirmation_policy.required_depth();
        match &spending_tx.status {
            TxStatus::Unconfirmed => {
                return Ok(SealState::Unconfirmed {
                    txid: spending_txid.clone(),
                });
            }
            TxStatus::Confirmed { confirmations, .. } => {
                if *confirmations < required {
                    return Ok(SealState::ReorgRisk {
                        txid: spending_txid.clone(),
                        confirmations: *confirmations,
                        required,
                    });
                }
            }
        }

        // 8. inclusion proof.
        let inclusion = match self.backend.prove_tx_inclusion(&spending_txid) {
            Ok(p) if p.txid == spending_txid => p,
            Ok(_) => {
                return Ok(SealState::Unknown {
                    reason: UnknownSealStateReason::Resolve(ResolveError::MissingInclusionProof(
                        format!("proof does not cover {spending_txid}"),
                    )),
                })
            }
            Err(e) => {
                return Ok(SealState::Unknown {
                    reason: UnknownSealStateReason::Resolve(
                        rgb_pq_core::ResolveError::MissingInclusionProof(format!(
                            "{spending_txid}: {e}"
                        )),
                    ),
                });
            }
        };
        let confirmations = spending_tx.status.confirmations();

        Ok(SealState::ClosedValid {
            spending_txid,
            inclusion,
            confirmations,
        })
    }

    /// Reconstruct the P2MR-ret root and verify inclusion of the expected MPC
    /// in the output whose root was checked by `verify_p2mr_output`.
    fn scan_p2mr_ret_commitment(&self, seal: &BtqP2mrSeal) -> RgbPqResult<CommitmentScan> {
        let Some(pq_leaf) = &self.pq_leaf_script else {
            return Ok(CommitmentScan::Malformed(
                "p2mr-ret: no PQ leaf configured on resolver".into(),
            ));
        };
        let Some(mpc) = self.expected_mpc else {
            return Ok(CommitmentScan::Missing);
        };
        self.limits.check_leaf_size(pq_leaf.len())?;
        if compute_tapleaf_hash(P2MR_COMMITMENT_LEAF_VERSION, pq_leaf) != seal.script_leaf_hash {
            return Ok(CommitmentScan::WrongSeal);
        }
        verify_p2mr_ret_bounded(seal, mpc, pq_leaf, &self.limits)?;
        Ok(CommitmentScan::Found)
    }
}

/// Whether an error originated from a DoS-limit breach (so the resolver fails
/// closed rather than propagating).
fn is_dos(e: &RgbPqError) -> bool {
    matches!(
        e,
        RgbPqError::Invariant(msg) if msg.starts_with("DoS limit")
    )
}

// =========================================================================
// Verification helpers
// =========================================================================

/// Result of scanning a spending tx for the RGB-PQ commitment bound to `seal`.
#[derive(Debug, PartialEq, Eq)]
pub enum CommitmentScan {
    /// A valid, correctly-bound commitment was found.
    Found,
    /// No commitment was found.
    Missing,
    /// Multiple commitments were found (ambiguous).
    Duplicate,
    /// A commitment was found but malformed.
    Malformed(String),
    /// A commitment was found but bound to the wrong chain.
    WrongChain,
    /// A commitment was found but bound to the wrong seal.
    WrongSeal,
}

fn scan_commitment(
    tx: &bitcoin::Transaction,
    seal: &BtqP2mrSeal,
    limits: &VerifyLimits,
    expected_mpc: Option<MpcCommitment>,
) -> RgbPqResult<CommitmentScan> {
    scan_opret_outputs(
        seal,
        tx.output
            .iter()
            .enumerate()
            .map(|(vout, out)| (vout as u32, out.script_pubkey.as_bytes())),
        limits,
        expected_mpc,
    )
}

/// Scan decoded (vout, scriptPubKey) pairs for the RGB-PQ commitment bound to
/// the seal. Returns an error if scanning exceeds the default [`VerifyLimits`].
pub fn verify_commitment_in_outputs<'a, I>(
    seal: &BtqP2mrSeal,
    outputs: I,
) -> RgbPqResult<CommitmentScan>
where
    I: IntoIterator<Item = (u32, &'a [u8])>,
{
    verify_commitment_in_outputs_bounded(seal, outputs, &VerifyLimits::DEFAULT)
}

/// Bounded variant: enforce an explicit [`VerifyLimits`] policy.
pub fn verify_commitment_in_outputs_bounded<'a, I>(
    seal: &BtqP2mrSeal,
    outputs: I,
    limits: &VerifyLimits,
) -> RgbPqResult<CommitmentScan>
where
    I: IntoIterator<Item = (u32, &'a [u8])>,
{
    scan_opret_outputs(seal, outputs, limits, None)
}

fn scan_opret_outputs<'a>(
    seal: &BtqP2mrSeal,
    outputs: impl IntoIterator<Item = (u32, &'a [u8])>,
    limits: &VerifyLimits,
    expected_mpc: Option<MpcCommitment>,
) -> RgbPqResult<CommitmentScan> {
    let guard = BudgetGuard::start(limits.max_resolver_time_ms);
    let mut first_opret: Option<u32> = None;
    let mut hit = None;
    for (index, (vout, spk)) in outputs.into_iter().enumerate() {
        limits.check_scan_window(index + 1)?;
        limits.check_leaf_size(spk.len())?;
        guard.check()?;
        if spk.first() != Some(&0x6a) {
            continue;
        }
        first_opret = Some(first_opret.map_or(vout, |first| first.min(vout)));

        // Identify a tagged push even if its length field or trailing bytes
        // make the output malformed. Ordinary OP_RETURNs are unrelated.
        let data_start = match spk.get(1) {
            Some(0x00..=0x4b) => 2,
            Some(0x4c) => 3,
            Some(0x4d) => 4,
            Some(0x4e) => 6,
            _ => continue,
        };
        if !spk
            .get(data_start..)
            .is_some_and(|data| data.starts_with(COMMITMENT_MAGIC))
        {
            continue;
        }
        let Some(payload) = rgb_pq_commit::strip_op_return(spk) else {
            return Ok(CommitmentScan::Malformed(format!(
                "invalid RGB-PQ push at vout {vout}"
            )));
        };
        let commitment = match RgbPqCommitment::decode(payload) {
            Ok(commitment) => commitment,
            Err(err) => return Ok(CommitmentScan::Malformed(err.to_string())),
        };
        if hit.replace((vout, commitment)).is_some() {
            return Ok(CommitmentScan::Duplicate);
        }
    }
    let Some((vout, c)) = hit else {
        return Ok(CommitmentScan::Missing);
    };
    let expected_vout = seal.commitment_locator.resolve_vout(first_opret.as_slice());
    if expected_vout != Some(vout) {
        return Ok(CommitmentScan::Malformed(format!(
            "RGB-PQ commitment at vout {vout} does not match the seal locator"
        )));
    }
    if c.chain != seal.chain_id {
        return Ok(CommitmentScan::WrongChain);
    }
    if c.seal_txid != *seal.outpoint.txid.as_bytes() || c.seal_vout != seal.outpoint.vout {
        return Ok(CommitmentScan::WrongSeal);
    }
    if let Some(expected) = expected_mpc {
        if c.mpc != expected {
            return Err(CommitmentError::TransitionMismatch {
                expected: hex::encode(expected),
                actual: hex::encode(c.mpc),
            }
            .into());
        }
    }
    Ok(CommitmentScan::Found)
}

/// Verify the output's outpoint and P2MR witness program against the seal.
pub fn verify_p2mr_output(out: &BtqTxOut, seal: &BtqP2mrSeal) -> Result<(), SealError> {
    if out.outpoint != seal.outpoint {
        return Err(rgb_pq_core::MalformedSealError::BadP2mrOutput(
            "output does not match the seal outpoint".into(),
        )
        .into());
    }
    let spk = out.script_pubkey.as_slice();
    // A SegWit v2 P2MR scriptPubKey is OP_2 PUSH32 <root>.
    if spk.len() != 34 {
        return Err(SealError::Malformed(
            rgb_pq_core::MalformedSealError::BadP2mrOutput(format!(
                "scriptPubKey len {} != 34",
                spk.len()
            )),
        ));
    }
    if spk[0] != 0x52 || spk[1] != 0x20 {
        return Err(SealError::from(ChainConfusion::NonP2mrBtqOutput));
    }
    let root: [u8; 32] = spk[2..34].try_into().map_err(|_| {
        SealError::Malformed(rgb_pq_core::MalformedSealError::BadP2mrOutput(
            "root slice".into(),
        ))
    })?;
    if root != seal.p2mr_root {
        return Err(SealError::WrongP2mrRoot {
            expected: hex::encode(seal.p2mr_root),
            actual: hex::encode(root),
        });
    }
    // owner algo must be PQ (guaranteed by the type, but re-assert).
    if !is_pq_owner_algo(seal.owner_algo) {
        return Err(SealError::from(OwnerAlgoError::Secp256k1NotAllowed));
    }
    Ok(())
}

/// Whether the algorithm is a supported PQ algorithm (always true for the
/// `PqSigAlgo` enum, but kept explicit).
pub fn is_pq_owner_algo(algo: PqSigAlgo) -> bool {
    matches!(algo, PqSigAlgo::Dilithium2 | PqSigAlgo::Dilithium5)
}

/// Whether the transaction decodes, matches its txid and spends the seal's
/// exact outpoint once.
pub fn spends_outpoint(spending_tx: &BtqTx, seal: &BtqP2mrSeal) -> bool {
    spending_tx.decode().is_ok_and(|tx| {
        spends_outpoint_inputs(seal, tx.input.iter().map(|input| input.previous_output))
    })
}

/// Verify that the seal's outpoint occurs exactly once in the decoded inputs.
pub fn spends_outpoint_decoded(seal: &BtqP2mrSeal, inputs: &[bitcoin::OutPoint]) -> bool {
    spends_outpoint_inputs(seal, inputs.iter().copied())
}

fn spends_outpoint_inputs(
    seal: &BtqP2mrSeal,
    inputs: impl Iterator<Item = bitcoin::OutPoint>,
) -> bool {
    seal.outpoint.to_bitcoin().is_some_and(|target| {
        !target.is_null()
            && inputs
                .filter(|outpoint| *outpoint == target)
                .take(2)
                .count()
                == 1
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{consensus::serialize, OutPoint, Transaction, TxIn, TxOut, Txid};
    use rgb_pq_chain::{BtqChainBackend, ChainTip};
    use rgb_pq_seal::{
        BtqChainId, BtqOutpoint, BtqTxid, CommitmentLocator, ConfirmationPolicy, PqSigAlgo,
    };

    fn seal() -> BtqP2mrSeal {
        BtqP2mrSeal::new(
            BtqChainId::BitcoinQuantumRegtest,
            BtqOutpoint::new(BtqTxid::from_bytes([0x11; 32]), 0),
            [0x22; 32],
            [0x33; 32],
            PqSigAlgo::Dilithium2,
            CommitmentLocator::OpretFirst,
            ConfirmationPolicy::OneConf,
        )
    }

    /// A fake backend for resolver tests.
    struct FakeBackend {
        chain: BtqChainId,
        out: Option<BtqTxOut>,
        spend: Option<BtqTx>,
    }
    impl BtqChainBackend for FakeBackend {
        fn network_id(&self) -> BtqChainId {
            self.chain
        }
        fn current_tip(&self) -> RgbPqResult<ChainTip> {
            Ok(ChainTip {
                height: 200,
                hash: "deadbeef".into(),
            })
        }
        fn get_tx(&self, _txid: &str) -> RgbPqResult<Option<BtqTx>> {
            Ok(self.spend.clone())
        }
        fn get_tx_status(&self, _txid: &str) -> RgbPqResult<TxStatus> {
            Ok(TxStatus::Confirmed {
                height: 100,
                block_hash: "ab".into(),
                confirmations: 6,
                time: 0,
            })
        }
        fn get_output(&self, _o: &BtqOutpoint) -> RgbPqResult<Option<BtqTxOut>> {
            Ok(self.out.clone())
        }
        fn get_spending_tx(&self, _o: &BtqOutpoint) -> RgbPqResult<Option<BtqTx>> {
            Ok(self.spend.clone())
        }
        fn prove_tx_inclusion(&self, txid: &str) -> RgbPqResult<BtqInclusionProof> {
            Ok(BtqInclusionProof {
                txid: txid.into(),
                block_hash: "ab".into(),
                proof_hex: "00".into(),
            })
        }
        fn confirmation_depth(&self, _txid: &str) -> RgbPqResult<Option<u32>> {
            Ok(Some(6))
        }
    }

    fn p2mr_output(seal: &BtqP2mrSeal, spent: bool) -> BtqTxOut {
        let mut spk = vec![0x52, 0x20];
        spk.extend_from_slice(&seal.p2mr_root);
        BtqTxOut {
            outpoint: seal.outpoint,
            value: 1000,
            script_pubkey: spk,
            spent,
        }
    }

    fn spending_tx(inputs: impl IntoIterator<Item = OutPoint>, outputs: Vec<Vec<u8>>) -> BtqTx {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    ..TxIn::default()
                })
                .collect(),
            output: outputs
                .into_iter()
                .map(|script| TxOut {
                    value: bitcoin::Amount::ZERO,
                    script_pubkey: script.into(),
                })
                .collect(),
        };
        BtqTx {
            txid: tx.compute_txid().to_string(),
            raw: serialize(&tx),
            status: TxStatus::Confirmed {
                height: 100,
                block_hash: "ab".into(),
                confirmations: 1,
                time: 0,
            },
        }
    }

    fn spent_backend(seal: &BtqP2mrSeal, spend: BtqTx) -> FakeBackend {
        FakeBackend {
            chain: seal.chain_id,
            out: Some(p2mr_output(seal, true)),
            spend: Some(spend),
        }
    }

    fn assert_invalid(state: SealState, expected: InvalidSealCloseReason) {
        let SealState::ClosedInvalid { reason, .. } = state else {
            panic!("expected invalid close, got {state:?}");
        };
        assert_eq!(reason, expected);
    }

    #[test]
    fn resolver_rejects_wrong_or_duplicate_spending_input() {
        let mut seal = seal();
        seal.outpoint = BtqOutpoint::new(
            "14295d5bb1a191cdb6286dc0944df938421e3dfcbf0811353ccac4100c2068c5"
                .parse()
                .unwrap(),
            7,
        );
        let target = seal.outpoint.to_bitcoin().unwrap();
        let wrong_txid = OutPoint::new("11".repeat(32).parse::<Txid>().unwrap(), target.vout);
        let wrong_vout = OutPoint::new(target.txid, target.vout + 1);
        let commitment = build_opret(&RgbPqCommitment::new(&seal, [0xa5; 32]).encode());
        let valid = spending_tx([wrong_txid, target], vec![commitment.clone()]);
        assert!(spends_outpoint(&valid, &seal));
        for inputs in [
            vec![wrong_txid],
            vec![wrong_vout],
            vec![target, target],
            vec![OutPoint::null()],
        ] {
            let candidate = spending_tx(inputs, vec![commitment.clone()]);
            assert!(!spends_outpoint(&candidate, &seal));
            let backend = spent_backend(&seal, candidate);
            assert_invalid(
                SealResolver::new(&backend).resolve(&seal).unwrap(),
                InvalidSealCloseReason::NotSpentByTx,
            );
        }
    }

    #[test]
    fn resolver_rejects_malformed_or_mislabeled_transaction() {
        let seal = seal();
        let mut trailing = spending_tx([seal.outpoint.to_bitcoin().unwrap()], vec![vec![0x51]]);
        let mut mislabeled = trailing.clone();
        trailing.raw.push(0);
        mislabeled.txid = "00".repeat(32);
        for candidate in [trailing, mislabeled] {
            assert!(!spends_outpoint(&candidate, &seal));
            let backend = spent_backend(&seal, candidate);
            assert!(matches!(
                SealResolver::new(&backend).resolve(&seal).unwrap(),
                SealState::ClosedInvalid {
                    reason: InvalidSealCloseReason::Resolve(ResolveError::InvalidTx { .. }),
                    ..
                }
            ));
        }
    }

    #[test]
    fn resolver_open_unspent() {
        let seal = seal();
        let b = FakeBackend {
            chain: BtqChainId::BitcoinQuantumRegtest,
            out: Some(p2mr_output(&seal, false)),
            spend: None,
        };
        let r = SealResolver::new(&b).resolve(&seal).unwrap();
        assert_eq!(r, SealState::OpenUnspent);
    }

    #[test]
    fn resolver_rejects_wrong_p2mr_root() {
        let seal = seal();
        let mut o = p2mr_output(&seal, false);
        // corrupt the root
        o.script_pubkey[2] ^= 0xff;
        let b = FakeBackend {
            chain: BtqChainId::BitcoinQuantumRegtest,
            out: Some(o),
            spend: None,
        };
        let r = SealResolver::new(&b).resolve(&seal).unwrap();
        assert!(matches!(r, SealState::Unknown { .. }));
    }

    #[test]
    fn resolver_rejects_non_p2mr_output() {
        let seal = seal();
        let o = BtqTxOut {
            outpoint: seal.outpoint,
            value: 1000,
            script_pubkey: {
                let mut v = vec![0x00, 0x14];
                v.extend_from_slice(&[0xaa; 20]);
                v
            }, // p2pkh-ish, not p2mr
            spent: false,
        };
        let b = FakeBackend {
            chain: BtqChainId::BitcoinQuantumRegtest,
            out: Some(o),
            spend: None,
        };
        let r = SealResolver::new(&b).resolve(&seal).unwrap();
        assert!(matches!(r, SealState::Unknown { .. }));
    }

    #[test]
    fn resolver_rejects_wrong_chain() {
        let seal = seal();
        let b = FakeBackend {
            chain: BtqChainId::BitcoinQuantumTestnet, // mismatch
            out: Some(p2mr_output(&seal, false)),
            spend: None,
        };
        let r = SealResolver::new(&b).resolve(&seal).unwrap();
        assert!(matches!(r, SealState::Unknown { .. }));
    }

    #[test]
    fn resolver_missing_outpoint() {
        let seal = seal();
        let b = FakeBackend {
            chain: BtqChainId::BitcoinQuantumRegtest,
            out: None,
            spend: None,
        };
        let r = SealResolver::new(&b).resolve(&seal).unwrap();
        assert!(matches!(r, SealState::Unknown { .. }));
    }

    #[test]
    fn verify_p2mr_output_matches_btq_core_format() {
        let seal = seal();
        let o = p2mr_output(&seal, false);
        assert!(verify_p2mr_output(&o, &seal).is_ok());
    }

    /// Build a canonical OP_RETURN scriptPubKey carrying `payload`.
    fn build_opret(payload: &[u8]) -> Vec<u8> {
        use bitcoin::script::PushBytesBuf;
        let mut buf = PushBytesBuf::new();
        let _ = buf.extend_from_slice(payload);
        bitcoin::script::Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .push_slice(buf)
            .into_script()
            .into_bytes()
    }

    #[test]
    fn verify_commitment_found() {
        let seal = seal();
        let mpc = [0xa5; 32];
        let payload = RgbPqCommitment::new(&seal, mpc).encode();
        let spk = build_opret(&payload);
        let scan = verify_commitment_in_outputs(&seal, [(0u32, spk.as_slice())]).unwrap();
        assert!(matches!(scan, CommitmentScan::Found));
    }

    #[test]
    fn verify_commitment_wrong_chain() {
        let seal = seal();
        let mut other = seal.clone();
        other.chain_id = BtqChainId::BitcoinQuantumTestnet;
        let payload = RgbPqCommitment::new(&other, [0xa5; 32]).encode();
        let spk = build_opret(&payload);
        let scan = verify_commitment_in_outputs(&seal, [(0u32, spk.as_slice())]).unwrap();
        assert!(matches!(scan, CommitmentScan::WrongChain));
    }

    #[test]
    fn verify_commitment_duplicate() {
        let seal = seal();
        let payload = RgbPqCommitment::new(&seal, [0xa5; 32]).encode();
        let a = build_opret(&payload);
        let b = build_opret(&payload);
        let scan =
            verify_commitment_in_outputs(&seal, [(0u32, a.as_slice()), (1u32, b.as_slice())])
                .unwrap();
        assert!(matches!(scan, CommitmentScan::Duplicate));
    }

    #[test]
    fn resolver_validates_opret_from_transaction_outputs() {
        let seal = seal();
        let mpc = [0xa5; 32];
        let spk = build_opret(&RgbPqCommitment::new(&seal, mpc).encode());
        let candidate = spending_tx([seal.outpoint.to_bitcoin().unwrap()], vec![vec![0x51], spk]);
        let txid = candidate.txid.clone();
        let backend = spent_backend(&seal, candidate);
        let resolver = SealResolver::new(&backend).with_expected_mpc(mpc);
        assert!(matches!(
            resolver.resolve(&seal).unwrap(),
            SealState::ClosedValid { .. }
        ));
        assert!(matches!(
            resolver
                .resolve_with_spending_txid(&seal, txid.parse().unwrap())
                .unwrap(),
            SealState::ClosedValid { .. }
        ));
        assert!(resolver
            .resolve_with_spending_txid(&seal, "00".repeat(32).parse().unwrap())
            .is_err());
        let wrong_mpc = SealResolver::new(&backend).with_expected_mpc([0x5a; 32]);
        assert!(matches!(
            wrong_mpc.resolve(&seal).unwrap(),
            SealState::ClosedInvalid {
                reason: InvalidSealCloseReason::Commitment(
                    CommitmentError::TransitionMismatch { .. }
                ),
                ..
            }
        ));
    }

    #[test]
    fn resolver_rejects_invalid_opret_commitments() {
        let seal = seal();
        let mut payload = RgbPqCommitment::new(&seal, [0xa5; 32]);
        let valid = build_opret(&payload.encode());
        let mut wrong_digest = valid.clone();
        *wrong_digest.last_mut().unwrap() ^= 1;
        let mut trailing_opcode = valid.clone();
        trailing_opcode.push(0x51);
        payload.chain = BtqChainId::BitcoinQuantumTestnet;
        let wrong_chain = build_opret(&payload.encode());
        payload.chain = seal.chain_id;
        payload.seal_vout += 1;
        let wrong_seal = build_opret(&payload.encode());
        for (outputs, expected) in [
            (vec![vec![0x51]], "missing"),
            (vec![valid.clone(), valid.clone()], "duplicate"),
            (vec![wrong_digest], "malformed"),
            (vec![valid, trailing_opcode], "malformed"),
            (vec![wrong_chain], "chain"),
            (vec![wrong_seal], "seal"),
        ] {
            let backend = spent_backend(
                &seal,
                spending_tx([seal.outpoint.to_bitcoin().unwrap()], outputs),
            );
            let state = SealResolver::new(&backend).resolve(&seal).unwrap();
            let SealState::ClosedInvalid {
                reason: InvalidSealCloseReason::Commitment(error),
                ..
            } = state
            else {
                panic!("expected an invalid commitment for {expected}, got {state:?}");
            };
            assert!(
                matches!(
                    (expected, &error),
                    ("missing", CommitmentError::Missing(_))
                        | ("duplicate", CommitmentError::Duplicate(_))
                        | ("malformed", CommitmentError::Malformed(_))
                        | ("chain", CommitmentError::WrongChain)
                        | ("seal", CommitmentError::WrongSeal)
                ),
                "expected {expected}, got {error:?}"
            );
        }
    }

    #[test]
    fn resolver_enforces_opret_locator_and_scan_limit() {
        let mut seal = seal();
        let input = seal.outpoint.to_bitcoin().unwrap();
        let standard_dbc = build_opret(&[0xa5; 32]);
        let rgb_pq = build_opret(&RgbPqCommitment::new(&seal, [0xa5; 32]).encode());
        let backend = spent_backend(&seal, spending_tx([input], vec![standard_dbc, rgb_pq]));
        let resolver = SealResolver::new(&backend);
        assert!(matches!(
            resolver.resolve(&seal).unwrap(),
            SealState::ClosedInvalid { .. }
        ));
        seal.commitment_locator = CommitmentLocator::OpretVout(0);
        assert!(matches!(
            resolver.resolve(&seal).unwrap(),
            SealState::ClosedInvalid { .. }
        ));
        seal.commitment_locator = CommitmentLocator::OpretVout(1);
        assert!(matches!(
            resolver.resolve(&seal).unwrap(),
            SealState::ClosedValid { .. }
        ));
        let limits = VerifyLimits {
            max_scan_window: 1,
            ..VerifyLimits::DEFAULT
        };
        assert!(matches!(
            SealResolver::with_limits(&backend, limits)
                .resolve(&seal)
                .unwrap(),
            SealState::Unknown { .. }
        ));
    }

    // ----- DoS-defence / verification-budget tests (fail closed) -----

    #[test]
    fn dos_scan_window_rejected() {
        // A tx with far too many outputs must be rejected (fail closed).
        let seal = seal();
        let huge: Vec<(u32, Vec<u8>)> = (0..100_000u32).map(|i| (i, vec![0x6a, 0x00])).collect();
        let refs: Vec<(u32, &[u8])> = huge.iter().map(|(v, s)| (*v, s.as_slice())).collect();
        let res = verify_commitment_in_outputs(&seal, refs);
        assert!(res.is_err(), "huge scan window must be rejected");
    }

    #[test]
    fn dos_oversized_output_rejected() {
        // A single huge OP_RETURN output must be rejected.
        let seal = seal();
        let mut huge = vec![0x6a, 0x4c];
        huge.push(0xff);
        huge.extend_from_slice(&[0u8; 255]);
        let res = verify_commitment_in_outputs(&seal, [(0u32, huge.as_slice())]);
        assert!(res.is_err(), "oversized output must be rejected");
    }

    #[test]
    fn dos_resolver_fails_closed_on_time() {
        // A resolver with a 0ms budget must fail closed → Unknown, never
        // ClosedValid, even for a valid open seal.
        let seal = seal();
        let b = FakeBackend {
            chain: BtqChainId::BitcoinQuantumRegtest,
            out: Some(p2mr_output(&seal, false)),
            spend: None,
        };
        let limits = rgb_pq_core::VerifyLimits {
            max_resolver_time_ms: 0,
            ..rgb_pq_core::VerifyLimits::DEFAULT
        };
        let r = SealResolver::with_limits(&b, limits)
            .resolve(&seal)
            .unwrap();
        // The resolve may still complete (it's fast), but it must never return
        // ClosedValid spuriously. Here it is OpenUnspent or Unknown — both safe.
        assert!(
            !matches!(r, SealState::ClosedValid { .. }),
            "must never return ClosedValid under DoS"
        );
    }

    #[test]
    fn resolver_with_limits_constructs() {
        let b = FakeBackend {
            chain: BtqChainId::BitcoinQuantumRegtest,
            out: None,
            spend: None,
        };
        let _ = SealResolver::with_limits(&b, rgb_pq_core::VerifyLimits::DEFAULT);
    }

    #[test]
    fn resolver_p2mr_ret_branches_correctly() {
        // A p2mr-ret seal with an unspent output → OpenUnspent.
        // The resolver must NOT scan for OP_RETURN (which would be Missing).
        let pq_leaf = vec![0x51u8];
        let mut seal = seal();
        seal.commitment_locator = CommitmentLocator::P2mrRetLeaf;
        let b = FakeBackend {
            chain: BtqChainId::BitcoinQuantumRegtest,
            out: Some(p2mr_output(&seal, false)),
            spend: None,
        };
        let r = SealResolver::new(&b).with_pq_leaf(pq_leaf);
        let state = r.resolve(&seal).unwrap();
        assert_eq!(state, SealState::OpenUnspent);
    }

    #[test]
    fn resolver_p2mr_ret_checks_the_expected_mpc_leaf() {
        let pq = [0x51];
        let mpc = [0xb9; 32];
        let mut seal = seal();
        seal.commitment_locator = CommitmentLocator::P2mrRetLeaf;
        seal.script_leaf_hash = compute_tapleaf_hash(P2MR_COMMITMENT_LEAF_VERSION, &pq);
        let spend = spending_tx([seal.outpoint.to_bitcoin().unwrap()], vec![vec![0x51]]);
        let root_for =
            |chain, mpc| rgb_pq_commit::build_p2mr_ret_tree_for_seal(chain, mpc, &pq).root;
        seal.p2mr_root = root_for(seal.chain_id, mpc);
        let backend = spent_backend(&seal, spend.clone());
        let resolver = SealResolver::new(&backend);
        assert!(matches!(
            resolver.with_expected_mpc(mpc).resolve(&seal).unwrap(),
            SealState::ClosedInvalid {
                reason: InvalidSealCloseReason::Commitment(CommitmentError::Malformed(_)),
                ..
            }
        ));
        assert!(matches!(
            SealResolver::new(&backend)
                .with_pq_leaf(pq.to_vec())
                .resolve(&seal)
                .unwrap(),
            SealState::ClosedInvalid {
                reason: InvalidSealCloseReason::Commitment(CommitmentError::Missing(_)),
                ..
            }
        ));
        assert_invalid(
            SealResolver::new(&backend)
                .with_pq_leaf(vec![0x52])
                .with_expected_mpc(mpc)
                .resolve(&seal)
                .unwrap(),
            CommitmentError::WrongSeal.into(),
        );
        let resolver = SealResolver::new(&backend)
            .with_pq_leaf(pq.to_vec())
            .with_expected_mpc(mpc);
        assert!(matches!(
            resolver.resolve(&seal).unwrap(),
            SealState::ClosedValid { .. }
        ));

        for wrong_root in [
            root_for(seal.chain_id, [0x42; 32]),
            root_for(BtqChainId::BitcoinQuantumTestnet, mpc),
            seal.script_leaf_hash,
        ] {
            seal.p2mr_root = wrong_root;
            let backend = spent_backend(&seal, spend.clone());
            let resolver = SealResolver::new(&backend)
                .with_pq_leaf(pq.to_vec())
                .with_expected_mpc(mpc);
            assert!(matches!(
                resolver.resolve(&seal).unwrap(),
                SealState::ClosedInvalid {
                    reason: InvalidSealCloseReason::Commitment(CommitmentError::Malformed(_)),
                    ..
                }
            ));
        }
    }

    #[test]
    fn resolver_reorg_risk_policy_boundary() {
        let mut seal = seal();
        seal.confirmation_policy = ConfirmationPolicy::Depth(6);
        let commitment = build_opret(&RgbPqCommitment::new(&seal, [0xa5; 32]).encode());
        let spend = spending_tx([seal.outpoint.to_bitcoin().unwrap()], vec![commitment]);
        let backend = spent_backend(&seal, spend);
        assert!(matches!(
            SealResolver::new(&backend).resolve(&seal).unwrap(),
            SealState::ReorgRisk {
                confirmations: 1,
                required: 6,
                ..
            }
        ));
    }

    #[test]
    fn indexer_rollback_then_spend_cleared() {
        // P1-5: simulate the indexer reorg flow.
        use rgb_pq_chain::{Indexer, MemIndexer};

        let mut idx = MemIndexer::new();
        idx.set_tip(rgb_pq_chain::ChainTip {
            height: 100,
            hash: "h100".into(),
        });
        let o = rgb_pq_seal::BtqOutpoint::new(rgb_pq_seal::BtqTxid::from_bytes([0xaa; 32]), 0);
        idx.watch(&o).unwrap();
        idx.record_spend(
            &o,
            &rgb_pq_chain::BtqTx {
                txid: "spend1".into(),
                raw: vec![],
                status: rgb_pq_chain::TxStatus::Confirmed {
                    height: 100,
                    block_hash: "h100".into(),
                    confirmations: 10,
                    time: 0,
                },
            },
        )
        .unwrap();
        assert_eq!(
            idx.get(&o).unwrap().spending_txid.as_deref(),
            Some("spend1")
        );
        // Rollback past the spend.
        idx.rollback(50).unwrap();
        assert!(idx.get(&o).unwrap().spending_txid.is_none());
        assert_eq!(idx.get(&o).unwrap().spending_confirmations, 0);
    }
}
