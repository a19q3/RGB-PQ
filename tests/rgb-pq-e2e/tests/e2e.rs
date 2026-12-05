//! The local end-to-end test. Runs offline by default; runs live when a BTQ
//! node is configured via the environment.

use rgb_pq_e2e::*;

#[test]
fn local_e2e_flow() {
    let cfg = read_live_config();
    let (mode, steps) = match try_connect(&cfg) {
        Some(mut client) => {
            // Include the Opret transfer in the live smoke test.
            let live_steps = run_live_flow(&mut client);
            let offline_steps = run_offline_flow();
            ("live", live_steps + offline_steps)
        }
        None => {
            println!("[e2e] no reachable BTQ node; running deterministic offline flow");
            let steps = run_offline_flow();
            ("offline", steps)
        }
    };
    assert!(
        steps >= 5,
        "expected at least 5 verified steps, got {steps}"
    );
    print_summary(mode, steps);
}

/// Live Dilithium2 RGB transfer with an Opret close. Runs when a BTQ node
/// is configured, for example via scripts/e2e-local.sh.
#[test]
fn live_close_with_opret_commitment() {
    let cfg = read_live_config();
    let Some(mut client) = try_connect(&cfg) else {
        eprintln!("[e2e-live] skipping live close test (no BTQ node)");
        return;
    };
    let steps = run_live_flow(&mut client);
    assert!(steps >= 6, "expected >=6 live steps, got {steps}");
    println!("[e2e-live] full live close verified ({steps} steps)");
}

/// Live Dilithium2 RGB transfer and P2MR-ret inclusion verification.
#[test]
fn live_p2mr_ret_commitment() {
    let cfg = read_live_config();
    let Some(mut client) = try_connect(&cfg) else {
        eprintln!("[e2e-ret] skipping P2MR-ret test (no BTQ node)");
        return;
    };
    let steps = run_live_p2mr_ret_flow(&mut client);
    assert!(steps >= 5, "expected >=5 p2mr-ret steps, got {steps}");
    println!("[e2e-ret] P2MR-ret commitment verified ({steps} steps)");
}

/// **Dilithium key rotation** live test: generates a real Dilithium key,
/// funds a P2MR output with a DILITHIUM_PUBKEYHASH leaf (not OP_TRUE), closes
/// it via the PQ path, and confirms. Skips cleanly when no node.
#[test]
fn live_dilithium_rotation() {
    let cfg = read_live_config();
    let Some(mut client) = try_connect(&cfg) else {
        eprintln!("[e2e-rot] skipping Dilithium rotation test (no BTQ node)");
        return;
    };
    let steps = run_live_dilithium_rotation_flow(&mut client);
    assert!(steps >= 4, "expected >=4 rotation steps, got {steps}");
    println!("[e2e-rot] Dilithium key rotation verified ({steps} steps)");
}

/// **Reorg simulation** live test: closes a Dilithium2 seal, mines 1 block,
/// then invalidates that block to simulate a reorg, and checks that the
/// resolver stops validating the close until it is mined again. Skips cleanly
/// when no node.
#[test]
fn live_reorg_simulation() {
    let cfg = read_live_config();
    let Some(mut client) = try_connect(&cfg) else {
        eprintln!("[e2e-reorg] skipping reorg simulation (no BTQ node)");
        return;
    };
    let steps = run_live_reorg_simulation(&mut client);
    assert!(steps >= 7, "expected >=7 reorg steps, got {steps}");
    println!("[e2e-reorg] reorg simulation verified ({steps} steps)");
}

/// Consensus on its own does not show that an output can only be spent with a
/// post-quantum signature. A `{Dilithium leaf, OP_TRUE leaf}` tree is closed
/// on the real node through both leaves; the resolver must reject each close
/// as a PQ seal however the seal is labelled. Skips cleanly when no node.
#[test]
fn live_rejects_non_pq_seal_closures() {
    let cfg = read_live_config();
    let Some(mut client) = try_connect(&cfg) else {
        eprintln!("[e2e-pq] skipping non-PQ seal rejection test (no BTQ node)");
        return;
    };
    let steps = run_live_non_pq_rejection_flow(&mut client);
    assert!(
        steps >= 3,
        "expected >=3 non-PQ rejection steps, got {steps}"
    );
    println!("[e2e-pq] non-PQ seal closures rejected ({steps} steps)");
}
