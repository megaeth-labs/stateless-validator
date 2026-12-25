//! Replays every mainnet fixture block through the worker's execution path (LightWitness →
//! WitnessDatabase → replay_block) and checks gas / receipts root / logs bloom against the
//! header. Runs uninstrumented; coverage capture is exercised by the instrumented E2E runs.

use stateless_core::{
    LightWitness, LightWitnessExecutor, WitnessDatabase, WitnessExternalEnv, replay_block,
};
use stateless_test_utils::fixtures::TestFixtures;

#[test]
fn replays_mainnet_fixtures_with_header_sanity() {
    let fixtures = TestFixtures::mainnet_shared();
    let chain_config = fixtures.load_chain_config().expect("genesis");

    let paired = fixtures.paired_blocks();
    assert!(!paired.is_empty(), "no paired fixture blocks found");

    for (number, hash) in paired {
        let block = &fixtures.blocks[&hash];
        let header = &block.header.inner;
        let light = LightWitness::from(&fixtures.salt_witnesses[&hash]);
        let ext_envs = WitnessExternalEnv::from_light_witness(&light)
            .unwrap_or_else(|e| panic!("env oracle for block {number}: {e}"))
            .into_external_envs();
        let executor = LightWitnessExecutor::from(light);
        let db = WitnessDatabase { header, witness: &executor, contracts: &fixtures.contracts };

        let (_accounts, out) = replay_block(&chain_config, block, &db, ext_envs)
            .unwrap_or_else(|e| panic!("replay block {number}: {e}"));

        assert_eq!(out.gas_used, header.gas_used, "gas mismatch at block {number}");
        assert_eq!(
            out.receipts_root, header.receipts_root,
            "receipts root mismatch at block {number}"
        );
        assert_eq!(out.logs_bloom, header.logs_bloom, "logs bloom mismatch at block {number}");
    }
}
