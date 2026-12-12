//! Chain specification and MegaETH hardfork activation.
use core::any::Any;
use std::{boxed::Box, vec, vec::Vec};

use alloy_genesis::Genesis;
use alloy_hardforks::{EthereumHardfork, EthereumHardforks, ForkCondition, Hardfork};
use alloy_op_hardforks::{OpHardfork, OpHardforks};
use alloy_primitives::Address;
use alloy_serde::OtherFields;
use mega_evm::{
    HardforkParams, MegaHardfork, MegaHardforks, SequencerRegistryConfig,
    SequencerRegistryRex6Config,
};
use reth_ethereum_forks::ChainHardforks;
use reth_optimism_chainspec::OpChainSpec;
#[derive(Default, Clone, Debug)]
pub struct ChainSpec {
    pub chain_id: u64,
    pub hardforks: ChainHardforks,
    pub sequencer_registry_config: Option<SequencerRegistryConfig>,
    pub sequencer_registry_rex6_config: Option<SequencerRegistryRex6Config>,
}
impl EthereumHardforks for ChainSpec {
    fn ethereum_fork_activation(&self, f: EthereumHardfork) -> ForkCondition {
        self.hardforks.fork(f)
    }
}
impl OpHardforks for ChainSpec {
    fn op_fork_activation(&self, f: OpHardfork) -> ForkCondition {
        self.hardforks.fork(f)
    }
}
impl MegaHardforks for ChainSpec {
    fn mega_fork_activation(&self, f: MegaHardfork) -> ForkCondition {
        self.hardforks.fork(f)
    }
    fn fork_params_any(&self, fork: MegaHardfork) -> Option<&(dyn Any + Send + Sync)> {
        match fork {
            MegaHardfork::Rex5 => {
                self.sequencer_registry_config.as_ref().map(|c| c as &(dyn Any + Send + Sync))
            }
            MegaHardfork::Rex6 => {
                self.sequencer_registry_rex6_config.as_ref().map(|c| c as &(dyn Any + Send + Sync))
            }
            _ => None,
        }
    }
}
impl ChainSpec {
    pub fn from_genesis(genesis: Genesis) -> Self {
        let extra = &genesis.config.extra_fields;
        let mega_hf = MegaethGenesisHardforks::extract_from(extra)
            .unwrap_or_else(|e| panic!("malformed MegaETH hardforks in genesis: {e}"));
        let (rex5, rex6) = (mega_hf.rex_5_time.is_some(), mega_hf.rex_6_time.is_some());
        assert!(
            !rex6 || mega_hf.rex_5_time.zip(mega_hf.rex_6_time).is_some_and(|(a, b)| a <= b),
            "genesis schedules Rex6 but Rex5 is missing or scheduled after it (rex5Time={:?}, rex6Time={:?})",
            mega_hf.rex_5_time,
            mega_hf.rex_6_time
        );
        macro_rules! load_reg {
            ($on:expr, $ty:ident, $name:literal) => {
                $on.then(|| {
                    let c = $ty::parse_required_from(extra)
                        .unwrap_or_else(|e| {
                            panic!("malformed or missing {} in genesis: {e}", $name)
                        })
                        .into_config();
                    c.validate().unwrap_or_else(|e| panic!("invalid {}: {e}", $name));
                    c
                })
            };
        }
        let sequencer_registry_config =
            load_reg!(rex5, MegaethGenesisSequencerRegistryConfig, "SequencerRegistryConfig");
        let sequencer_registry_rex6_config = load_reg!(
            rex6,
            MegaethGenesisSequencerRegistryRex6Config,
            "SequencerRegistryRex6Config"
        );
        let (chain_id, op) = (genesis.config.chain_id, OpChainSpec::from_genesis(genesis));
        let mut all = mega_hf.into_vec();
        all.extend(op.inner.hardforks.forks_iter().map(|(f, b)| (dyn_clone::clone_box(f), b)));
        Self {
            chain_id,
            hardforks: ChainHardforks::new(all),
            sequencer_registry_config,
            sequencer_registry_rex6_config,
        }
    }
}
#[derive(Default, Debug, Clone, Copy, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MegaethGenesisHardforks {
    pub mini_rex_time: Option<u64>,
    pub mini_rex_1_time: Option<u64>,
    pub mini_rex_2_time: Option<u64>,
    pub rex_time: Option<u64>,
    pub rex_1_time: Option<u64>,
    pub rex_2_time: Option<u64>,
    pub rex_3_time: Option<u64>,
    pub rex_4_time: Option<u64>,
    pub rex_5_time: Option<u64>,
    pub rex_6_time: Option<u64>,
}
impl MegaethGenesisHardforks {
    pub fn extract_from(others: &OtherFields) -> serde_json::Result<Self> {
        others.deserialize_as()
    }
    pub fn into_vec(self) -> Vec<(Box<dyn Hardfork>, ForkCondition)> {
        vec![
            (MegaHardfork::MiniRex.boxed(), self.mini_rex_time),
            (MegaHardfork::MiniRex1.boxed(), self.mini_rex_1_time),
            (MegaHardfork::MiniRex2.boxed(), self.mini_rex_2_time),
            (MegaHardfork::Rex.boxed(), self.rex_time),
            (MegaHardfork::Rex1.boxed(), self.rex_1_time),
            (MegaHardfork::Rex2.boxed(), self.rex_2_time),
            (MegaHardfork::Rex3.boxed(), self.rex_3_time),
            (MegaHardfork::Rex4.boxed(), self.rex_4_time),
            (MegaHardfork::Rex5.boxed(), self.rex_5_time),
            (MegaHardfork::Rex6.boxed(), self.rex_6_time),
        ]
        .into_iter()
        .filter_map(|(hf, ts)| ts.map(|t| (hf, ForkCondition::Timestamp(t))))
        .collect()
    }
}
#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MegaethGenesisSequencerRegistryConfig {
    pub rex5_initial_sequencer: Address,
    pub rex5_initial_admin: Address,
}
impl MegaethGenesisSequencerRegistryConfig {
    pub fn parse_required_from(others: &OtherFields) -> serde_json::Result<Self> {
        others.deserialize_as()
    }
    pub fn into_config(self) -> SequencerRegistryConfig {
        SequencerRegistryConfig {
            rex5_initial_sequencer: self.rex5_initial_sequencer,
            rex5_initial_admin: self.rex5_initial_admin,
        }
    }
}
#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MegaethGenesisSequencerRegistryRex6Config {
    pub rex6_min_rotation_delay: u64,
}
impl MegaethGenesisSequencerRegistryRex6Config {
    pub fn parse_required_from(others: &OtherFields) -> serde_json::Result<Self> {
        others.deserialize_as()
    }
    pub fn into_config(self) -> SequencerRegistryRex6Config {
        SequencerRegistryRex6Config { rex6_min_rotation_delay: self.rex6_min_rotation_delay }
    }
}

#[cfg(test)]
mod tests {
    use std::{format, string::ToString};

    use super::*;
    const A1: &str = "0x0000000000000000000000000000000000000001";
    const A2: &str = "0x0000000000000000000000000000000000000002";
    #[cfg(feature = "std")]
    const A0: &str = "0x0000000000000000000000000000000000000000";
    fn set(g: &mut Genesis, k: &str, v: impl serde::Serialize) {
        g.config.extra_fields.insert_value(k.to_string(), v).unwrap();
    }
    fn with_rex5(g: &mut Genesis, t: u64) {
        set(g, "rex5Time", t);
        set(g, "rex5InitialSequencer", A1);
        set(g, "rex5InitialAdmin", A2);
    }
    #[test]
    fn hardfork_merge_order_and_rex5_rex6_params() {
        use ForkCondition::Timestamp as Ts;
        let def = ChainSpec::from_genesis(Genesis::default());
        assert!(
            !def.hardforks.is_empty() &&
                def.fork_params::<SequencerRegistryConfig>().is_none() &&
                def.fork_params::<SequencerRegistryRex6Config>().is_none()
        );
        let mut g = Genesis::default();
        for (k, v) in [
            ("ecotoneTime", 1u64),
            ("graniteTime", 2),
            ("holoceneTime", 3),
            ("miniRexTime", 3),
            ("isthmusTime", 6),
            ("rex6MinRotationDelay", 7200),
        ] {
            set(&mut g, k, v);
        }
        let s = ChainSpec::from_genesis(g);
        let h = &s.hardforks;
        assert_eq!(
            (
                h.fork(EthereumHardfork::Cancun),
                h.fork(EthereumHardfork::Prague),
                h.fork(OpHardfork::Granite),
                h.fork(OpHardfork::Holocene),
                h.fork(OpHardfork::Isthmus),
                h.fork(MegaHardfork::MiniRex),
                h.fork(MegaHardfork::Rex6)
            ),
            (Ts(1), Ts(6), Ts(2), Ts(3), Ts(6), Ts(3), ForkCondition::Never)
        );
        assert!(s.sequencer_registry_rex6_config.is_none());
        let mut g = Genesis::default();
        for (i, fork) in MegaHardfork::VARIANTS.iter().enumerate() {
            let ts = i as u64 + 1;
            if *fork == MegaHardfork::Rex5 {
                with_rex5(&mut g, ts);
            } else {
                let (h, t) = fork.name().split_at(1);
                set(&mut g, &format!("{}{t}Time", h.to_ascii_lowercase()), ts);
            }
        }
        set(&mut g, "rex6MinRotationDelay", 7200u64);
        let s = ChainSpec::from_genesis(g);
        let exp: Vec<_> = MegaHardfork::VARIANTS.iter().map(|f| f.name()).collect();
        let act: Vec<_> =
            s.hardforks.forks_iter().map(|(f, _)| f.name()).filter(|n| exp.contains(n)).collect();
        assert_eq!(act, exp);
        let f: OtherFields = serde_json::from_str(r#"{"miniRexTime":1,"miniRex1Time":2,"miniRex2Time":3,"rexTime":4,"rex1Time":5,"rex2Time":6,"rex3Time":7,"rex4Time":8,"rex5Time":9,"rex6Time":10}"#).unwrap();
        let hf = MegaethGenesisHardforks::extract_from(&f).unwrap();
        assert_eq!(
            [
                hf.mini_rex_time,
                hf.mini_rex_1_time,
                hf.mini_rex_2_time,
                hf.rex_time,
                hf.rex_1_time,
                hf.rex_2_time,
                hf.rex_3_time,
                hf.rex_4_time,
                hf.rex_5_time,
                hf.rex_6_time
            ],
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map(Some)
        );
        let f5: OtherFields = serde_json::from_str(&format!(
            r#"{{"rex5Time":0,"rex5InitialSequencer":"{A1}","rex5InitialAdmin":"{A2}"}}"#
        ))
        .unwrap();
        let p5 = MegaethGenesisSequencerRegistryConfig::parse_required_from(&f5).unwrap();
        assert_eq!(
            (p5.rex5_initial_sequencer, p5.rex5_initial_admin),
            (Address::with_last_byte(1), Address::with_last_byte(2))
        );
        let f6: OtherFields =
            serde_json::from_str(r#"{"rex6Time":0,"rex6MinRotationDelay":7200}"#).unwrap();
        assert_eq!(
            MegaethGenesisSequencerRegistryRex6Config::parse_required_from(&f6)
                .unwrap()
                .rex6_min_rotation_delay,
            7200
        );
        for (t5, t6) in [(5u64, 5u64), (100, 200)] {
            let mut g = Genesis::default();
            with_rex5(&mut g, t5);
            set(&mut g, "rex6Time", t6);
            set(&mut g, "rex6MinRotationDelay", 7200u64);
            let s = ChainSpec::from_genesis(g);
            assert_eq!(
                (s.hardforks.fork(MegaHardfork::Rex5), s.hardforks.fork(MegaHardfork::Rex6)),
                (Ts(t5), Ts(t6))
            );
            assert_eq!(
                s.fork_params::<SequencerRegistryConfig>().unwrap().rex5_initial_sequencer,
                Address::with_last_byte(1)
            );
            assert_eq!(
                s.fork_params::<SequencerRegistryRex6Config>().unwrap().rex6_min_rotation_delay,
                7200
            );
            let ns: Vec<_> = s.hardforks.forks_iter().map(|(f, _)| f.name()).collect();
            assert!(
                ns.iter().position(|n| *n == MegaHardfork::Rex5.name()) <
                    ns.iter().position(|n| *n == MegaHardfork::Rex6.name())
            );
        }
    }
    #[cfg(feature = "std")]
    #[test]
    fn rex5_rex6_invalid_panics_and_mainnet_genesis() {
        type Case = (&'static str, fn(&mut Genesis));
        let cases: &[Case] = &[
            ("malformed MegaETH hardforks", |g| set(g, "rex5Time", "bad")),
            ("malformed MegaETH hardforks", |g| set(g, "rex6Time", "bad")),
            ("malformed or missing SequencerRegistryConfig", |g| set(g, "rex5Time", 0u64)),
            ("invalid SequencerRegistryConfig", |g| {
                set(g, "rex5Time", 0u64);
                set(g, "rex5InitialSequencer", A0);
                set(g, "rex5InitialAdmin", A2);
            }),
            ("invalid SequencerRegistryConfig", |g| {
                set(g, "rex5Time", 0u64);
                set(g, "rex5InitialSequencer", A1);
                set(g, "rex5InitialAdmin", A0);
            }),
            ("malformed or missing SequencerRegistryRex6Config", |g| {
                with_rex5(g, 0);
                set(g, "rex6Time", 0u64);
            }),
            ("malformed or missing SequencerRegistryRex6Config", |g| {
                with_rex5(g, 0);
                set(g, "rex6Time", 0u64);
                set(g, "rex6MinRotationDelay", "bad");
            }),
            ("invalid SequencerRegistryRex6Config", |g| {
                with_rex5(g, 0);
                set(g, "rex6Time", 0u64);
                set(g, "rex6MinRotationDelay", 0u64);
            }),
            ("genesis schedules Rex6 but Rex5 is missing or scheduled after it", |g| {
                set(g, "rex6Time", 0u64);
                set(g, "rex6MinRotationDelay", 7200u64);
            }),
            ("genesis schedules Rex6 but Rex5 is missing or scheduled after it", |g| {
                with_rex5(g, 10);
                set(g, "rex6Time", 5u64);
                set(g, "rex6MinRotationDelay", 7200u64);
            }),
        ];
        for (exp, setup) in cases {
            let mut g = Genesis::default();
            setup(&mut g);
            let err = ::std::panic::catch_unwind(|| ChainSpec::from_genesis(g)).unwrap_err();
            let msg = err
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| err.downcast_ref::<&str>().copied())
                .unwrap_or("");
            assert!(msg.contains(exp), "expected `{exp}`, got `{msg}`");
        }
        let spec = ChainSpec::from_genesis(
            stateless_test_utils::fixtures::TestFixtures::mainnet_shared().load_genesis().unwrap(),
        );
        for fork in MegaHardfork::VARIANTS {
            assert!(matches!(spec.hardforks.fork(*fork), ForkCondition::Timestamp(_)));
        }
    }
}
