//! coverage-replayer: derive a small mainnet block set reproducing mega-evm and revm coverage.
#![cfg_attr(coverage_replayer_instrumented, feature(coverage_attribute))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(target_os = "linux")]
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "malloc_conf")]
pub static malloc_conf: &[u8] = b"background_thread:true,dirty_decay_ms:5000,muzzy_decay_ms:5000\0";
macro_rules! off_mods {
    ($($(#[$m:meta])* mod $n:ident;)*) => {
        $(#[cfg_attr(coverage_replayer_instrumented, coverage(off))] $(#[$m])* mod $n;)*
    };
}
off_mods! {
    mod backfill; mod bitset; #[path = "../build/checkouts.rs"] mod checkouts; mod covmap;
    mod inspect; mod llvm; mod profile_rt; mod report; mod setcover; mod spool; mod store; mod witness;
}
#[cfg(test)]
#[allow(dead_code)]
#[path = "../build/lockfile.rs"]
mod lockfile;
mod worker;
use clap::{Parser, Subcommand};
use eyre::Result;
use tracing_subscriber::EnvFilter;
#[derive(Parser, Debug)]
#[clap(name = "coverage-replayer", version, about)]
struct Cli {
    #[clap(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand, Debug)]
enum Cmd {
    Backfill(Box<backfill::BackfillArgs>),
    SetCover(setcover::SetCoverArgs),
    Report(report::ReportArgs),
    Inspect(inspect::InspectArgs),
    #[clap(hide = true)]
    InternalWorker(worker::WorkerArgs),
}
fn main() -> Result<()> {
    profile_rt::suppress_default_profile();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().cmd {
        Cmd::InternalWorker(args) => worker::run(args),
        Cmd::Backfill(args) => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(backfill::run(*args)),
        Cmd::SetCover(args) => setcover::run(args),
        Cmd::Report(args) => report::run(args),
        Cmd::Inspect(args) => inspect::run(args),
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser, error::ErrorKind};

    use super::*;
    #[test]
    fn cli_help_errors_and_debug_assert() {
        Cli::command().debug_assert();
        for argv in [
            vec!["coverage-replayer", "--help"],
            vec!["coverage-replayer", "inspect", "--help"],
            vec!["coverage-replayer", "backfill", "--help"],
        ] {
            let err = Cli::try_parse_from(&argv).expect_err("--help exits via Err");
            assert_eq!(err.kind(), ErrorKind::DisplayHelp, "{argv:?}: {err}");
        }
        let err = Cli::try_parse_from(["coverage-replayer", "inspect", "--bogus"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
        let msg = err.to_string();
        assert!(msg.contains("--bogus") && msg.contains("Usage:"), "{msg}");
    }
}
