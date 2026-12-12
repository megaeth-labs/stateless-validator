#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() -> eyre::Result<()> {
    // Start SALT's shared CRS/committer precomputation before tokio runtime init so it overlaps
    // with runtime startup, DB open, genesis parse, and initial RPCs.
    if !std::env::args_os()
        .skip(1)
        .any(|a| a == "--help" || a == "-h" || a == "--version" || a == "-V")
    {
        let _ = std::thread::Builder::new().name("salt-warmup".into()).spawn(|| {
            let _ = salt::StateRoot::new(&salt::empty_salt::EmptySalt);
        });
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(stateless_validator::run())
}
