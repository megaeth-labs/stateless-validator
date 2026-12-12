//! Thin wrapper around the LLVM profiler runtime linked by `-C instrument-coverage`.
use std::path::Path;

use eyre::Result;
#[cfg(coverage_replayer_instrumented)]
mod ffi {
    unsafe extern "C" {
        pub fn __llvm_profile_reset_counters();
        pub fn __llvm_profile_write_file() -> i32;
        pub fn __llvm_profile_set_filename(name: *const std::os::raw::c_char);
        #[cfg(target_os = "linux")]
        pub fn __llvm_profile_begin_data() -> *const u8;
        #[cfg(target_os = "linux")]
        pub fn __llvm_profile_end_data() -> *const u8;
        #[cfg(target_os = "linux")]
        pub fn __llvm_profile_begin_counters() -> *const u64;
        #[cfg(target_os = "linux")]
        pub fn __llvm_profile_end_counters() -> *const u64;
    }
}
#[cfg(all(coverage_replayer_instrumented, target_os = "linux"))]
pub fn live_profile_bounds() -> (*const u8, *const u8, *const u64, *const u64) {
    unsafe {
        (
            ffi::__llvm_profile_begin_data(),
            ffi::__llvm_profile_end_data(),
            ffi::__llvm_profile_begin_counters(),
            ffi::__llvm_profile_end_counters(),
        )
    }
}
#[cfg(coverage_replayer_instrumented)]
pub fn reset_counters() {
    unsafe { ffi::__llvm_profile_reset_counters() }
}
#[cfg(not(coverage_replayer_instrumented))]
pub fn reset_counters() {}
#[cfg(coverage_replayer_instrumented)]
pub fn write_profraw(path: &Path) -> Result<()> {
    let _ = std::fs::remove_file(path);
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|e| eyre::eyre!("profraw path contains NUL: {e}"))?;
    let rc = unsafe {
        ffi::__llvm_profile_set_filename(c_path.as_ptr());
        ffi::__llvm_profile_write_file()
    };
    suppress_default_profile();
    eyre::ensure!(rc == 0, "__llvm_profile_write_file returned {rc}");
    Ok(())
}
#[cfg(not(coverage_replayer_instrumented))]
pub fn write_profraw(_path: &Path) -> Result<()> {
    eyre::bail!(
        "this binary was built without coverage instrumentation; rebuild with \
         RUSTC_WRAPPER=\"$PWD/bin/coverage-replayer/cov-rustc-wrapper.sh\" \
         cargo build --profile coverage -p coverage-replayer \
         --target \"$(rustc -vV | sed -n 's/host: //p')\""
    )
}
#[cfg(coverage_replayer_instrumented)]
pub fn suppress_default_profile() {
    static DEV_NULL: &std::ffi::CStr = c"/dev/null";
    unsafe { ffi::__llvm_profile_set_filename(DEV_NULL.as_ptr()) }
}
#[cfg(not(coverage_replayer_instrumented))]
pub fn suppress_default_profile() {}
pub const fn is_instrumented_build() -> bool {
    cfg!(coverage_replayer_instrumented)
}
pub fn ensure_literal_profile_dir(dir: &Path) -> Result<()> {
    eyre::ensure!(
        !dir.as_os_str().as_encoded_bytes().contains(&b'%'),
        "{} contains '%', which the LLVM profile runtime reads as a filename pattern",
        dir.display()
    );
    Ok(())
}
pub fn own_executable() -> Result<std::path::PathBuf> {
    if cfg!(target_os = "linux") {
        Ok(std::path::PathBuf::from(format!("/proc/{}/exe", std::process::id())))
    } else {
        Ok(std::env::current_exe()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_dir_validation_and_own_executable() {
        ensure_literal_profile_dir(Path::new("/scans/pool/tmp")).unwrap();
        let err = ensure_literal_profile_dir(Path::new("/scans/100%pool/tmp")).unwrap_err();
        assert!(err.to_string().contains("100%pool"), "{err}");
        let own = std::fs::canonicalize(own_executable().unwrap()).unwrap();
        assert_eq!(own, std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap());
    }
}
