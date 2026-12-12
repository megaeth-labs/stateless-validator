//! Process-wide env lock for tests mutating environment variables (Rust 2024 `set_var` safety).
use std::sync::{Mutex, MutexGuard};
static ENV_LOCK: Mutex<()> = Mutex::new(());
pub fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
pub fn with_env_var<T>(
    guard: &MutexGuard<'_, ()>,
    key: &str,
    value: &str,
    f: impl FnOnce() -> T,
) -> T {
    with_env_vars(guard, &[(key, value)], f)
}
pub fn with_env_vars<T>(
    _guard: &MutexGuard<'_, ()>,
    vars: &[(&str, &str)],
    f: impl FnOnce() -> T,
) -> T {
    struct Unset<'a>(&'a [(&'a str, &'a str)]);
    impl Drop for Unset<'_> {
        fn drop(&mut self) {
            for (k, _) in self.0 {
                unsafe { std::env::remove_var(k) };
            }
        }
    }
    for (k, v) in vars {
        unsafe { std::env::set_var(k, v) };
    }
    let _unset = Unset(vars);
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn variables_are_removed_even_when_f_panics() {
        let guard = env_lock();
        let key = "STATELESS_TEST_UTILS_WITH_ENV_VARS_PANIC";
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_env_vars(&guard, &[(key, "set")], || panic!("f panics"))
            }))
            .is_err()
        );
        assert!(std::env::var(key).is_err());
    }
}
