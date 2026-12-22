use std::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(0);
pub(crate) struct TestDir(std::path::PathBuf);
impl TestDir {
    pub(crate) fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wrp-local-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    pub(crate) fn path(&self) -> std::path::PathBuf {
        self.0.join("client.sqlite")
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
