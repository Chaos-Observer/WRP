//! A small process owns the temporary folder. It only removes the TempDir
//! it created itself. No path supplied on stdin or the command line is used
//! for deletion. On launcher death the OS closes the pipe to this process
//! and all of the voter supervision pipes independently.
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    time::{sleep, timeout},
};
use wrp_node::Result;

const PREFIX: &str = "wrp-play-";
const GRACE: Duration = Duration::from_secs(5);

pub struct Workspace {
    path: PathBuf,
    pub owner: Child,
    input: tokio::process::ChildStdin,
}

impl Workspace {
    pub async fn new() -> Result<Self> {
        let mut owner = Command::new(std::env::current_exe()?)
            .arg("__local_workspace")
            .env("TOKIO_WORKER_THREADS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        // Child::wait closes stdin even if the future is later cancelled.
        // Keep the supervision pipe outside Child while polling for failure.
        let input = owner.stdin.take().ok_or("missing_owner_pipe")?;
        let stdout = owner.stdout.take().ok_or("missing_workspace_pipe")?;
        let mut reader = BufReader::new(stdout.take(16_384));
        let mut line = String::new();
        timeout(Duration::from_secs(12), reader.read_line(&mut line)).await??;
        let path: PathBuf = serde_json::from_str(&line)?;
        if !path.is_absolute()
            || !line.ends_with('\n')
            || path.parent() != Some(std::env::temp_dir().as_path())
            || !path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(PREFIX))
            || !path.is_dir()
        {
            return Err("invalid_trial_directory".into());
        }
        Ok(Self { path, owner, input })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn close(mut self) -> Result<()> {
        self.input.write_all(b"X").await?;
        drop(self.input);
        let status = timeout(Duration::from_secs(12), self.owner.wait()).await??;
        if !status.success() || self.path.try_exists()? {
            return Err("workspace_cleanup_failed".into());
        }
        Ok(())
    }
}

pub async fn own() -> Result<()> {
    let temp = super::workspace(PREFIX)?;
    println!("{}", serde_json::to_string(temp.path())?);
    std::io::stdout().flush()?;
    let (notify, closed) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("wrp-cleanup".into())
        .spawn(move || {
            let mut byte = [0_u8];
            let clean = std::io::stdin().read_exact(&mut byte).is_ok() && byte == [b'X'];
            let _ = notify.send(clean);
        })?;
    tokio::pin!(closed);
    let drained = loop {
        tokio::select! {
            result = &mut closed => break result.unwrap_or(false),
            signal = tokio::signal::ctrl_c() => {
                // The launcher also receives Ctrl+C and will stop all voters.
                if signal.is_err() {
                    break closed.await.unwrap_or(false);
                }
            }
        }
    };
    if !drained {
        sleep(GRACE).await;
    }
    temp.close()?;
    Ok(())
}
