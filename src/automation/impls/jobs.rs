//! Asynchronous background command execution and shared automation runtime.
//!
//! `AutomationRuntime` pairs a process-scoped `SshPool` with a `JobManager` so
//! MCP callers can run long commands without hitting client RPC timeouts or
//! blocking subsequent tool calls.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use russh::{ChannelMsg, Sig};
use serde_json::{json, Value};
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;

use crate::config::Session;
use crate::ssh::{
    append_bounded, close_exec_channel, send_exec_stdin, ProgressCallback, SshPool,
};

use super::command_context;

const MAX_RUNNING_JOBS_TOTAL: usize = 32;
const MAX_RUNNING_JOBS_PER_OWNER: usize = 16;
const MAX_RETAINED_FINISHED_JOBS: usize = 64;
const FINISHED_JOB_TTL: Duration = Duration::from_secs(15 * 60);
const PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

pub(crate) const DEFAULT_BG_MAX_DURATION_SECONDS: u64 = 1800;
pub(crate) const MAX_BG_DURATION_SECONDS: u64 = 3600;
pub(crate) const DEFAULT_JOB_READ_BYTES: usize = 256 * 1024;
pub(crate) const MIN_JOB_READ_BYTES: usize = 1024;
pub(crate) const MAX_JOB_READ_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_POLL_WAIT_SECONDS: u64 = 60;

/// Shared process-level runtime owned by an MCP server (stdio or HTTP).
pub(crate) struct AutomationRuntime {
    pool: Arc<SshPool>,
    jobs: Arc<JobManager>,
}

impl AutomationRuntime {
    pub(crate) fn new() -> Arc<Self> {
        let pool = Arc::new(SshPool::new());
        let jobs = Arc::new(JobManager::new(pool.clone()));
        Arc::new(Self { pool, jobs })
    }

    pub(crate) fn pool(&self) -> &Arc<SshPool> {
        &self.pool
    }

    pub(crate) fn jobs(&self) -> &Arc<JobManager> {
        &self.jobs
    }

    /// Periodic maintenance: prune expired finished jobs and idle SSH connections.
    pub(crate) async fn evict_expired(&self) {
        self.jobs.prune_expired().await;
        self.pool.evict_expired().await;
    }

    /// Tear down all background jobs and pooled SSH connections for one owner
    /// (for example when an HTTP MCP session is deleted or expires).
    pub(crate) async fn close_owner(&self, owner: &str) {
        self.jobs.cancel_owner(owner).await;
        self.pool.close_owner(owner).await;
    }

    /// Graceful shutdown for server exit (stdio EOF or HTTP SIGTERM/Ctrl-C).
    pub(crate) async fn shutdown(&self) {
        self.jobs.shutdown().await;
        self.pool.shutdown().await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JobStatus {
    Starting,
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
}

impl JobStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
        }
    }

    pub(crate) fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::TimedOut | Self::Cancelled
        )
    }
}

struct JobInner {
    status: JobStatus,
    exit_code: Option<u32>,
    error: Option<String>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    finished_at: Option<Instant>,
    cancel_signal: Option<Sig>,
}

struct JobEntry {
    id: String,
    owner: String,
    session_id: String,
    command: String,
    scrub_secret: Option<String>,
    started_at: Instant,
    notify: Notify,
    cancel_token: CancellationToken,
    inner: StdMutex<JobInner>,
}

impl JobEntry {
    fn lock(&self) -> std::sync::MutexGuard<'_, JobInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_terminal(&self) -> bool {
        self.lock().status.is_terminal()
    }

    fn has_new_output_or_terminal(&self, stdout_offset: usize, stderr_offset: usize) -> bool {
        let inner = self.lock();
        inner.status.is_terminal()
            || inner.stdout.len() > stdout_offset
            || inner.stderr.len() > stderr_offset
    }

    fn snapshot_output(
        &self,
        stdout_offset: usize,
        stderr_offset: usize,
        max_bytes: usize,
    ) -> Value {
        let inner = self.lock();
        let (mut stdout, next_stdout_offset) =
            slice_utf8_safe(&inner.stdout, stdout_offset, max_bytes);
        let (mut stderr, next_stderr_offset) =
            slice_utf8_safe(&inner.stderr, stderr_offset, max_bytes);
        let mut error = inner.error.clone();
        if let Some(secret) = self.scrub_secret.as_deref() {
            stdout = command_context::scrub(&stdout, secret);
            stderr = command_context::scrub(&stderr, secret);
            error = error.map(|msg| command_context::scrub(&msg, secret));
        }
        let elapsed_ms = inner
            .finished_at
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(self.started_at)
            .as_millis() as u64;
        json!({
            "job_id": self.id,
            "session_id": self.session_id,
            "command": self.command,
            "status": inner.status.as_str(),
            "exit_code": inner.exit_code,
            "timed_out": inner.status == JobStatus::TimedOut,
            "error": error,
            "stdout": stdout,
            "stderr": stderr,
            "stdout_offset": stdout_offset.min(inner.stdout.len()),
            "next_stdout_offset": next_stdout_offset,
            "total_stdout_bytes": inner.stdout.len(),
            "stdout_truncated": inner.stdout_truncated,
            "stderr_offset": stderr_offset.min(inner.stderr.len()),
            "next_stderr_offset": next_stderr_offset,
            "total_stderr_bytes": inner.stderr.len(),
            "stderr_truncated": inner.stderr_truncated,
            "truncated": inner.stdout_truncated || inner.stderr_truncated,
            "elapsed_ms": elapsed_ms,
        })
    }

    fn summary(&self) -> Value {
        let inner = self.lock();
        let error = match (&inner.error, self.scrub_secret.as_deref()) {
            (Some(msg), Some(secret)) => Some(command_context::scrub(msg, secret)),
            (other, _) => other.clone(),
        };
        let elapsed_ms = inner
            .finished_at
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(self.started_at)
            .as_millis() as u64;
        json!({
            "job_id": self.id,
            "session_id": self.session_id,
            "command": self.command,
            "status": inner.status.as_str(),
            "exit_code": inner.exit_code,
            "timed_out": inner.status == JobStatus::TimedOut,
            "error": error,
            "total_stdout_bytes": inner.stdout.len(),
            "total_stderr_bytes": inner.stderr.len(),
            "elapsed_ms": elapsed_ms,
        })
    }

    fn startup_failure(&self) -> Option<String> {
        let inner = self.lock();
        if inner.status == JobStatus::Failed
            && inner.stdout.is_empty()
            && inner.stderr.is_empty()
        {
            inner.error.clone()
        } else {
            None
        }
    }

    fn byte_counts(&self) -> (usize, usize, JobStatus) {
        let inner = self.lock();
        (inner.stdout.len(), inner.stderr.len(), inner.status)
    }

    fn finish(&self, status: JobStatus, error: Option<String>) {
        let mut inner = self.lock();
        if !inner.status.is_terminal() {
            inner.status = status;
            if error.is_some() {
                inner.error = error;
            }
            inner.finished_at = Some(Instant::now());
        }
        drop(inner);
        self.notify.notify_waiters();
    }
}

pub(crate) struct JobStartRequest {
    pub(crate) owner: Option<String>,
    pub(crate) session: Session,
    pub(crate) jump: Vec<Session>,
    pub(crate) command: String,
    pub(crate) remote_command: String,
    pub(crate) stdin: Vec<u8>,
    pub(crate) scrub_secret: Option<String>,
    pub(crate) wait_duration: Duration,
    pub(crate) max_duration: Duration,
    pub(crate) max_output_bytes: usize,
    pub(crate) session_cancel: Option<CancellationToken>,
    pub(crate) progress: Option<ProgressCallback>,
}

pub(crate) struct JobManager {
    pool: Arc<SshPool>,
    jobs: Mutex<HashMap<String, Arc<JobEntry>>>,
}

impl JobManager {
    pub(crate) fn new(pool: Arc<SshPool>) -> Self {
        Self {
            pool,
            jobs: Mutex::new(HashMap::new()),
        }
    }

    /// Start a remote command in the background, optionally waiting up to
    /// `request.wait_duration` before returning the current state/output.
    pub(crate) async fn start_and_wait(&self, request: JobStartRequest) -> Result<Value> {
        let owner = request.owner.unwrap_or_default();
        let entry = self
            .spawn_job(
                owner.clone(),
                request.session,
                request.jump,
                request.command,
                request.remote_command,
                request.stdin,
                request.scrub_secret,
                request.max_duration,
                request.max_output_bytes,
                request.session_cancel,
            )
            .await?;

        if !request.wait_duration.is_zero() {
            wait_job(
                &entry,
                request.wait_duration,
                |job| job.is_terminal(),
                request.progress.as_ref(),
            )
            .await;
        }

        // If connection/auth failed during the initial wait without producing
        // any command output, surface it as a normal tool error and don't leave
        // a dead job behind.
        if let Some(error) = entry.startup_failure() {
            self.jobs.lock().await.remove(&entry.id);
            return Err(anyhow!(error));
        }

        Ok(entry.snapshot_output(0, 0, request.max_output_bytes))
    }

    /// Look up the `session_id` associated with a job in `owner`'s scope so the
    /// caller can verify current session visibility before exposing data.
    pub(crate) async fn job_session_id(
        &self,
        job_id: &str,
        owner: Option<&str>,
    ) -> Result<String> {
        let entry = self.get_owned(job_id, owner).await?;
        Ok(entry.session_id.clone())
    }

    /// Read incremental output and status of a background command job, with an
    /// optional long-poll `wait_duration`.
    pub(crate) async fn read_output(
        &self,
        job_id: &str,
        owner: Option<&str>,
        stdout_offset: usize,
        stderr_offset: usize,
        wait_duration: Duration,
        max_bytes: usize,
        progress: Option<&ProgressCallback>,
    ) -> Result<Value> {
        let entry = self.get_owned(job_id, owner).await?;
        if !wait_duration.is_zero() {
            wait_job(
                &entry,
                wait_duration,
                |job| job.has_new_output_or_terminal(stdout_offset, stderr_offset),
                progress,
            )
            .await;
        }
        Ok(entry.snapshot_output(stdout_offset, stderr_offset, max_bytes))
    }

    /// Cancel a running background job with an optional SSH signal.
    pub(crate) async fn cancel(
        &self,
        job_id: &str,
        owner: Option<&str>,
        signal: Sig,
    ) -> Result<Value> {
        let entry = self.get_owned(job_id, owner).await?;
        let was_terminal = {
            let mut inner = entry.lock();
            let terminal = inner.status.is_terminal();
            if !terminal {
                inner.cancel_signal = Some(signal);
            }
            terminal
        };
        if !was_terminal {
            entry.cancel_token.cancel();
            wait_job(
                &entry,
                Duration::from_millis(1500),
                |job| job.is_terminal(),
                None,
            )
            .await;
        }
        let mut summary = entry.summary();
        if let Some(obj) = summary.as_object_mut() {
            obj.insert("already_finished".into(), json!(was_terminal));
        }
        Ok(summary)
    }

    /// List active and recently finished jobs in `owner`'s scope whose
    /// `session_id` is in `visible_sessions`.
    pub(crate) async fn list(
        &self,
        owner: Option<&str>,
        status_filter: &str,
        visible_sessions: &HashSet<String>,
    ) -> Value {
        self.prune_expired().await;
        let owner = owner.unwrap_or_default();
        let mut items: Vec<Arc<JobEntry>> = {
            let jobs = self.jobs.lock().await;
            jobs.values()
                .filter(|job| job.owner == owner)
                .filter(|job| visible_sessions.contains(&job.session_id))
                .cloned()
                .collect()
        };
        items.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        let listed: Vec<Value> = items
            .into_iter()
            .filter(|job| match status_filter {
                "running" => !job.is_terminal(),
                "finished" => job.is_terminal(),
                _ => true,
            })
            .map(|job| job.summary())
            .collect();
        json!({ "jobs": listed })
    }

    async fn get_owned(&self, job_id: &str, owner: Option<&str>) -> Result<Arc<JobEntry>> {
        self.prune_expired().await;
        let owner = owner.unwrap_or_default();
        let jobs = self.jobs.lock().await;
        jobs.get(job_id)
            .filter(|job| job.owner == owner)
            .cloned()
            .ok_or_else(|| anyhow!("command job not found: {job_id}"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_job(
        &self,
        owner: String,
        session: Session,
        jump: Vec<Session>,
        command: String,
        remote_command: String,
        stdin: Vec<u8>,
        scrub_secret: Option<String>,
        max_duration: Duration,
        max_output_bytes: usize,
        session_cancel: Option<CancellationToken>,
    ) -> Result<Arc<JobEntry>> {
        self.prune_expired().await;

        let id = format!("job-{}", uuid::Uuid::new_v4().simple());
        let entry = Arc::new(JobEntry {
            id: id.clone(),
            owner: owner.clone(),
            session_id: session.id.clone(),
            command,
            scrub_secret,
            started_at: Instant::now(),
            notify: Notify::new(),
            cancel_token: CancellationToken::new(),
            inner: StdMutex::new(JobInner {
                status: JobStatus::Starting,
                exit_code: None,
                error: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                finished_at: None,
                cancel_signal: None,
            }),
        });

        {
            let mut jobs = self.jobs.lock().await;
            let running_total = jobs.values().filter(|j| !j.is_terminal()).count();
            if running_total >= MAX_RUNNING_JOBS_TOTAL {
                return Err(anyhow!(
                    "too many running background commands ({MAX_RUNNING_JOBS_TOTAL}); wait for or cancel existing jobs"
                ));
            }
            let running_owner = jobs
                .values()
                .filter(|j| j.owner == owner && !j.is_terminal())
                .count();
            if running_owner >= MAX_RUNNING_JOBS_PER_OWNER {
                return Err(anyhow!(
                    "too many running background commands for this session ({MAX_RUNNING_JOBS_PER_OWNER}); wait for or cancel existing jobs"
                ));
            }
            jobs.insert(id, entry.clone());
        }

        let pool = self.pool.clone();
        let worker_entry = entry.clone();
        tokio::spawn(async move {
            run_job_worker(
                worker_entry,
                pool,
                owner,
                session,
                jump,
                remote_command,
                stdin,
                max_duration,
                max_output_bytes,
                session_cancel,
            )
            .await;
        });

        Ok(entry)
    }

    pub(crate) async fn prune_expired(&self) {
        let mut jobs = self.jobs.lock().await;
        let now = Instant::now();
        jobs.retain(|_, entry| {
            let inner = entry.lock();
            match inner.finished_at {
                Some(done) => now.saturating_duration_since(done) <= FINISHED_JOB_TTL,
                None => true,
            }
        });

        let mut finished: Vec<(String, Instant)> = jobs
            .iter()
            .filter_map(|(id, entry)| entry.lock().finished_at.map(|t| (id.clone(), t)))
            .collect();
        if finished.len() > MAX_RETAINED_FINISHED_JOBS {
            finished.sort_by_key(|(_, done)| *done);
            let excess = finished.len() - MAX_RETAINED_FINISHED_JOBS;
            for (id, _) in finished.into_iter().take(excess) {
                jobs.remove(&id);
            }
        }
    }

    pub(crate) async fn cancel_owner(&self, owner: &str) {
        let owned: Vec<Arc<JobEntry>> = {
            let mut jobs = self.jobs.lock().await;
            let ids: Vec<String> = jobs
                .iter()
                .filter(|(_, job)| job.owner == owner)
                .map(|(id, _)| id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| jobs.remove(&id))
                .collect()
        };
        cancel_and_drain(owned).await;
    }

    pub(crate) async fn shutdown(&self) {
        let all: Vec<Arc<JobEntry>> = {
            let mut jobs = self.jobs.lock().await;
            jobs.drain().map(|(_, job)| job).collect()
        };
        cancel_and_drain(all).await;
    }
}

async fn cancel_and_drain(jobs: Vec<Arc<JobEntry>>) {
    if jobs.is_empty() {
        return;
    }
    for job in &jobs {
        job.cancel_token.cancel();
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        for job in &jobs {
            wait_job(job, Duration::from_millis(500), |j| j.is_terminal(), None).await;
        }
    })
    .await;
}

async fn wait_job<F>(
    entry: &JobEntry,
    wait_duration: Duration,
    predicate: F,
    progress: Option<&ProgressCallback>,
) where
    F: Fn(&JobEntry) -> bool,
{
    let started = tokio::time::Instant::now();
    let deadline = started + wait_duration;
    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);

    let mut progress_step: u64 = 0;
    let mut progress_tick = tokio::time::interval(PROGRESS_INTERVAL);
    progress_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    progress_tick.tick().await;

    loop {
        let notified = entry.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if predicate(entry) {
            return;
        }
        tokio::select! {
            biased;
            _ = &mut notified => {}
            _ = &mut sleep => return,
            _ = progress_tick.tick(), if progress.is_some() => {
                progress_step += 1;
                if let Some(cb) = progress {
                    let (out_len, err_len, status) = entry.byte_counts();
                    cb(
                        progress_step,
                        format!(
                            "{} ({}s elapsed, {} bytes stdout, {} bytes stderr)",
                            status.as_str(),
                            entry.started_at.elapsed().as_secs(),
                            out_len,
                            err_len,
                        ),
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_job_worker(
    entry: Arc<JobEntry>,
    pool: Arc<SshPool>,
    owner: String,
    session: Session,
    jump: Vec<Session>,
    remote_command: String,
    stdin: Vec<u8>,
    max_duration: Duration,
    max_output_bytes: usize,
    session_cancel: Option<CancellationToken>,
) {
    let deadline = tokio::time::Instant::now() + max_duration;
    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);

    let cancelled = async {
        match &session_cancel {
            Some(session_ct) => {
                tokio::select! {
                    _ = entry.cancel_token.cancelled() => {}
                    _ = session_ct.cancelled() => {}
                }
            }
            None => entry.cancel_token.cancelled().await,
        }
    };
    tokio::pin!(cancelled);

    let owner_opt = (!owner.is_empty()).then_some(owner.as_str());

    // Phase 1: connect / reuse pooled SSH transport, start exec channel, and send stdin + EOF.
    let (_conn, mut channel) = {
        let open = async {
            let (conn, channel, _reused) = pool
                .open_exec_channel(owner_opt, &session, &jump, &remote_command)
                .await?;
            send_exec_stdin(&channel, &stdin).await?;
            Ok::<_, anyhow::Error>((conn, channel))
        };
        tokio::pin!(open);
        tokio::select! {
            biased;
            _ = &mut cancelled => {
                entry.finish(JobStatus::Cancelled, None);
                return;
            }
            _ = &mut sleep => {
                entry.finish(JobStatus::TimedOut, None);
                return;
            }
            result = &mut open => match result {
                Ok((conn, channel)) => (conn, channel),
                Err(err) => {
                    entry.finish(JobStatus::Failed, Some(format!("{err:#}")));
                    return;
                }
            }
        }
    };

    {
        let mut inner = entry.lock();
        if !inner.status.is_terminal() {
            inner.status = JobStatus::Running;
        }
    }
    entry.notify.notify_waiters();

    // Phase 2: stream channel output until completion, cancellation, or deadline.
    loop {
        tokio::select! {
            biased;
            _ = &mut cancelled => {
                let sig = entry.lock().cancel_signal.clone().unwrap_or(Sig::TERM);
                close_exec_channel(&channel, Some(sig)).await;
                entry.finish(JobStatus::Cancelled, None);
                return;
            }
            _ = &mut sleep => {
                close_exec_channel(&channel, Some(Sig::TERM)).await;
                entry.finish(JobStatus::TimedOut, None);
                return;
            }
            message = channel.wait() => {
                let Some(message) = message else {
                    entry.finish(JobStatus::Completed, None);
                    return;
                };
                match message {
                    ChannelMsg::Data { data } => {
                        {
                            let mut inner = entry.lock();
                            let mut truncated = inner.stdout_truncated;
                            append_bounded(&mut inner.stdout, &data, max_output_bytes, &mut truncated);
                            inner.stdout_truncated = truncated;
                        }
                        entry.notify.notify_waiters();
                    }
                    ChannelMsg::ExtendedData { data, .. } => {
                        {
                            let mut inner = entry.lock();
                            let mut truncated = inner.stderr_truncated;
                            append_bounded(&mut inner.stderr, &data, max_output_bytes, &mut truncated);
                            inner.stderr_truncated = truncated;
                        }
                        entry.notify.notify_waiters();
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        entry.lock().exit_code = Some(exit_status);
                    }
                    ChannelMsg::Close => {
                        entry.finish(JobStatus::Completed, None);
                        return;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Parse an optional SSH signal name accepted by `cancel_command`.
pub(crate) fn parse_signal(name: Option<&str>) -> Result<Sig> {
    match name.unwrap_or("TERM").to_ascii_uppercase().as_str() {
        "TERM" | "SIGTERM" => Ok(Sig::TERM),
        "INT" | "SIGINT" => Ok(Sig::INT),
        "KILL" | "SIGKILL" => Ok(Sig::KILL),
        "HUP" | "SIGHUP" => Ok(Sig::HUP),
        other => Err(anyhow!(
            "unsupported signal: {other} (expected TERM, INT, KILL, or HUP)"
        )),
    }
}

/// Slice `[offset..offset+max_bytes]` without cutting a multi-byte UTF-8
/// sequence in half across incremental reads.
pub(crate) fn slice_utf8_safe(buf: &[u8], offset: usize, max_bytes: usize) -> (String, usize) {
    let start = offset.min(buf.len());
    if start >= buf.len() || max_bytes == 0 {
        return (String::new(), start);
    }
    let mut end = start.saturating_add(max_bytes).min(buf.len());
    if end < buf.len() {
        let mut back = 0;
        while end > start && back < 3 && (buf[end] & 0b1100_0000) == 0b1000_0000 {
            end -= 1;
            back += 1;
        }
        if end == start {
            end = start.saturating_add(max_bytes).min(buf.len());
        }
    }
    (String::from_utf8_lossy(&buf[start..end]).into_owned(), end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_incremental_slicing_never_splits_multibyte_chars() {
        let text = "你好世界!🚀end".as_bytes();
        let mut offset = 0;
        let mut reconstructed = String::new();
        while offset < text.len() {
            let (chunk, next) = slice_utf8_safe(text, offset, 5);
            assert!(next > offset, "must advance offset");
            assert!(!chunk.contains('\u{FFFD}'), "split utf-8 char: {chunk:?}");
            reconstructed.push_str(&chunk);
            offset = next;
        }
        assert_eq!(reconstructed, "你好世界!🚀end");
    }

    #[test]
    fn parse_signal_accepts_known_names_and_rejects_unknown() {
        assert!(matches!(parse_signal(None).unwrap(), Sig::TERM));
        assert!(matches!(parse_signal(Some("int")).unwrap(), Sig::INT));
        assert!(matches!(parse_signal(Some("SIGKILL")).unwrap(), Sig::KILL));
        assert!(matches!(parse_signal(Some("HUP")).unwrap(), Sig::HUP));
        assert!(parse_signal(Some("BOGUS")).is_err());
    }
}
