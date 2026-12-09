//! Daemon-owned stateless stdio session pool for Mode B `mcpgear call`
//! keyed by `(server_id, descriptor_sha256)`, with aggressive idle reaping
//! so unused stdio servers consume 0 MB RAM.

use mcpgear_transports::StdioSession;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PoolKey {
    pub server_id: String,
    pub descriptor_sha256: String,
}

struct PooledEntry {
    session: Arc<Mutex<StdioSession>>,
    idle_timeout: Duration,
}

#[derive(Default)]
pub struct ModeBStdioPool {
    entries: Mutex<BTreeMap<PoolKey, PooledEntry>>,
}

impl ModeBStdioPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn get(&self, key: &PoolKey) -> Option<Arc<Mutex<StdioSession>>> {
        let mut map = self.entries.lock().await;
        if let Some(entry) = map.get(key) {
            let mut guard = entry.session.lock().await;
            if guard.is_exited() {
                drop(guard);
                map.remove(key);
                return None;
            }
            return Some(Arc::clone(&entry.session));
        }
        None
    }

    pub async fn insert(
        &self,
        key: PoolKey,
        session: StdioSession,
        idle_timeout: Duration,
    ) -> Arc<Mutex<StdioSession>> {
        let arc = Arc::new(Mutex::new(session));
        let mut map = self.entries.lock().await;
        if let Some(old) = map.insert(
            key,
            PooledEntry {
                session: Arc::clone(&arc),
                idle_timeout,
            },
        ) {
            let mut old_guard = old.session.lock().await;
            old_guard.shutdown().await;
        }
        arc
    }

    pub async fn remove(&self, key: &PoolKey) {
        let mut map = self.entries.lock().await;
        if let Some(entry) = map.remove(key) {
            let mut guard = entry.session.lock().await;
            guard.shutdown().await;
        }
    }

    /// Reaps any idle or exited stateless stdio children (called periodically by background task).
    pub async fn reap_idle(&self) -> usize {
        let mut to_reap = Vec::new();
        {
            let map = self.entries.lock().await;
            for (k, entry) in map.iter() {
                if let Ok(mut guard) = entry.session.try_lock()
                    && (guard.is_exited() || guard.last_used().elapsed() >= entry.idle_timeout) {
                        to_reap.push(k.clone());
                    }
            }
        }

        let mut count = 0;
        for key in to_reap {
            self.remove(&key).await;
            count += 1;
        }
        count
    }

    pub async fn shutdown_all(&self) {
        let drained: Vec<PooledEntry> = {
            let mut map = self.entries.lock().await;
            std::mem::take(&mut *map).into_values().collect()
        };
        for entry in drained {
            let mut guard = entry.session.lock().await;
            guard.shutdown().await;
        }
    }
}
