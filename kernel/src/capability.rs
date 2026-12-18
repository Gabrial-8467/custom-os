use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Vfs,
    Pipe,
    IoPort,
    Thread,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions(u8);

impl Permissions {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const ADMIN: Self = Self(1 << 3);

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CapId(u64);

impl CapId {
    fn new() -> Self {
        static NEXT_CAP: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_CAP.fetch_add(1, Ordering::Relaxed))
    }

    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CapEntry {
    pub kind: ResourceKind,
    pub perms: Permissions,
}

/// Per-task capability table for enforcing least-privilege access control.
pub struct CapTable {
    entries: BTreeMap<CapId, CapEntry>,
}

impl CapTable {
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Grants a new capability for `kind` with `perms` and returns its [`CapId`].
    pub(crate) fn grant(&mut self, kind: ResourceKind, perms: Permissions) -> CapId {
        let id = CapId::new();
        self.entries.insert(id, CapEntry { kind, perms });
        id
    }

    /// Verifies that `id` exists, matches `kind`, and has all `required` permissions.
    pub fn check(&self, id: CapId, kind: ResourceKind, required: Permissions) -> bool {
        self.entries
            .get(&id)
            .is_some_and(|e| e.kind == kind && e.perms.contains(required))
    }

    /// Revokes the capability `id`.
    pub fn revoke(&mut self, id: CapId) -> bool {
        self.entries.remove(&id).is_some()
    }
}
