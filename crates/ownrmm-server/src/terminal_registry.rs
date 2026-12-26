//! Every terminal of this server, from the browser's `open` until its end is recorded, and what ends one from outside
//! (`docs/spec/multi-tenancy.md`, `MT-159`, item 9, `MT-240`; `docs/spec/terminal.md`, `RT-10`, `RT-26`, `RT-57`; `P4.3c`).
//!
//! A withdrawal marks the terminals that it is about in one step under this registry's lock: from then on nothing is written for
//! them but `terminal.close`, and nothing that was printed is given out. The lock comes before that of a connection's terminals
//! and is never held together with the lock of the devices' connections (`MT-159`, item 10). Nothing waits under it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ownrmm_db::{Role, TerminalEndReason};
use ownrmm_proto::encoding::Id;
use tokio::sync::{Notify, watch};

use crate::terminals::TerminalHand;

/// Whose authority a change takes away (`MT-159`, item 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Withdrawal {
    /// This session ended.
    Session(Id),
    /// A factor changed: every session of the operator but the one that is kept.
    OtherSessions { operator: Id, keep: Id },
    /// The operator was disabled or recovered, or made or unmade a `super_admin`.
    Operator(Id),
    /// The operator's role in a tenant was removed or lowered. A `super_admin` has none there (`MT-66`).
    Role { tenant: Id, operator: Id },
    /// The tenant was archived.
    Tenant(Id),
    /// Technicians may open no terminal in this tenant any more.
    Technicians(Id),
    /// The tenant runs signed scripts only from now on.
    SignedMode(Id),
    /// The device was revoked.
    Device { tenant: Id, device: Id },
    /// The device's agent was removed.
    Agent { tenant: Id, device: Id },
}

impl Withdrawal {
    const fn reason(&self) -> TerminalEndReason {
        match self {
            Self::Session(_) | Self::OtherSessions { .. } => TerminalEndReason::SignedOut,
            Self::Operator(_) => TerminalEndReason::OperatorChanged,
            Self::Role { .. } => TerminalEndReason::RoleLost,
            Self::Tenant(_) => TerminalEndReason::TenantArchived,
            Self::Technicians(_) => TerminalEndReason::TerminalsDisabled,
            Self::SignedMode(_) => TerminalEndReason::SignedMode,
            Self::Device { .. } => TerminalEndReason::DeviceRevoked,
            Self::Agent { .. } => TerminalEndReason::AgentRemoved,
        }
    }

    fn is_about(&self, owner: &Owner) -> bool {
        match self {
            Self::Session(session) => owner.session == *session,
            Self::OtherSessions { operator, keep } => owner.operator == *operator && owner.session != *keep,
            Self::Operator(operator) => owner.operator == *operator,
            Self::Role { tenant, operator } => {
                owner.tenant == *tenant && owner.operator == *operator && owner.role != Role::SuperAdmin
            }
            Self::Tenant(tenant) | Self::SignedMode(tenant) => owner.tenant == *tenant,
            Self::Technicians(tenant) => owner.tenant == *tenant && owner.role == Role::Technician,
            Self::Device { tenant, device } | Self::Agent { tenant, device } => {
                owner.tenant == *tenant && owner.device == *device
            }
        }
    }
}

/// Whose terminal it is, for its whole life (`RT-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    /// The terminal.
    pub(crate) terminal: Id,
    /// The operator.
    pub(crate) operator: Id,
    /// Their session.
    pub(crate) session: Id,
    /// The role that it is opened with (`RT-9`, item 2).
    pub(crate) role: Role,
    /// The tenant.
    pub(crate) tenant: Id,
    /// The device.
    pub(crate) device: Id,
}

/// Why no terminal is taken in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotTaken {
    /// The operator, the device or the server has as many as it may (`RT-26`).
    Busy,
    /// The server stops, or has not looked for lost rows under its epoch yet (`MT-160`, item 4).
    NotReady,
}

struct Entry {
    owner: Owner,
    /// It counts for the limits of `RT-26`.
    has_place: bool,
    withdrawn: watch::Sender<Option<TerminalEndReason>>,
    /// What ends it on the device's connection, once it is there.
    hand: Option<TerminalHand>,
}

impl Entry {
    /// The first reason stays.
    fn withdraw(&self, reason: TerminalEndReason) {
        // The reason first: whoever sees that it was stopped finds why.
        self.withdrawn.send_if_modified(|current| {
            let is_first = current.is_none();
            current.get_or_insert(reason);
            is_first
        });
        if let Some(hand) = &self.hand {
            hand.stop();
        }
    }
}

#[derive(Default)]
struct Inner {
    is_stopping: bool,
    /// The epoch under which the server has looked for lost rows. Without one no terminal is opened.
    ready: Option<u64>,
    entries: BTreeMap<Id, Entry>,
}

/// The registry of `MT-240`.
pub(crate) struct Terminals {
    in_all: usize,
    for_an_operator: usize,
    for_a_device: usize,
    inner: Mutex<Inner>,
    /// A terminal is gone from the registry.
    gone: Notify,
    /// The epoch that was taken with the fence of the active server, for as long as this server holds that fence (`MT-241`).
    /// Each time it gets the fence it is another one.
    pub(crate) fence: watch::Sender<Option<u64>>,
    /// Something ended that this server does not record: a look is of use before its time.
    pub(crate) look: Notify,
    /// The server stops.
    stopping: watch::Sender<bool>,
}

impl fmt::Debug for Terminals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Terminals").field("entries", &self.lock().entries.len()).finish_non_exhaustive()
    }
}

impl Terminals {
    /// An empty registry with the limits of `RT-26`.
    pub(crate) fn new(in_all: usize, for_an_operator: usize, for_a_device: usize) -> Arc<Self> {
        Arc::new(Self {
            in_all,
            for_an_operator,
            for_a_device,
            inner: Mutex::new(Inner::default()),
            gone: Notify::new(),
            fence: watch::channel(None).0,
            look: Notify::new(),
            stopping: watch::channel(false).0,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes a terminal in, with its places, before its opening asks for any lock (`MT-240`, items 1 and 4).
    pub(crate) fn take(self: &Arc<Self>, owner: Owner) -> Result<Place, NotTaken> {
        let mut inner = self.lock();
        if inner.is_stopping || inner.ready.is_none() {
            return Err(NotTaken::NotReady);
        }
        let places = || inner.entries.values().filter(|entry| entry.has_place);
        let of_operator = places().filter(|entry| entry.owner.operator == owner.operator).count();
        let of_device = places().filter(|entry| entry.owner.device == owner.device).count();
        if of_operator >= self.for_an_operator
            || of_device >= self.for_a_device
            || places().count() >= self.in_all
            || inner.entries.contains_key(&owner.terminal)
        {
            return Err(NotTaken::Busy);
        }
        let (withdrawn, watches) = watch::channel(None);
        let terminal = owner.terminal.clone();
        inner.entries.insert(terminal.clone(), Entry { owner, has_place: true, withdrawn, hand: None });
        Ok(Place { terminals: Arc::clone(self), terminal, withdrawn: watches })
    }

    /// Says that a change is about to take authority away. The commit's own task carries it out (`MT-240`, item 3).
    pub(crate) fn announce(self: &Arc<Self>, withdrawal: Withdrawal) -> Announced {
        Announced { terminals: Arc::clone(self), withdrawal: Some(withdrawal) }
    }

    fn withdraw(&self, withdrawal: &Withdrawal, reason: TerminalEndReason) {
        let inner = self.lock();
        inner
            .entries
            .values()
            .filter(|entry| withdrawal.is_about(&entry.owner))
            .for_each(|entry| entry.withdraw(reason));
    }

    /// What ends a terminal on its device's connection.
    #[cfg(test)]
    pub(crate) fn hand(&self, terminal: &Id) -> Option<TerminalHand> {
        self.lock().entries.get(terminal).and_then(|entry| entry.hand.clone())
    }

    /// The names of all terminals whose end is not recorded yet (`MT-160`, item 4).
    pub(crate) fn names(&self) -> BTreeSet<Id> {
        self.lock().entries.keys().cloned().collect()
    }

    /// The server has looked for lost rows under this epoch. It counts for nothing if the fence was lost since, also when it is
    /// back by now: the epoch is another one then.
    pub(crate) fn is_ready(&self, epoch: u64) {
        let mut inner = self.lock();
        if *self.fence.borrow() == Some(epoch) {
            inner.ready = Some(epoch);
        }
    }

    /// The epoch under which terminals are opened now.
    pub(crate) fn epoch(&self) -> Option<u64> {
        self.lock().ready
    }

    /// The connection that held the fence is gone: no terminal is opened from now on (`MT-241`, item 1).
    pub(crate) fn fence_is_lost(&self) {
        let mut inner = self.lock();
        inner.ready = None;
        self.fence.send_replace(None);
    }

    /// The server holds the fence, and took this epoch with it (`MT-241`, item 2).
    pub(crate) fn fence_is_held(&self, epoch: u64) {
        let mut inner = self.lock();
        inner.ready = None;
        self.fence.send_replace(Some(epoch));
    }

    /// The server stops: every terminal ends, and none is taken in any more (`RT-42`).
    pub(crate) fn stop(&self) {
        let mut inner = self.lock();
        inner.is_stopping = true;
        self.stopping.send_replace(true);
        inner.entries.values().for_each(|entry| entry.withdraw(TerminalEndReason::ServerStopping));
    }

    /// Whether the server stops.
    pub(crate) fn stopping(&self) -> watch::Receiver<bool> {
        self.stopping.subscribe()
    }

    /// Returns when every end is recorded and every name is gone.
    pub(crate) async fn all_gone(&self) {
        loop {
            let changed = self.gone.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.lock().entries.is_empty() {
                return;
            }
            changed.await;
        }
    }
}

/// A withdrawal whose commit has not answered yet. Dropped without a word, because the commit failed or nobody knows, it ends the
/// same terminals as the server's own fault.
#[must_use = "a withdrawal that is dropped ends terminals as `server_error`"]
#[derive(Debug)]
pub(crate) struct Announced {
    terminals: Arc<Terminals>,
    withdrawal: Option<Withdrawal>,
}

impl Announced {
    /// The change is committed.
    pub(crate) fn carried_out(mut self) {
        if let Some(withdrawal) = self.withdrawal.take() {
            self.terminals.withdraw(&withdrawal, withdrawal.reason());
        }
    }
}

impl Drop for Announced {
    fn drop(&mut self) {
        if let Some(withdrawal) = &self.withdrawal {
            self.terminals.withdraw(withdrawal, TerminalEndReason::ServerError);
        }
    }
}

/// A terminal's entry, in the hands of its task. Its name goes when this is dropped, also by a panic.
#[derive(Debug)]
pub(crate) struct Place {
    terminals: Arc<Terminals>,
    terminal: Id,
    withdrawn: watch::Receiver<Option<TerminalEndReason>>,
}

impl Place {
    /// Why it was withdrawn, if it was. It can be cloned for whoever writes to the browser.
    pub(crate) fn withdrawn(&self) -> watch::Receiver<Option<TerminalEndReason>> {
        self.withdrawn.clone()
    }

    /// From now on a withdrawal ends it on the device's connection as well, in its own step. One that came before does so now.
    pub(crate) fn is_at(&self, hand: TerminalHand) {
        let mut inner = self.terminals.lock();
        if let Some(entry) = inner.entries.get_mut(&self.terminal) {
            if entry.withdrawn.borrow().is_some() {
                hand.stop();
            }
            entry.hand = Some(hand);
        }
    }

    /// It is no longer closing: its places are free, and its name stays (`MT-240`, item 2).
    pub(crate) fn give_back(&self) {
        if let Some(entry) = self.terminals.lock().entries.get_mut(&self.terminal) {
            entry.has_place = false;
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.terminals.lock().entries.remove(&self.terminal);
        self.terminals.gone.notify_waiters();
    }
}

#[cfg(test)]
#[path = "tests/terminal_registry.rs"]
mod tests;
