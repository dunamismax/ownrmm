//! The permission table: what each of the four roles may do, and what needs step-up (D-7, D-14).
//!
//! This is section 10 of `docs/spec/multi-tenancy.md` as data. Every row of that table is one [`Action`]
//! here, in the same order, and a test reads the document and fails unless the two say the same thing
//! (MT-80). The server decides every permission from this table and from nothing else (MT-64): a route names
//! its action in the route table, and [`decide`] is the one function that answers.
//!
//! Most cells are a plain yes or no. A few depend on something only the handler knows: whether a change
//! weakens a Defender policy, whether a script version is approved for technicians. Those are
//! [`Condition`]s, and a handler states them as [`Facts`]. The defaults fail safe: a permission that depends
//! on a condition is refused until the handler says the condition holds, and a step-up that depends on one
//! is demanded until the handler says it does not.

use ownrmm_db::Role;

/// A cell of the table that is neither yes nor no: the words are the document's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Condition {
    /// A technician reads the output of a job only if a technician could have started it (MT-88).
    JobATechnicianCouldStart,
    /// A technician reads a library script's text only where that version is approved for them (MT-70).
    ScriptApprovedForTechnicians,
    /// A technician opens a terminal only in a tenant whose settings allow it (MT-68).
    TenantAllowsTechnicianTerminals,
    /// The change weakens a Defender policy for some device (MT-63), or begins or stops patching for one (WU-58, WU-127).
    WeakensDefender,
    /// The request creates an enrollment token; revoking one needs no step-up.
    CreatesToken,
    /// The change is to a tag, and weakens a Defender policy (MT-63) or begins or stops patching (WU-127).
    TagChangeWeakensDefender,
    /// The change turns signed-script mode off or technician terminals on, or changes the root key or the list of
    /// keys that may sign (MT-71, MT-163).
    LoosensTenantSetting,
    /// The request creates a new tenant with `signed_script_mode: false` (`MT-277`, `Q-131`).
    CreatesTenantWithoutSignedMode,
    /// The change is to a global script, or to a global policy in a way that weakens Defender or
    /// can begin or stop patching (WU-127).
    GlobalScriptOrWeakerPolicy,
    /// The change is to how operators sign in (MT-71).
    ChangesSignIn,
    /// The request starts a rollout, goes on with one, or sets a PC aside. Reading, pausing and ending need no step-up
    /// (MT-193, UP-40).
    MovesRolloutOn,
    /// The restart request uses `away_sessions = "after_notice"` (`MT-261`, `Q-239`).
    RestartInterruptsAway,
}

impl Condition {
    /// Every condition.
    pub const ALL: [Self; 12] = [
        Self::JobATechnicianCouldStart,
        Self::ScriptApprovedForTechnicians,
        Self::TenantAllowsTechnicianTerminals,
        Self::WeakensDefender,
        Self::CreatesToken,
        Self::TagChangeWeakensDefender,
        Self::LoosensTenantSetting,
        Self::CreatesTenantWithoutSignedMode,
        Self::GlobalScriptOrWeakerPolicy,
        Self::ChangesSignIn,
        Self::MovesRolloutOn,
        Self::RestartInterruptsAway,
    ];

    /// The cell's text in the document, exactly.
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::JobATechnicianCouldStart => "for a job a technician could have started",
            Self::ScriptApprovedForTechnicians => "where it is approved for technicians",
            Self::TenantAllowsTechnicianTerminals => "where the tenant allows it (MT-68)",
            Self::WeakensDefender => "when it weakens Defender (MT-63) or changes patching (WU-127)",
            Self::CreatesToken => "to create",
            Self::TagChangeWeakensDefender => {
                "for a tag, when it weakens Defender (MT-63) or changes patching (WU-127)"
            }
            Self::LoosensTenantSetting => {
                "when it turns signed-script mode off or technician terminals on, or changes who may sign (MT-71)"
            }
            Self::CreatesTenantWithoutSignedMode => "without signed-script mode (Q-131)",
            Self::GlobalScriptOrWeakerPolicy => {
                "for a script (MT-71); for a policy when it weakens Defender (MT-63) or changes patching (WU-127)"
            }
            Self::ChangesSignIn => "for how operators sign in (MT-71)",
            Self::MovesRolloutOn => "to start one, to go on with one, or to set a PC aside (UP-35)",
            Self::RestartInterruptsAway => "when away_sessions is after_notice (Q-239)",
        }
    }

    fn bit(self) -> u16 {
        1 << (self as u16)
    }
}

/// What a handler knows about one request that the table asks about.
///
/// It starts from the safe side: nothing holds, and nothing is ruled out. A handler adds only what it has
/// established for this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Facts {
    holds: u16,
    ruled_out: u16,
}

impl Facts {
    /// Nothing established: every conditional permission is refused and every conditional step-up demanded.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The condition holds for this request.
    #[must_use]
    pub fn holds(mut self, condition: Condition) -> Self {
        self.holds |= condition.bit();
        self.ruled_out &= !condition.bit();
        self
    }

    /// The condition has been checked and does not hold for this request.
    #[must_use]
    pub fn rules_out(mut self, condition: Condition) -> Self {
        self.ruled_out |= condition.bit();
        self.holds &= !condition.bit();
        self
    }

    fn does_hold(self, condition: Condition) -> bool {
        self.holds & condition.bit() != 0
    }

    fn is_ruled_out(self, condition: Condition) -> bool {
        self.ruled_out & condition.bit() != 0
    }
}

/// One role's cell in one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// The role may.
    Yes,
    /// The role may not.
    No,
    /// The role may when the condition holds.
    When(Condition),
}

/// A row's step-up cell (MT-67).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUp {
    /// No step-up.
    Never,
    /// Always, whatever the role.
    Always,
    /// When the condition holds; demanded unless the handler has ruled it out.
    When(Condition),
}

/// Which part of the table a row is in, which is also what it acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// Inside one tenant, named in the route's path.
    Tenant,
    /// The platform: no tenant.
    Platform,
    /// The operator's own account.
    OwnAccount,
}

impl Section {
    /// The section's heading in the document.
    #[must_use]
    pub fn heading(self) -> &'static str {
        match self {
            Self::Tenant => "In a tenant",
            Self::Platform => "On the platform",
            Self::OwnAccount => "Their own account",
        }
    }
}

/// One row of the permission table. The variants are in the document's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// See devices, inventory, metrics, alerts, compliance and patch state.
    SeeDevices,
    /// See policies, their assignments and a device's effective policy.
    SeePolicies,
    /// See that a job ran.
    SeeJobs,
    /// Read a job's output.
    ReadJobOutput,
    /// Read a library script's text.
    ReadScriptText,
    /// Export reports.
    ExportReports,
    /// Read the tenant's audit log.
    ReadTenantAudit,
    /// Run an approved library script.
    RunApprovedScript,
    /// Cancel a job.
    CancelJob,
    /// Run an ad-hoc script.
    RunAdHocScript,
    /// Open an interactive terminal.
    OpenTerminal,
    /// Request a reboot.
    RequestReboot,
    /// Start a RustDesk session.
    StartRustDesk,
    /// Install or repair RustDesk.
    InstallRustDesk,
    /// Approve, decline or hold an update.
    DecideUpdate,
    /// Acknowledge an alert.
    AcknowledgeAlert,
    /// Create, edit or approve a script in the tenant's library.
    EditTenantLibrary,
    /// Create, edit or assign a policy.
    EditPolicy,
    /// Create or revoke an enrollment token.
    ManageEnrollmentTokens,
    /// Revoke a device.
    RevokeDevice,
    /// Move a device, set its ring or tags.
    PlaceDevice,
    /// Create, edit or delete a schedule or a triggered remediation.
    EditSchedule,
    /// Uninstall an agent.
    UninstallAgent,
    /// Manage sites, tags, alert routes and backup monitors.
    ManageTenantObjects,
    /// Give or remove a tenant role.
    ManageTenantRoles,
    /// Change the tenant's settings.
    ChangeTenantSettings,
    /// Create a tenant.
    CreateTenant,
    /// Archive a tenant.
    ArchiveTenant,
    /// Create, disable or change an operator.
    ManageOperators,
    /// See operators and which sign-in methods each has (OA-24, OA-76).
    SeeOperators,
    /// Edit the global script library and the global policy.
    EditGlobalLibraryAndPolicy,
    /// Change server settings.
    ChangeServerSettings,
    /// Roll out a release of the agent (UP-32).
    RollOutAgent,
    /// Read the platform audit log, and views across tenants.
    ReadAcrossTenants,
    /// Add or remove one's own passkey, change one's password or TOTP.
    ChangeOwnCredentials,
}

/// A row: its words in the document, each role's cell, and the step-up cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    /// The action.
    pub action: Action,
    /// Where it acts.
    pub section: Section,
    /// The row's first cell in the document, exactly.
    pub label: &'static str,
    /// `super_admin`.
    pub super_admin: Grant,
    /// `tenant_admin`.
    pub tenant_admin: Grant,
    /// `technician`.
    pub technician: Grant,
    /// `auditor`.
    pub auditor: Grant,
    /// Step-up.
    pub step_up: StepUp,
}

impl Row {
    /// The cell of one role.
    #[must_use]
    pub fn grant(&self, role: Role) -> Grant {
        match role {
            Role::SuperAdmin => self.super_admin,
            Role::TenantAdmin => self.tenant_admin,
            Role::Technician => self.technician,
            Role::Auditor => self.auditor,
        }
    }
}

const fn row(action: Action, section: Section, label: &'static str, cells: [Grant; 4], step_up: StepUp) -> Row {
    let [super_admin, tenant_admin, technician, auditor] = cells;
    Row { action, section, label, super_admin, tenant_admin, technician, auditor, step_up }
}

const YES: Grant = Grant::Yes;
const NO: Grant = Grant::No;
/// Every role may.
const ALL_FOUR: [Grant; 4] = [YES, YES, YES, YES];
/// Every role but the auditor.
const NOT_AUDITOR: [Grant; 4] = [YES, YES, YES, NO];
/// A `super_admin` and the tenant's `tenant_admin`.
const ADMINS: [Grant; 4] = [YES, YES, NO, NO];
/// A `super_admin` alone.
const PLATFORM: [Grant; 4] = [YES, NO, NO, NO];

/// The table, in the document's order.
pub static TABLE: [Row; 35] = {
    use Action as A;
    use Condition as C;
    use Section::{OwnAccount, Platform, Tenant};
    use StepUp::{Always, Never, When};
    [
        row(
            A::SeeDevices,
            Tenant,
            "See devices, inventory, metrics, alerts, compliance and patch state",
            ALL_FOUR,
            Never,
        ),
        row(A::SeePolicies, Tenant, "See policies, their assignments and a device's effective policy", ALL_FOUR, Never),
        row(
            A::SeeJobs,
            Tenant,
            "See that a job ran: who, what script by its hash, when, and how it ended",
            ALL_FOUR,
            Never,
        ),
        row(
            A::ReadJobOutput,
            Tenant,
            "Read a job's output",
            [YES, YES, Grant::When(C::JobATechnicianCouldStart), NO],
            Never,
        ),
        row(
            A::ReadScriptText,
            Tenant,
            "Read a library script's text",
            [YES, YES, Grant::When(C::ScriptApprovedForTechnicians), NO],
            Never,
        ),
        row(A::ExportReports, Tenant, "Export compliance, patch and inventory reports", ALL_FOUR, Never),
        row(A::ReadTenantAudit, Tenant, "Read the tenant's audit log", [YES, YES, NO, YES], Never),
        row(
            A::RunApprovedScript,
            Tenant,
            "Run a script from the library that is approved for technicians",
            NOT_AUDITOR,
            Never,
        ),
        row(A::CancelJob, Tenant, "Cancel a job they could have started", NOT_AUDITOR, Never),
        row(A::RunAdHocScript, Tenant, "Run an ad-hoc script", ADMINS, Always),
        row(
            A::OpenTerminal,
            Tenant,
            "Open an interactive terminal",
            [YES, YES, Grant::When(C::TenantAllowsTechnicianTerminals), NO],
            Always,
        ),
        row(A::RequestReboot, Tenant, "Request a reboot", NOT_AUDITOR, When(C::RestartInterruptsAway)),
        row(A::StartRustDesk, Tenant, "Start a RustDesk session", NOT_AUDITOR, Never),
        row(A::InstallRustDesk, Tenant, "Install or repair RustDesk from the verified installer", NOT_AUDITOR, Never),
        row(A::DecideUpdate, Tenant, "Approve, decline or hold an update", NOT_AUDITOR, Never),
        row(A::AcknowledgeAlert, Tenant, "Acknowledge an alert", NOT_AUDITOR, Never),
        row(A::EditTenantLibrary, Tenant, "Create, edit or approve a script in the tenant's library", ADMINS, Always),
        row(A::EditPolicy, Tenant, "Create, edit or assign a policy", ADMINS, When(C::WeakensDefender)),
        row(A::ManageEnrollmentTokens, Tenant, "Create or revoke an enrollment token", ADMINS, When(C::CreatesToken)),
        row(A::RevokeDevice, Tenant, "Revoke a device", ADMINS, Always),
        row(
            A::PlaceDevice,
            Tenant,
            "Move a device between sites, set its ring or tags",
            ADMINS,
            When(C::WeakensDefender),
        ),
        row(
            A::EditSchedule,
            Tenant,
            "Create, edit or delete a schedule or a triggered remediation (`P2.7`)",
            ADMINS,
            Always,
        ),
        row(A::UninstallAgent, Tenant, "Uninstall an agent", ADMINS, Always),
        row(
            A::ManageTenantObjects,
            Tenant,
            "Manage sites, tags, alert routes and backup monitors",
            ADMINS,
            When(C::TagChangeWeakensDefender),
        ),
        row(A::ManageTenantRoles, Tenant, "Give or remove a tenant role in this tenant", ADMINS, Always),
        row(
            A::ChangeTenantSettings,
            Tenant,
            "Change the tenant's settings, signed-script mode included",
            ADMINS,
            When(C::LoosensTenantSetting),
        ),
        row(A::CreateTenant, Platform, "Create a tenant", PLATFORM, When(C::CreatesTenantWithoutSignedMode)),
        row(A::ArchiveTenant, Platform, "Archive a tenant", PLATFORM, Always),
        row(
            A::ManageOperators,
            Platform,
            "Create, disable or change an operator; make a `super_admin`",
            PLATFORM,
            Always,
        ),
        row(A::SeeOperators, Platform, "See operators and which sign-in methods each has", PLATFORM, Never),
        row(
            A::EditGlobalLibraryAndPolicy,
            Platform,
            "Edit the global script library and the global policy",
            PLATFORM,
            When(C::GlobalScriptOrWeakerPolicy),
        ),
        row(A::ChangeServerSettings, Platform, "Change server settings", PLATFORM, When(C::ChangesSignIn)),
        row(A::RollOutAgent, Platform, "Roll out a release of the agent (UP-32)", PLATFORM, When(C::MovesRolloutOn)),
        row(
            A::ReadAcrossTenants,
            Platform,
            "Read the platform audit log, and views across tenants (MT-44)",
            PLATFORM,
            Never,
        ),
        row(
            A::ChangeOwnCredentials,
            OwnAccount,
            "Add or remove their own passkey, change their password or TOTP",
            ALL_FOUR,
            Always,
        ),
    ]
};

impl Action {
    /// The action's row. The table holds exactly one row for each action, in the order the actions are
    /// declared; a test holds it to that, so the position is the action's own number.
    #[must_use]
    pub fn row(self) -> &'static Row {
        TABLE.get(self as usize).filter(|row| row.action == self).unwrap_or_else(|| {
            // Unreachable while the test of the table's order passes: fall back to a search.
            TABLE.iter().find(|row| row.action == self).unwrap_or(&TABLE[0])
        })
    }

    /// Where the action acts.
    #[must_use]
    pub fn section(self) -> Section {
        self.row().section
    }
}

/// What the table says about one action, for one role, given what the handler established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The role may not.
    Denied,
    /// The role may.
    Allowed {
        /// Whether the session must also hold a fresh proof of a second factor (MT-67).
        step_up: bool,
    },
}

/// Decides one action for one role (MT-64).
///
/// A `super_admin` is judged by the `super_admin` column whatever tenant role they also hold (MT-66); the
/// caller passes [`Role::SuperAdmin`] for one. For a row outside a tenant, an operator who is not a
/// `super_admin` has no tenant role to be judged by; the three columns agree in every such row, which a test
/// holds the table to, so [`role_outside_a_tenant`] gives the role to pass.
#[must_use]
pub fn decide(action: Action, role: Role, facts: Facts) -> Verdict {
    let row = action.row();
    let permitted = match row.grant(role) {
        Grant::Yes => true,
        Grant::No => false,
        Grant::When(condition) => facts.does_hold(condition),
    };
    if !permitted {
        return Verdict::Denied;
    }
    let step_up = match row.step_up {
        StepUp::Never => false,
        StepUp::Always => true,
        StepUp::When(condition) => !facts.is_ruled_out(condition),
    };
    Verdict::Allowed { step_up }
}

/// The role by which an operator is judged for a row of the platform or of their own account.
#[must_use]
pub fn role_outside_a_tenant(is_super_admin: bool) -> Role {
    if is_super_admin { Role::SuperAdmin } else { Role::Auditor }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = include_str!("../../../docs/spec/multi-tenancy.md");
    const ROLES: [Role; 4] = [Role::SuperAdmin, Role::TenantAdmin, Role::Technician, Role::Auditor];

    /// One row of the document's table: the label, the four role cells and the step-up cell, as written.
    #[derive(Debug, PartialEq, Eq)]
    struct DocRow {
        section: String,
        label: String,
        cells: [String; 4],
        step_up: String,
    }

    /// Reads the table of section 10 out of the document.
    fn document_table() -> Vec<DocRow> {
        let header = "| Action | `super_admin` | `tenant_admin` | `technician` | `auditor` | Step-up |";
        let mut lines = SPEC.lines().skip_while(|line| *line != header);
        assert_eq!(lines.next(), Some(header), "the permission table's header is not in the document");
        assert_eq!(lines.next(), Some("| --- | --- | --- | --- | --- | --- |"));
        let mut section = String::new();
        let mut rows = Vec::new();
        for line in lines.take_while(|line| line.starts_with('|')) {
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            let [label, super_admin, tenant_admin, technician, auditor, step_up] = cells.as_slice() else {
                panic!("a row of the permission table does not have six cells: {line}");
            };
            if let Some(heading) = label.strip_prefix("**").and_then(|rest| rest.strip_suffix("**")) {
                assert!([super_admin, tenant_admin, technician, auditor, step_up].iter().all(|cell| cell.is_empty()));
                section = heading.to_owned();
                continue;
            }
            rows.push(DocRow {
                section: section.clone(),
                label: (*label).to_owned(),
                cells: [super_admin, tenant_admin, technician, auditor].map(|cell| (*cell).to_owned()),
                step_up: (*step_up).to_owned(),
            });
        }
        rows
    }

    /// A cell without the rule it cites: `yes (MT-69)` is `yes`.
    fn without_citation(cell: &str) -> &str {
        match cell.split_once(" (MT-") {
            Some((word, rest)) if matches!(word, "yes" | "no") && rest.ends_with(')') => word,
            _ => cell,
        }
    }

    fn grant_from(cell: &str) -> Grant {
        match without_citation(cell) {
            "yes" => Grant::Yes,
            "no" => Grant::No,
            text => Grant::When(
                *Condition::ALL
                    .iter()
                    .find(|condition| condition.text() == text)
                    .unwrap_or_else(|| panic!("the document has a condition the server does not know: {text:?}")),
            ),
        }
    }

    fn step_up_from(cell: &str) -> StepUp {
        match without_citation(cell) {
            "" => StepUp::Never,
            "yes" => StepUp::Always,
            text => {
                StepUp::When(*Condition::ALL.iter().find(|condition| condition.text() == text).unwrap_or_else(|| {
                    panic!("the document has a step-up condition the server does not know: {text:?}")
                }))
            }
        }
    }

    #[test]
    fn mt_80_the_servers_table_and_the_documents_table_are_the_same_data() {
        let document = document_table();
        assert_eq!(document.len(), TABLE.len(), "the document and the server have a different number of rows");
        for (written, row) in document.iter().zip(TABLE.iter()) {
            assert_eq!(written.label, row.label);
            assert_eq!(written.section, row.section.heading(), "{}", row.label);
            for (cell, role) in written.cells.iter().zip(ROLES) {
                assert_eq!(grant_from(cell), row.grant(role), "{} as {role:?}", row.label);
            }
            assert_eq!(step_up_from(&written.step_up), row.step_up, "{}", row.label);
        }
        // The document's three headings are the three sections, each in one run of rows.
        let sections: Vec<&str> = document.iter().map(|row| row.section.as_str()).collect();
        let mut distinct = sections.clone();
        distinct.dedup();
        assert_eq!(distinct, ["In a tenant", "On the platform", "Their own account"]);
    }

    #[test]
    fn every_action_has_exactly_one_row_at_its_own_position() {
        for (index, row) in TABLE.iter().enumerate() {
            assert_eq!(row.action as usize, index, "{:?} is out of order", row.action);
            assert_eq!(row.action.row(), row);
            assert_eq!(row.action.section(), row.section);
        }
        assert_eq!(Action::ChangeOwnCredentials as usize, TABLE.len() - 1);
        // Conditions are distinct bits and distinct words.
        for (index, condition) in Condition::ALL.iter().enumerate() {
            assert_eq!(*condition as usize, index);
            assert_eq!(Condition::ALL.iter().filter(|other| other.text() == condition.text()).count(), 1);
        }
    }

    #[test]
    fn mt_66_a_super_admin_may_do_everything_and_outside_a_tenant_the_other_three_agree() {
        for row in &TABLE {
            // MT-66: every permission of a tenant_admin in every tenant, plus the platform's.
            assert_eq!(row.super_admin, Grant::Yes, "{}", row.label);
            if row.section != Section::Tenant {
                assert_eq!(row.tenant_admin, row.technician, "{}", row.label);
                assert_eq!(row.technician, row.auditor, "{}", row.label);
            }
            // No role may do what a wider role may not, except that an auditor reads the audit log and a
            // technician does not.
            if row.tenant_admin == Grant::No {
                assert_eq!((row.technician, row.auditor), (Grant::No, Grant::No), "{}", row.label);
            }
        }
        assert_eq!(role_outside_a_tenant(true), Role::SuperAdmin);
        assert_eq!(role_outside_a_tenant(false), Role::Auditor);
    }

    #[test]
    fn mt_80_every_row_is_decided_as_its_cells_say_for_every_role_and_every_fact() {
        for row in &TABLE {
            for role in ROLES {
                let grant = row.grant(role);
                // With nothing established: a plain yes is allowed, everything else is refused.
                let bare = decide(row.action, role, Facts::none());
                match grant {
                    Grant::Yes => assert!(matches!(bare, Verdict::Allowed { .. }), "{} as {role:?}", row.label),
                    Grant::No | Grant::When(_) => assert_eq!(bare, Verdict::Denied, "{} as {role:?}", row.label),
                }
                // A condition lets its own cell through and no other.
                for condition in Condition::ALL {
                    let verdict = decide(row.action, role, Facts::none().holds(condition));
                    let expected = grant == Grant::Yes || grant == Grant::When(condition);
                    assert_eq!(matches!(verdict, Verdict::Allowed { .. }), expected, "{} as {role:?}", row.label);
                    // Ruling a condition out never grants anything.
                    let ruled_out = decide(row.action, role, Facts::none().rules_out(condition));
                    assert_eq!(matches!(ruled_out, Verdict::Allowed { .. }), grant == Grant::Yes);
                }
                // Step-up, where the role may act at all.
                let facts = match grant {
                    Grant::When(condition) => Facts::none().holds(condition),
                    _ => Facts::none(),
                };
                let Verdict::Allowed { step_up } = decide(row.action, role, facts) else { continue };
                match row.step_up {
                    StepUp::Never => assert!(!step_up, "{}", row.label),
                    StepUp::Always => assert!(step_up, "{}", row.label),
                    StepUp::When(condition) => {
                        // Demanded until the handler has ruled the condition out, and no other fact lifts it.
                        assert!(step_up, "{}", row.label);
                        assert!(matches!(
                            decide(row.action, role, facts.holds(condition)),
                            Verdict::Allowed { step_up: true }
                        ));
                        assert!(matches!(
                            decide(row.action, role, facts.rules_out(condition)),
                            Verdict::Allowed { step_up: false }
                        ));
                        for other in Condition::ALL.iter().filter(|other| **other != condition) {
                            let verdict = decide(row.action, role, facts.rules_out(*other));
                            if matches!(row.grant(role), Grant::When(needed) if needed == *other) {
                                assert_eq!(verdict, Verdict::Denied);
                            } else {
                                assert_eq!(verdict, Verdict::Allowed { step_up: true }, "{}", row.label);
                            }
                        }
                    }
                }
                // No fact lifts a step-up that the table demands always.
                if row.step_up == StepUp::Always {
                    for condition in Condition::ALL {
                        let lifted = decide(row.action, role, facts.rules_out(condition));
                        assert!(!matches!(lifted, Verdict::Allowed { step_up: false }), "{}", row.label);
                    }
                }
            }
        }
    }

    #[test]
    fn d_14_each_high_risk_action_demands_step_up() {
        // D-14's five, and Q-26's additions (MT-71), by the row that holds each.
        for (action, facts) in [
            (Action::RunAdHocScript, Facts::none()),
            (Action::OpenTerminal, Facts::none()),
            (Action::EditPolicy, Facts::none().holds(Condition::WeakensDefender)),
            (Action::UninstallAgent, Facts::none()),
            (Action::ManageEnrollmentTokens, Facts::none().holds(Condition::CreatesToken)),
            (Action::EditTenantLibrary, Facts::none()),
            (Action::EditGlobalLibraryAndPolicy, Facts::none()),
            (Action::ManageTenantRoles, Facts::none()),
            (Action::ManageOperators, Facts::none()),
            (Action::ChangeServerSettings, Facts::none().holds(Condition::ChangesSignIn)),
            (Action::EditSchedule, Facts::none()),
            (Action::ChangeTenantSettings, Facts::none().holds(Condition::LoosensTenantSetting)),
            (Action::RevokeDevice, Facts::none()),
            (Action::ArchiveTenant, Facts::none()),
            (Action::ChangeOwnCredentials, Facts::none()),
        ] {
            assert_eq!(decide(action, Role::SuperAdmin, facts), Verdict::Allowed { step_up: true }, "{action:?}");
        }
        // Revoking a token is the one half of a row that needs none, once the handler has said so.
        let revoking = Facts::none().rules_out(Condition::CreatesToken);
        assert_eq!(
            decide(Action::ManageEnrollmentTokens, Role::TenantAdmin, revoking),
            Verdict::Allowed { step_up: false }
        );
        // Q-32: an auditor does not read output; Q-25: a technician reboots and installs RustDesk.
        // Q-239: RequestReboot fails closed on Facts::none(), demands step-up for after_notice, and needs none for wait.
        assert_eq!(decide(Action::ReadJobOutput, Role::Auditor, Facts::none()), Verdict::Denied);
        assert_eq!(decide(Action::RequestReboot, Role::Technician, Facts::none()), Verdict::Allowed { step_up: true });
        assert_eq!(
            decide(Action::RequestReboot, Role::Technician, Facts::none().holds(Condition::RestartInterruptsAway)),
            Verdict::Allowed { step_up: true }
        );
        assert_eq!(
            decide(Action::RequestReboot, Role::Technician, Facts::none().rules_out(Condition::RestartInterruptsAway)),
            Verdict::Allowed { step_up: false }
        );
        assert_eq!(
            decide(Action::InstallRustDesk, Role::Technician, Facts::none()),
            Verdict::Allowed { step_up: false }
        );
    }
}
