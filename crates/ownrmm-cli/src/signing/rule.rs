//! A rule on the screen: what is signed once and then runs again and again (`SI-87`).
//!
//! [`super::sign`] fetches it, asks for the passphrase and hands it in, as it does for a run. Here is what differs: what
//! the tool shows, and what it warns of.

use ownrmm_proto::intent::{RequestProblem, RuleSigningRequest, RuleTimes, SIGNER_CLOCK_MS, SignedTrigger, UtcOffset};

use super::home::{KnownTenant, Record, SignedRule};
use super::screen;
use super::sign::{self, field, line, odd_values, pcs, script_rows, warn_of_other_pcs};
use super::text::{Row, one_line};
use super::time::{WEEKDAYS, date, length, local, moment, offset, span};
use super::trust_pc::{VerifiedPcs, pc_rows_with_status};

/// How many runs of a schedule are shown, beside the last one.
const RUNS_SHOWN: usize = 5;
/// How many earlier signatures one warning names.
const BESIDE_SHOWN: usize = 5;

/// What this tool knows of an earlier signature of the rule.
pub enum Before {
    /// The tool never signed it.
    New,
    /// It did, and this one takes its place.
    Replaces(SignedRule),
    /// The tool's record is missing or cannot be read.
    Unknown,
}

/// Why a rule is not even shown.
pub const fn problem(problem: &RequestProblem) -> &'static str {
    match problem {
        RequestProblem::RepeatedTarget => "The rule names a PC or a key twice. Nothing is signed.",
        RequestProblem::TargetCount => "The rule names no PC, or more than 1,000. Nothing is signed.",
        RequestProblem::Ended => "The signature would have ended already. Prepare it again in the console.",
        RequestProblem::TooLong => "The signature would be good for more than 400 days. Nothing is signed.",
        RequestProblem::NoSlot => "The schedule has no time at all before the signature ends. Nothing is signed.",
        _ => "The rule is not one that a PC would run. Nothing is signed.",
    }
}

/// What is odd in the server's one-line texts, and whether the key list outlives the signature (`SI-87`, item 3).
pub fn warnings(request: &RuleSigningRequest, list_ends_ms: u64) -> Vec<String> {
    let mut warnings = Vec::new();
    if list_ends_ms < request.signature_ends_ms {
        warnings.push(format!(
            "The tenant's list of keys ends on {}, before this signature. From then on the rule runs nowhere, until \
             there is a new list.",
            date(list_ends_ms)
        ));
    }
    let listed = || request.pcs.iter().flatten();
    warnings.extend(odd_values(&[
        ("of the PCs' names", listed().map(|pc| &pc.target.hostname).collect()),
        ("of the sites' names", listed().map(|pc| &pc.site).collect()),
        ("of the parameters", request.env.values().collect()),
        ("of the server's names for this rule", {
            [Some(&request.rule_name), Some(&request.aimed_at), request.time_zone.as_ref()]
                .into_iter()
                .flatten()
                .collect()
        }),
    ]));
    warnings
}

/// What the record says (`SI-87`, item 2; `SI-103`, item 2).
pub fn remembered(record: &Record, request: &RuleSigningRequest, now_ms: u64) -> (Before, Vec<String>) {
    let found = record.about_rule(request, now_ms);
    let mut warnings = Vec::new();
    if let Some(rule) = &found.before
        && rule.effective_ends_ms() > now_ms
        && rule.taken_back_ms.is_some()
    {
        warnings.push(format!(
            "You took back the earlier signature of this rule (good until {}), which counts only on a PC that has got \
             the withdrawal.",
            date(rule.effective_ends_ms()),
        ));
    }
    if found.other_trigger {
        warnings.push(
            "When you signed this rule before, something else set it off. Make sure that this is still the rule you mean."
                .to_owned(),
        );
    }
    for rule in found.beside.iter().take(BESIDE_SHOWN) {
        warnings.push(format!(
            "On {} you signed the rule \"{}\", with the same script or the same name. That signature is good until {}, \
             and this one does not replace it: both can run.{}",
            date(rule.signed_ms),
            one_line(&rule.name),
            date(rule.ends_ms),
            if rule.taken_back_ms.is_some() {
                " You took it back, which counts only on a PC that has got the withdrawal."
            } else {
                ""
            }
        ));
    }
    if let Some(more) = found.beside.len().checked_sub(BESIDE_SHOWN).filter(|more| *more > 0) {
        warnings.push(format!("{more} more such signatures are still good."));
    }
    warnings.extend(warn_of_other_pcs(found.other_pc));
    (found.before.map_or(Before::New, Before::Replaces), warnings)
}

/// `every day`, or the names of the days.
fn days(weekdays: u8) -> String {
    if weekdays & 0x7f == 0x7f {
        return "every day".to_owned();
    }
    let named: Vec<&str> =
        WEEKDAYS.iter().enumerate().filter(|(day, _)| (weekdays >> day) & 1 == 1).map(|(_, name)| *name).collect();
    format!("every {}", named.join(", "))
}

/// The offset that holds at a moment: the last one that has begun.
fn offset_at(offsets: &[UtcOffset], ms: u64) -> i16 {
    offsets.iter().take_while(|one| one.from_ms <= ms).last().or(offsets.first()).map_or(0, |one| one.utc_offset_min)
}

/// The first runs and the last, from the same function that the PCs use.
fn runs(times: &RuleTimes, now_ms: u64, ends_ms: u64) -> Vec<Row> {
    let shown = |slot_ms: u64| {
        let minutes = offset_at(&times.offsets, slot_ms);
        Row::after("       ", format!("{} ({}) = {}", local(slot_ms, minutes), offset(minutes), moment(slot_ms)))
    };
    // A PC still takes a slot of the ten minutes before the signature (`SI-79`, item 2).
    let mut after_ms = now_ms.saturating_sub(SIGNER_CLOCK_MS + 1);
    let first: Vec<u64> = std::iter::from_fn(|| {
        after_ms = times.next(after_ms).filter(|slot_ms| *slot_ms < ends_ms)?;
        Some(after_ms)
    })
    .take(RUNS_SHOWN)
    .collect();
    let last =
        times.latest(ends_ms.saturating_sub(1)).filter(|last_ms| first.last().is_some_and(|slot| last_ms > slot));
    let mut rows = vec![Row::own(if last.is_some() { "The first times:" } else { "All its times:" })];
    rows.extend(first.into_iter().map(shown));
    if let Some(last_ms) = last {
        rows.push(Row::own("The last time:"));
        rows.push(shown(last_ms));
    }
    rows
}

/// What sets the rule off, in words, with what bounds it.
fn trigger_rows(request: &RuleSigningRequest, now_ms: u64) -> Vec<Row> {
    let ends_ms = request.signature_ends_ms;
    match &request.trigger {
        SignedTrigger::Schedule(times) => {
            let RuleTimes { weekdays, local_minute, offsets, start_within_s } = times;
            let zone = request.time_zone.as_deref().unwrap_or("not named");
            let mut rows = vec![
                field("Runs", format!("{} at {:02}:{:02}", days(*weekdays), local_minute / 60, local_minute % 60)),
                field(
                    "May start late",
                    format!("up to {} after its time, once for each time", length(*start_within_s)),
                ),
                field("Time zone", format!("{zone} (the server's word; what is signed is the clock below)")),
            ];
            // Only what holds from now to the end. The rest is over, or never comes.
            for (index, one) in offsets.iter().enumerate() {
                let until_ms = offsets.get(index + 1).map(|next| next.from_ms);
                if one.from_ms >= ends_ms || until_ms.is_some_and(|until_ms| until_ms <= now_ms) {
                    continue;
                }
                let from =
                    if one.from_ms <= now_ms { "from now".to_owned() } else { format!("from {}", moment(one.from_ms)) };
                rows.push(Row::after("       ", format!("{} {from}", offset(one.utc_offset_min))));
            }
            rows.extend(runs(times, now_ms, ends_ms));
            rows
        }
        SignedTrigger::Enrollment {} => vec![
            field("Runs", "once on each PC, when it joins".to_owned()),
            Row::after(
                "       ",
                "The server alone says when a PC joins. A server that was taken over can run it once on every PC that \
                 has not run it.",
            ),
        ],
        SignedTrigger::Alert { alert_kind, gap_s, runs_per_day } => vec![
            field("Runs", format!("when there is an alert of the kind {alert_kind}")),
            field(
                "At most",
                format!("{runs_per_day} times in any 24 hours on each PC, at least {} apart", length(*gap_s)),
            ),
            Row::after(
                "       ",
                "The server alone says when there is an alert. A server that was taken over can run it that often for \
                 no reason, until the signature ends.",
            ),
        ],
    }
}

/// For whom the signature is, as the summary and the title say it.
fn for_whom(request: &RuleSigningRequest, tenant: &KnownTenant) -> String {
    match &request.pcs {
        None => format!("EVERY PC OF {}", tenant.name),
        Some(listed) => format!("{} of {}", pcs(listed.len()), tenant.name),
    }
}

/// Everything of a rule, in the order of `SI-87` and `SI-46`.
pub fn document(
    request: &RuleSigningRequest,
    tenant: &KnownTenant,
    before: &Before,
    verified_pcs: &VerifiedPcs,
    now_ms: u64,
    warnings: &mut Vec<String>,
) -> Vec<Row> {
    // Taking the value apart makes a member that is added later, and not shown here, an error.
    let RuleSigningRequest {
        request_id: _,
        tenant_id,
        server_ms: _,
        rule_id,
        rule_name,
        signature_ends_ms,
        trigger: _,
        time_zone: _,
        aimed_at,
        interpreter,
        body,
        env,
        timeout_s,
        output_cap_bytes,
        pcs: listed,
        key_list: _,
    } = request;
    let left_ms = signature_ends_ms.saturating_sub(now_ms);
    let mut rows = vec![
        line(),
        Row::after("A RULE FOR ", for_whom(request, tenant)),
        Row::own("IT WILL RUN AGAIN AND AGAIN WITHOUT ANYBODY SIGNING."),
        line(),
    ];
    rows.push(match before {
        Before::New => Row::own("A NEW RULE: this tool has not signed it before."),
        Before::Replaces(rule) => Row::after(
            "REPLACES ",
            format!(
                "what you signed on {}, then called \"{}\". {}",
                moment(rule.signed_ms),
                rule.name,
                if rule.effective_ends_ms() > now_ms {
                    format!(
                        "A PC goes over to this one when it runs it for the first time. Until then the older one is \
                         good there, until {}.{}",
                        date(rule.effective_ends_ms()),
                        if rule.taken_back_ms.is_some() {
                            " You took it back, which counts only on a PC that has got the withdrawal."
                        } else {
                            ""
                        }
                    )
                } else {
                    format!("It ended on {}.", date(rule.effective_ends_ms()))
                }
            ),
        ),
        Before::Unknown => Row::own("This tool does not know whether the rule is new."),
    });
    rows.extend([
        field("Tenant", tenant.name.clone()),
        field("Signature ends", format!("{} ({})", moment(*signature_ends_ms), span(left_ms))),
        Row::own(""),
    ]);
    rows.extend(trigger_rows(request, now_ms));
    rows.extend([
        Row::own(""),
        Row::own("What the server calls it. These names are not signed:"),
        field("  Rule", rule_name.clone()),
        field("  For", aimed_at.clone()),
        field("  Identifier", rule_id.as_str().to_owned()),
        Row::own(""),
        field("Runs with", sign::interpreter_words(*interpreter).to_owned()),
        field("Time limit", format!("{timeout_s} seconds")),
        field("Output kept", format!("{output_cap_bytes} bytes")),
        Row::own(format!("Parameters: {}", env.len())),
    ]);
    rows.extend(env.iter().map(|(name, value)| Row::after("       ", format!("{name} = {value}"))));

    rows.push(Row::own(""));
    match listed {
        None => {
            rows.push(Row::after("Runs on EVERY PC OF ", format!("{}.", tenant.name)));
            rows.push(Row::own("Also on each PC that joins later. The server chooses which."));
        }
        Some(listed) => {
            rows.push(Row::own(format!("Runs on {}, and on no PC that is added later:", pcs(listed.len()))));
            for pc in listed {
                rows.extend(pc_rows_with_status(&pc.target, &pc.site, verified_pcs, tenant_id));
            }
        }
    }
    rows.extend(script_rows(body, warnings));
    rows
}

/// The two lines above the passphrase.
pub fn summary(request: &RuleSigningRequest, tenant: &KnownTenant, now_ms: u64) -> [Row; 2] {
    let ends_ms = request.signature_ends_ms;
    [
        Row::after("You sign a rule for ", format!("{}.", for_whom(request, tenant))),
        Row::after(
            "It runs again and again ",
            format!("without anybody signing, until {} ({}).", moment(ends_ms), span(ends_ms.saturating_sub(now_ms))),
        ),
    ]
}

/// The last words, when the server took the signature.
pub fn done(
    screen: &mut dyn screen::Screen,
    request: &RuleSigningRequest,
    tenant: &KnownTenant,
) -> Result<(), screen::Stop> {
    let text = format!("Signed for {}. Go back to the console: it switches the rule on.", for_whom(request, tenant));
    screen.print(&one_line(&text))
}
