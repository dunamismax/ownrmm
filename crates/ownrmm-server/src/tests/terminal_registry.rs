//! The registry without a server around it: who is ended by what, the first reason, the names and the fence (`MT-240`, `MT-241`).

use super::*;

const WORLD: u8 = 9;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}

fn owner(terminal: u8, role: Role) -> Owner {
    Owner { terminal: id(terminal), operator: id(1), session: id(2), role, tenant: id(3), device: id(4) }
}

fn ready() -> Arc<Terminals> {
    let terminals = Terminals::new(16, 4, 2);
    terminals.fence_is_held(1);
    terminals.is_ready(1);
    terminals
}

fn why(place: &Place) -> Option<TerminalEndReason> {
    *place.withdrawn().borrow()
}

/// MT-159, item 9: each withdrawal ends the terminals that rest on what it takes away, and no other.
#[test]
fn mt_240_a_withdrawal_is_about_its_own_terminals() {
    use Role::{SuperAdmin, Technician, TenantAdmin};
    let everybody = [SuperAdmin, TenantAdmin, Technician];
    let cases: [(Withdrawal, Withdrawal, &[Role]); 9] = [
        (Withdrawal::Session(id(2)), Withdrawal::Session(id(WORLD)), &everybody),
        (
            Withdrawal::OtherSessions { operator: id(1), keep: id(WORLD) },
            Withdrawal::OtherSessions { operator: id(1), keep: id(2) },
            &everybody,
        ),
        (Withdrawal::Operator(id(1)), Withdrawal::Operator(id(WORLD)), &everybody),
        (
            Withdrawal::Role { tenant: id(3), operator: id(1) },
            Withdrawal::Role { tenant: id(WORLD), operator: id(1) },
            &[TenantAdmin, Technician],
        ),
        (Withdrawal::Tenant(id(3)), Withdrawal::Tenant(id(WORLD)), &everybody),
        (Withdrawal::Technicians(id(3)), Withdrawal::Technicians(id(WORLD)), &[Technician]),
        (Withdrawal::SignedMode(id(3)), Withdrawal::SignedMode(id(WORLD)), &everybody),
        (
            Withdrawal::Device { tenant: id(3), device: id(4) },
            Withdrawal::Device { tenant: id(3), device: id(WORLD) },
            &everybody,
        ),
        (
            Withdrawal::Agent { tenant: id(3), device: id(4) },
            Withdrawal::Agent { tenant: id(WORLD), device: id(4) },
            &everybody,
        ),
    ];
    for (own, foreign, roles) in cases {
        for role in everybody {
            let terminals = ready();
            let place = terminals.take(owner(5, role)).expect("a place");
            terminals.announce(foreign.clone()).carried_out();
            assert_eq!(why(&place), None, "{foreign:?} {role:?}");
            terminals.announce(own.clone()).carried_out();
            assert_eq!(why(&place), roles.contains(&role).then(|| own.reason()), "{own:?} {role:?}");
        }
    }
    let other_operator = Withdrawal::OtherSessions { operator: id(WORLD), keep: id(WORLD) };
    let other_role = Withdrawal::Role { tenant: id(3), operator: id(WORLD) };
    let terminals = ready();
    let place = terminals.take(owner(5, TenantAdmin)).expect("a place");
    for foreign in [other_operator, other_role] {
        terminals.announce(foreign).carried_out();
        assert_eq!(why(&place), None);
    }
}

/// MT-240, items 3 and 4: one that nobody carries out ends them as the server's fault, and the first reason stays.
#[test]
fn mt_240_an_announcement_that_is_dropped_ends_them_and_the_first_reason_stays() {
    let terminals = ready();
    let place = terminals.take(owner(5, Role::TenantAdmin)).expect("a place");
    let announced = terminals.announce(Withdrawal::Tenant(id(3)));
    assert_eq!(why(&place), None, "nothing is committed yet");
    drop(announced);
    assert_eq!(why(&place), Some(TerminalEndReason::ServerError));
    terminals.announce(Withdrawal::Tenant(id(3))).carried_out();
    terminals.stop();
    assert_eq!(why(&place), Some(TerminalEndReason::ServerError));
}

/// MT-240, item 5; RT-42.
#[tokio::test]
async fn mt_240_a_stop_ends_all_and_waits_until_their_names_are_gone() {
    let terminals = ready();
    let place = terminals.take(owner(5, Role::TenantAdmin)).expect("a place");
    place.give_back();
    terminals.stop();
    assert_eq!(why(&place), Some(TerminalEndReason::ServerStopping));
    let soon = std::time::Duration::from_millis(50);
    assert!(tokio::time::timeout(soon, terminals.all_gone()).await.is_err(), "its end is not recorded yet");
    let waits = tokio::spawn({
        let terminals = Arc::clone(&terminals);
        async move { terminals.all_gone().await }
    });
    tokio::task::yield_now().await;
    drop(place);
    tokio::time::timeout(std::time::Duration::from_secs(5), waits).await.expect("in time").expect("no panic");
}

/// MT-241: no terminal is opened without the fence, and a look that began before it was lost does not open the door again.
#[test]
fn mt_241_without_the_fence_there_is_no_epoch() {
    let terminals = Terminals::new(16, 4, 2);
    terminals.is_ready(1);
    assert_eq!(terminals.epoch(), None, "it never had the fence");
    let terminals = ready();
    assert_eq!(terminals.epoch(), Some(1));
    terminals.fence_is_lost();
    assert_eq!(terminals.epoch(), None);
    terminals.is_ready(1);
    assert_eq!(terminals.epoch(), None);
    assert_eq!(terminals.take(owner(5, Role::TenantAdmin)).err(), Some(NotTaken::NotReady));
    terminals.fence_is_held(2);
    assert_eq!((terminals.epoch(), *terminals.fence.borrow()), (None, Some(2)));
    terminals.is_ready(1);
    assert_eq!(terminals.epoch(), None, "the fence was away since that look began");
    terminals.is_ready(2);
    assert_eq!(terminals.epoch(), Some(2));
}

/// RT-26: two for a device, whoever opens them.
#[test]
fn rt_26_a_device_has_two() {
    let terminals = ready();
    let of = |operator: u8, terminal: u8| Owner { operator: id(operator), ..owner(terminal, Role::TenantAdmin) };
    let first = terminals.take(of(1, 5)).expect("a place");
    let _second = terminals.take(of(2, 6)).expect("a place");
    assert_eq!(terminals.take(of(3, 7)).err(), Some(NotTaken::Busy));
    let elsewhere = Owner { device: id(WORLD), ..of(3, 7) };
    let _third = terminals.take(elsewhere).expect("another device has its own");
    drop(first);
    assert!(terminals.take(of(3, 8)).is_ok());
}
