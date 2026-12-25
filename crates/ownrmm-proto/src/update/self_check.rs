//! The self-check of a candidate (`UP-9`): what it says about itself, and whether that is enough.

use serde::{Deserialize, Serialize};

use super::UpdateFailure;
use crate::encoding::Version;
use crate::error::{DecodeError, EncodeError};
use crate::json;
use crate::manifest::ReleaseManifest;

/// The largest answer.
pub const SELF_CHECK_BYTES: usize = 4 * 1024;
/// The candidate knows signed-script mode (`SI-10`).
pub const KNOWS_MODE: &str = "signed-script-mode";
/// The candidate knows the protection floor (`PF-9`). No version does yet.
pub const KNOWS_FLOOR: &str = "protection-floor";

/// Without these no program connects, so that nobody could repair them any more. A candidate always has to read them.
pub const NEVER_EXCUSED: [&str; 3] = ["identity", "configuration", "key"];

/// What a candidate prints: one line of JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckAnswer {
    /// Its own version.
    pub version: Version,
    /// The target it was built for.
    pub target_triple: String,
    /// The names of what it knows. A name that the predecessor does not know does no harm.
    pub knows: Vec<String>,
    /// The state files that are there and that it cannot read, each by a fixed name.
    pub unreadable: Vec<String>,
    /// The identifiers of the release keys that are compiled into it.
    pub release_keys: Vec<String>,
}

/// What this PC needs a candidate to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SelfCheckNeeds {
    /// There is a trust record, or a trust text in the configuration.
    pub mode: bool,
    /// The PC has a protection floor.
    pub floor: bool,
}

impl SelfCheckAnswer {
    /// Writes it.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when it is too long.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        json::encode(self, SELF_CHECK_BYTES)
    }

    /// Reads what the candidate printed.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for anything else than one answer.
    pub fn from_bytes(printed: &[u8]) -> Result<Self, DecodeError> {
        json::decode(printed.trim_ascii(), SELF_CHECK_BYTES)
    }

    /// Whether this candidate is the release, reads what is on this PC, knows what the PC needs, and can be replaced in its
    /// turn: it has to trust a release key that is not retired, or the PC would never take an update again (`UP-9`).
    ///
    /// `retired` are the keys that this PC has retired. `unreadable_here` are the files that the predecessor cannot read
    /// either: they are no fault of the candidate, which may be what repairs them. The three of [`NEVER_EXCUSED`] count all
    /// the same: the predecessor goes on without them only until its next start.
    ///
    /// # Errors
    ///
    /// [`UpdateFailure::SelfCheck`]. The predecessor goes on, and nothing is barred.
    pub fn judge(
        &self,
        manifest: &ReleaseManifest,
        needs: SelfCheckNeeds,
        retired: &[String],
        unreadable_here: &[String],
    ) -> Result<(), UpdateFailure> {
        let knows = |name: &str| self.knows.iter().any(|known| known == name);
        let is_good = |key: &String| !retired.contains(key) && !manifest.retired_keys.contains(key);
        let is_excused = |name: &String| unreadable_here.contains(name) && !NEVER_EXCUSED.contains(&name.as_str());
        let good = self.version == manifest.version
            && self.target_triple == manifest.target_triple
            && self.unreadable.iter().all(is_excused)
            && self.release_keys.iter().any(is_good)
            && (!needs.mode || knows(KNOWS_MODE))
            && (!needs.floor || knows(KNOWS_FLOOR));
        if good { Ok(()) } else { Err(UpdateFailure::SelfCheck) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Sha256Hex;

    #[test]
    fn up_9_a_candidate_has_to_be_the_release_and_know_what_the_pc_needs() {
        let manifest = ReleaseManifest {
            format: 1,
            version: Version::new(1, 6, 0),
            target_triple: "x86_64-pc-windows-msvc".to_owned(),
            sha256: Sha256Hex::of(b"x"),
            size_bytes: 1,
            min_version: Version::new(1, 0, 0),
            created_ms: 1,
            retired_keys: vec!["00000000000000aa".to_owned()],
        };
        let good = SelfCheckAnswer {
            version: manifest.version,
            target_triple: manifest.target_triple.clone(),
            knows: vec![KNOWS_MODE.to_owned(), "something-newer".to_owned()],
            unreadable: Vec::new(),
            release_keys: vec!["00000000000000aa".to_owned(), "00000000000000bb".to_owned()],
        };
        let printed = [good.to_bytes().expect("writes"), b"\r\n".to_vec()].concat();
        assert_eq!(SelfCheckAnswer::from_bytes(&printed).as_ref(), Ok(&good));
        let (mode, floor) = (SelfCheckNeeds { mode: true, floor: false }, SelfCheckNeeds { mode: false, floor: true });
        let judge = |answer: &SelfCheckAnswer, needs| answer.judge(&manifest, needs, &[], &[]);
        assert_eq!(judge(&good, SelfCheckNeeds::default()), Ok(()));
        assert_eq!(judge(&good, mode), Ok(()));
        let refused = Err(UpdateFailure::SelfCheck);
        assert_eq!(judge(&good, floor), refused);
        let knows_nothing = SelfCheckAnswer { knows: Vec::new(), ..good.clone() };
        assert_eq!(judge(&knows_nothing, SelfCheckNeeds::default()), Ok(()));
        assert_eq!(judge(&knows_nothing, mode), refused, "SI-10");
        // One of its two keys is retired by this release. If the PC has retired the other, nothing could follow.
        let other = ["00000000000000bb".to_owned()];
        assert_eq!(good.judge(&manifest, SelfCheckNeeds::default(), &other, &[]), refused);
        let blind = SelfCheckAnswer { unreadable: vec!["trust".to_owned()], ..good.clone() };
        assert_eq!(judge(&blind, SelfCheckNeeds::default()), refused);
        assert_eq!(blind.judge(&manifest, SelfCheckNeeds::default(), &[], &["trust".to_owned()]), Ok(()));
        assert_eq!(blind.judge(&manifest, SelfCheckNeeds::default(), &[], &["journal".to_owned()]), refused);
        for name in NEVER_EXCUSED.map(str::to_owned) {
            let blind = SelfCheckAnswer { unreadable: vec![name.clone()], ..good.clone() };
            assert_eq!(blind.judge(&manifest, SelfCheckNeeds::default(), &[], &[name]), refused);
        }
        for bad in [
            SelfCheckAnswer { version: Version::new(1, 6, 1), ..good.clone() },
            SelfCheckAnswer { target_triple: "aarch64-pc-windows-msvc".to_owned(), ..good.clone() },
            SelfCheckAnswer { unreadable: vec!["journal".to_owned()], ..good.clone() },
            SelfCheckAnswer { release_keys: Vec::new(), ..good },
        ] {
            assert_eq!(judge(&bad, SelfCheckNeeds::default()), refused, "{bad:?}");
        }
        assert!(SelfCheckAnswer::from_bytes(&[printed.clone(), printed].concat()).is_err(), "one answer");
    }
}
