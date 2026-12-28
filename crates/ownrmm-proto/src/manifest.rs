//! The release manifest: `docs/spec/protocol.md`, section 13.
//!
//! The server can tell an agent that an update exists. Only a release key can make the agent install one
//! (D-12), and a release build trusts only the keys compiled into this file.

use serde::{Deserialize, Serialize};

use crate::encoding::{Sha256Hex, Version, b64_decode, require, text_within};
use crate::error::{DecodeError, EncodeError};
use crate::json;
use crate::limits::{MANIFEST_PAYLOAD_BYTES, RELEASE_FILE_BYTES};
use crate::sign::{Envelope, KeyFamily, PublicKey, Purpose, SignatureError, SigningKey};
use crate::update::MANIFEST_RETIRED_KEYS;

/// The release public keys a release build trusts (PR-98): between one and three, made by the owner
/// (Q-9, Q-27, `P4.5`). Only the owner holds the private halves, off every server and repository; only
/// the public halves are compiled in here (`f70ebc75df3fd617` = Key A, `e234d5bfdb6bf3f7` = Key B).
///
/// Each is what `ownrmm-cli release show-key` prints as **Public key**: 43 characters, in the order of their use. Its line
/// for `ssh-keygen` goes into `docs/deploying.md` in the same change, and a test compares the two. The steps are in
/// `docs/release-signing.md`. `scripts/agent-trusts-no-dev-key.sh` reads the number from this line.
const RELEASE_PUBLIC_KEYS: [&str; 2] =
    ["P08Df0I7-QkMbwHPV3V_vGjxpqWTfqBD_7tf6iF6dnQ", "aNICJUoEUycrP79XTiz-JmDtl14UqONpTGXMGh7Hs6Q"];

fn release_key(text: &str) -> Option<PublicKey> {
    let bytes = b64_decode(text, 32).ok()?;
    PublicKey::from_bytes(KeyFamily::Release, &bytes.try_into().ok()?).ok()
}

/// The seed of the development release key. It is public on purpose: it signs manifests in tests and lab
/// builds, and no release build trusts it (PR-98).
#[cfg(any(test, feature = "dev-release-key"))]
pub const DEV_RELEASE_KEY_SEED: [u8; 32] = *b"ownrmm development release key!!";

/// The identifier of the development release key, which is no secret.
pub const DEV_RELEASE_KEY_ID: &str = "ec63470793c577b0";

/// This text is in every program that trusts the development key, and in no other agent. Whoever ships or signs a program
/// looks for it (PR-98).
pub const DEV_RELEASE_KEY_NOTICE: &str = "THIS PROGRAM TRUSTS THE DEVELOPMENT RELEASE KEY";

/// The keys this build accepts a manifest from.
///
/// A build made with the `dev-release-key` feature also trusts the development key; no release build
/// enables that feature.
#[must_use]
pub fn trusted_release_keys() -> Vec<PublicKey> {
    #[allow(unused_mut, reason = "the development key is added only with its feature")]
    let mut keys: Vec<PublicKey> = RELEASE_PUBLIC_KEYS.iter().filter_map(|text| release_key(text)).collect();
    #[cfg(feature = "dev-release-key")]
    {
        keys.push(SigningKey::from_seed(KeyFamily::Release, &DEV_RELEASE_KEY_SEED).public_key());
        // Here and nowhere else, because this feature alone decides. `black_box` keeps the text in the program.
        std::hint::black_box(DEV_RELEASE_KEY_NOTICE);
    }
    keys
}

/// A release manifest's payload (PR-97).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// `1`.
    pub format: u32,
    /// The release's version.
    pub version: Version,
    /// The target it was built for, such as `x86_64-pc-windows-msvc`: at most 64 bytes.
    pub target_triple: String,
    /// SHA-256 of the release file.
    pub sha256: Sha256Hex,
    /// The release file's size: at most 67,108,864.
    pub size_bytes: u64,
    /// The oldest installed version that may update straight to this one.
    pub min_version: Version,
    /// When it was signed. Shown, never used to accept or refuse.
    pub created_ms: u64,
    /// The identifiers of the release keys that this release retires (`UP-4`): at most 8, ascending, none twice, never
    /// the one that signs the manifest. Whoever installs the release writes them down before the swap.
    pub retired_keys: Vec<String>,
}

impl ReleaseManifest {
    /// Whether `retired_keys` has the form of PR-97. That it does not name the signer is a check of its own.
    fn retired_keys_are_well_formed(&self) -> bool {
        self.retired_keys.len() <= MANIFEST_RETIRED_KEYS
            && self.retired_keys.iter().all(|key| is_key_id(key))
            && self.retired_keys.is_sorted_by(|earlier, later| earlier < later)
    }

    /// The checks of PR-100 after the signature and the format, in their order: whether this release is for an agent
    /// that is `installed` and `target`. `signer` is the identifier of the key that signed it.
    ///
    /// # Errors
    ///
    /// The [`ManifestError`] of the first check that failed.
    pub fn fits(&self, installed: Version, target: &str, signer: &str) -> Result<(), ManifestError> {
        if self.target_triple != target {
            return Err(ManifestError::Target);
        }
        if self.version <= installed {
            return Err(ManifestError::NotNewer);
        }
        if installed < self.min_version {
            return Err(ManifestError::MinVersion);
        }
        if self.size_bytes > RELEASE_FILE_BYTES {
            return Err(ManifestError::Size);
        }
        if self.retired_keys.iter().any(|key| key == signer) {
            return Err(ManifestError::RetiresSigner);
        }
        Ok(())
    }
}

/// Whether this is the identifier of a key as it is written everywhere: 16 lowercase hexadecimal characters.
#[must_use]
pub fn is_key_id(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Why an agent refused a manifest. [`Self::reason`] is the text for `update.status` (PR-102).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManifestError {
    /// The envelope is not a release manifest, or its signature does not verify.
    Signature(SignatureError),
    /// No trusted key has the envelope's `key_id`.
    UntrustedKey,
    /// The payload is over 4 KiB or is not a manifest.
    Malformed,
    /// `format` is not `1`.
    Format,
    /// It was built for another target.
    Target,
    /// Its version is not higher than the installed one: no downgrade and no reinstall.
    NotNewer,
    /// The installed version is older than `min_version`.
    MinVersion,
    /// `size_bytes` is over the limit.
    Size,
    /// It retires the key that signed it, which could leave a PC with no key at all (`UP-4`).
    RetiresSigner,
}

impl ManifestError {
    /// The name of the failed check, for `update.status` (at most 64 characters).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Signature(_) => "signature",
            Self::UntrustedKey => "untrusted_key",
            Self::Malformed => "malformed",
            Self::Format => "format",
            Self::Target => "target_triple",
            Self::NotNewer => "not_newer",
            Self::MinVersion => "min_version",
            Self::Size => "size_bytes",
            Self::RetiresSigner => "retires_signer",
        }
    }
}

/// Signs a manifest, as `ownrmm-cli` does on the owner's offline machine (PR-99). It needs no database, no
/// network and no clock.
///
/// # Errors
///
/// [`EncodeError`] when the key is not a release key or the manifest breaks a limit of PR-97.
pub fn sign_manifest(key: &SigningKey, manifest: &ReleaseManifest) -> Result<Envelope, EncodeError> {
    require(manifest.format == 1 && manifest.size_bytes <= RELEASE_FILE_BYTES)?;
    text_within(&manifest.target_triple, 64)?;
    require(!manifest.target_triple.is_empty())?;
    require(manifest.retired_keys_are_well_formed())?;
    require(!manifest.retired_keys.contains(&key.public_key().key_id()))?;
    let payload = json::encode(manifest, MANIFEST_PAYLOAD_BYTES)?;
    Envelope::seal(key, Purpose::ReleaseManifest, &key.public_key().key_id(), payload)
        .map_err(|_| EncodeError(DecodeError::Invalid))
}

/// Opens a manifest: its signature against the trusted keys (PR-24), and then its form. What it says is the owner's
/// word from here on. Whether it fits this agent is [`ReleaseManifest::fits`].
///
/// # Errors
///
/// The [`ManifestError`] of the first check that failed. Nothing in the manifest is used after an error.
pub fn open_manifest(envelope: &Envelope, trusted: &[PublicKey]) -> Result<ReleaseManifest, ManifestError> {
    // The hint selects a candidate and proves nothing: the signature below is what counts.
    let unverified = envelope.unverified_payload(Purpose::ReleaseManifest).map_err(ManifestError::Signature)?;
    if unverified.len() > MANIFEST_PAYLOAD_BYTES {
        return Err(ManifestError::Malformed);
    }
    let key = trusted
        .iter()
        .find(|key| key.family() == KeyFamily::Release && key.key_id() == envelope.key_id)
        .ok_or(ManifestError::UntrustedKey)?;
    let verified = envelope.open(Purpose::ReleaseManifest, key).map_err(ManifestError::Signature)?;
    let manifest: ReleaseManifest =
        json::decode(verified, MANIFEST_PAYLOAD_BYTES).map_err(|_| ManifestError::Malformed)?;
    if manifest.format != 1 {
        return Err(ManifestError::Format);
    }
    if !manifest.retired_keys_are_well_formed() {
        return Err(ManifestError::Malformed);
    }
    Ok(manifest)
}

/// Verifies a manifest for one agent: [`open_manifest`], then the checks of PR-100 in their order.
///
/// `trusted` is [`trusted_release_keys`] in the agent; tests pass their own. `installed` and `target` are
/// what this agent is. An agent also counts what the PC remembers: `UpdateRecord::check` in [`crate::update`].
///
/// # Errors
///
/// The [`ManifestError`] of the first check that failed. Nothing in the manifest is used after an error.
pub fn verify_manifest(
    envelope: &Envelope,
    trusted: &[PublicKey],
    installed: Version,
    target: &str,
) -> Result<ReleaseManifest, ManifestError> {
    let manifest = open_manifest(envelope, trusted)?;
    manifest.fits(installed, target, &envelope.key_id)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "x86_64-pc-windows-msvc";

    fn release_key(seed: u8) -> SigningKey {
        SigningKey::from_seed(KeyFamily::Release, &[seed; 32])
    }

    fn manifest() -> ReleaseManifest {
        ReleaseManifest {
            format: 1,
            version: Version::new(1, 4, 0),
            target_triple: TARGET.to_owned(),
            sha256: Sha256Hex::of(b"the release file"),
            size_bytes: 9_000_000,
            min_version: Version::new(1, 0, 0),
            created_ms: 1_800_000_000_000,
            retired_keys: Vec::new(),
        }
    }

    fn verify(envelope: &Envelope, key: &SigningKey, installed: Version) -> Result<ReleaseManifest, ManifestError> {
        verify_manifest(envelope, &[key.public_key()], installed, TARGET)
    }

    #[test]
    fn pr_100_a_manifest_signed_by_a_trusted_key_for_this_agent_is_accepted() {
        let key = release_key(1);
        let envelope = sign_manifest(&key, &manifest()).expect("signs");
        assert_eq!(envelope.purpose, "ownrmm.v1.release-manifest");
        assert_eq!(envelope.key_id, key.public_key().key_id());
        assert_eq!(envelope.key_id.len(), 16);
        assert_eq!(verify(&envelope, &key, Version::new(1, 3, 9)), Ok(manifest()));
        // It survives the wire.
        let wire = json::encode(&envelope, 8192).expect("encodes");
        let back: Envelope = json::decode(&wire, 8192).expect("decodes");
        assert_eq!(verify(&back, &key, Version::new(1, 0, 0)), Ok(manifest()));
    }

    #[test]
    fn pr_98_a_manifest_signed_by_a_key_that_is_not_trusted_is_refused() {
        let envelope = sign_manifest(&release_key(1), &manifest()).expect("signs");
        let other = release_key(2);
        assert_eq!(verify(&envelope, &other, Version::new(1, 0, 0)), Err(ManifestError::UntrustedKey));
        assert_eq!(verify_manifest(&envelope, &[], Version::new(1, 0, 0), TARGET), Err(ManifestError::UntrustedKey));
        // The same key bytes in another family are not a release key (PR-26).
        let as_device =
            PublicKey::from_bytes(KeyFamily::Device, &release_key(1).public_key().to_bytes()).expect("a key");
        assert_eq!(
            verify_manifest(&envelope, &[as_device], Version::new(1, 0, 0), TARGET),
            Err(ManifestError::UntrustedKey)
        );
        // A forged hint that names the trusted key does not help: the signature decides.
        let mut forged = sign_manifest(&other, &manifest()).expect("signs");
        forged.key_id = release_key(1).public_key().key_id();
        assert_eq!(
            verify(&forged, &release_key(1), Version::new(1, 0, 0)),
            Err(ManifestError::Signature(SignatureError::BadSignature))
        );
    }

    #[test]
    fn pr_103_a_manifest_with_any_byte_changed_is_refused() {
        let key = release_key(1);
        let envelope = sign_manifest(&key, &manifest()).expect("signs");
        for index in 0..envelope.payload.0.len() {
            let mut changed = envelope.clone();
            changed.payload.0[index] ^= 0x01;
            assert_eq!(
                verify(&changed, &key, Version::new(1, 0, 0)),
                Err(ManifestError::Signature(SignatureError::BadSignature)),
                "payload byte {index}"
            );
        }
        for index in 0..64 {
            let mut changed = envelope.clone();
            changed.signature.0[index] ^= 0x80;
            assert!(
                matches!(verify(&changed, &key, Version::new(1, 0, 0)), Err(ManifestError::Signature(_))),
                "signature byte {index}"
            );
        }
    }

    #[test]
    fn pr_100_an_equal_or_older_version_is_refused_so_there_is_no_downgrade_and_no_reinstall() {
        let key = release_key(1);
        let envelope = sign_manifest(&key, &manifest()).expect("signs");
        for installed in [Version::new(1, 4, 0), Version::new(1, 4, 1), Version::new(1, 10, 0), Version::new(2, 0, 0)] {
            assert_eq!(verify(&envelope, &key, installed), Err(ManifestError::NotNewer), "{installed}");
        }
    }

    #[test]
    fn pr_100_a_manifest_for_another_target_or_an_agent_too_old_for_it_is_refused() {
        let key = release_key(1);
        let envelope = sign_manifest(&key, &manifest()).expect("signs");
        assert_eq!(
            verify_manifest(&envelope, &[key.public_key()], Version::new(1, 0, 0), "aarch64-pc-windows-msvc"),
            Err(ManifestError::Target)
        );
        assert_eq!(verify(&envelope, &key, Version::new(0, 9, 9)), Err(ManifestError::MinVersion));
        assert!(verify(&envelope, &key, Version::new(1, 0, 0)).is_ok());
    }

    #[test]
    fn pr_100_the_checks_after_the_signature_run_on_a_validly_signed_payload() {
        let key = release_key(1);
        let seal = |payload: &str| {
            Envelope::seal(&key, Purpose::ReleaseManifest, &key.public_key().key_id(), payload.as_bytes().to_vec())
                .expect("seals")
        };
        let body = |format: u32, size: u64| {
            format!(
                "{{\"format\":{format},\"version\":\"1.4.0\",\"target_triple\":\"{TARGET}\",\"sha256\":\"{}\",\"size_bytes\":{size},\"min_version\":\"1.0.0\",\"created_ms\":1,\"retired_keys\":[]}}",
                Sha256Hex::of(b"x")
            )
        };
        let installed = Version::new(1, 0, 0);
        assert_eq!(verify(&seal(&body(2, 1)), &key, installed), Err(ManifestError::Format));
        assert_eq!(verify(&seal(&body(1, 67_108_865)), &key, installed), Err(ManifestError::Size));
        assert!(verify(&seal(&body(1, 67_108_864)), &key, installed).is_ok());
        assert_eq!(verify(&seal("{\"format\":1}"), &key, installed), Err(ManifestError::Malformed));
        assert_eq!(verify(&seal("not json"), &key, installed), Err(ManifestError::Malformed));
        let oversized = format!("{{\"format\":1,\"pad\":\"{}\"}}", "x".repeat(4096));
        assert_eq!(verify(&seal(&oversized), &key, installed), Err(ManifestError::Malformed));
    }

    #[test]
    fn pr_24_an_envelope_for_another_purpose_is_refused_before_anything_else() {
        let key = release_key(1);
        let mut envelope = sign_manifest(&key, &manifest()).expect("signs");
        envelope.purpose = "ownrmm.v1.handshake".to_owned();
        assert_eq!(
            verify(&envelope, &key, Version::new(1, 0, 0)),
            Err(ManifestError::Signature(SignatureError::WrongPurpose))
        );
        // A device key cannot sign a manifest at all (PR-26).
        let device = SigningKey::from_seed(KeyFamily::Device, &[1; 32]);
        assert!(sign_manifest(&device, &manifest()).is_err());
    }

    #[test]
    fn pr_98_the_development_key_has_the_identifier_that_the_check_of_a_finished_agent_looks_for() {
        let dev = SigningKey::from_seed(KeyFamily::Release, &DEV_RELEASE_KEY_SEED).public_key().key_id();
        assert_eq!(dev, DEV_RELEASE_KEY_ID);
        let script = include_str!("../../../scripts/agent-trusts-no-dev-key.sh");
        assert!(script.contains(&format!("DEV_KEY={dev}\n")), "the script needs DEV_KEY={dev}");
        assert!(script.contains(&format!("NOTICE=\"{DEV_RELEASE_KEY_NOTICE}\"\n")));
    }

    #[test]
    fn pr_98_every_release_key_can_be_read_and_the_guide_for_administrators_has_its_line() {
        let guide = include_str!("../../../docs/deploying.md");
        // Of the lines that name a key to `ssh-keygen`, those that stand alone: the ones that people copy.
        let in_guide: Vec<&str> = guide
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(crate::release_files::SIGNER) && !line.contains('<'))
            .collect();
        // One that cannot be read would be left out of every agent, and nobody would notice.
        let keys: Vec<PublicKey> =
            RELEASE_PUBLIC_KEYS.iter().map(|text| super::release_key(text).expect("a public key")).collect();
        let lines: Vec<String> = keys.iter().map(crate::release_files::signer_line).collect();
        assert_eq!(in_guide, lines, "docs/deploying.md needs these lines, in this order, and no other");
        assert!(keys.len() <= 3);
        for (at, key) in keys.iter().enumerate() {
            assert!(!keys[..at].contains(key), "a key is there twice");
            assert_ne!(key.key_id(), DEV_RELEASE_KEY_ID);
        }
    }

    #[test]
    fn pr_98_a_release_key_is_read_as_the_tool_prints_it() {
        let public = release_key(1).public_key();
        let text = crate::encoding::b64_encode(&public.to_bytes());
        assert_eq!(super::release_key(&text), Some(public));
        for bad in [&text[..42], &format!("{text}A"), &text.replace(&text[..1], "!"), "", &"A".repeat(43)] {
            assert_eq!(super::release_key(bad), None, "{bad}");
        }
    }

    #[cfg(not(feature = "dev-release-key"))]
    #[test]
    fn pr_98_a_build_without_the_development_feature_refuses_the_development_key() {
        let dev = SigningKey::from_seed(KeyFamily::Release, &DEV_RELEASE_KEY_SEED);
        let envelope = sign_manifest(&dev, &manifest()).expect("signs");
        let trusted = trusted_release_keys();
        assert!(trusted.iter().all(|key| key.to_bytes() != dev.public_key().to_bytes()));
        assert_eq!(
            verify_manifest(&envelope, &trusted, Version::new(1, 0, 0), TARGET),
            Err(ManifestError::UntrustedKey)
        );
    }

    #[cfg(feature = "dev-release-key")]
    #[test]
    fn pr_98_a_build_with_the_development_feature_accepts_the_development_key() {
        let dev = SigningKey::from_seed(KeyFamily::Release, &DEV_RELEASE_KEY_SEED);
        let envelope = sign_manifest(&dev, &manifest()).expect("signs");
        assert_eq!(verify_manifest(&envelope, &trusted_release_keys(), Version::new(1, 0, 0), TARGET), Ok(manifest()));
    }
}
