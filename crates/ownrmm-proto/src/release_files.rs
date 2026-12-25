//! The signed list of a release's files (`UP-42`): what an administrator compares a package with before the first
//! installation, when no agent is there yet that could check anything.
//!
//! The list is what `sha256sum` writes, with the version on its first line. Its signature has the form of OpenSSH's
//! `PROTOCOL.sshsig`, because Windows brings a program that checks it, `ssh-keygen`, which Microsoft has signed. No agent and
//! no server reads either: for them the manifest counts ([`crate::manifest`]).

use crate::encoding::{Sha256Hex, Version, b64_encode, require};
use crate::error::EncodeError;
use crate::sign::{PublicKey, Purpose, SSH_HASH, SignatureError, SigningKey, push_ssh_string};

/// The list's file name. Its signature has [`SIGNATURE_ENDING`] behind it, as `ssh-keygen` writes it.
pub const LIST_NAME: &str = "SHA256SUMS";
/// What stands behind the list's name for its signature.
pub const SIGNATURE_ENDING: &str = ".sig";
/// Whose signature it is, in the words of `ssh-keygen -I`. It is the first word of a line in the file of keys.
pub const SIGNER: &str = "ownrmm-release";
/// The most files a list has.
pub const LISTED_FILES: usize = 32;
/// The longest name of a file in it.
pub const FILE_NAME_BYTES: usize = 64;
/// Every key of the release is an Ed25519 key (D-12).
const KEY_TYPE: &str = "ssh-ed25519";

/// Whether a file of this name can stand in a list: letters, digits, `.`, `-` and `_`, and a letter or a digit first. So it
/// is no path, no option and no comment, and looks like what it is.
#[must_use]
pub fn is_listed_name(name: &str) -> bool {
    name.len() <= FILE_NAME_BYTES
        && name.starts_with(|first: char| first.is_ascii_alphanumeric())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// Writes the list: the version, and a line for each file in the order of their names.
///
/// # Errors
///
/// [`EncodeError`] for no file, for too many, for a name that [`is_listed_name`] refuses, and for one that is there twice.
/// Windows does not tell large letters from small ones, so neither does this.
pub fn list_text(version: Version, files: &[(String, Sha256Hex)]) -> Result<String, EncodeError> {
    require((1..=LISTED_FILES).contains(&files.len()))?;
    require(files.iter().all(|(name, _)| is_listed_name(name)))?;
    let mut sorted: Vec<_> = files.iter().map(|(name, sum)| (name.to_ascii_lowercase(), name, sum)).collect();
    sorted.sort();
    require(sorted.is_sorted_by(|(earlier, ..), (later, ..)| earlier < later))?;
    let mut text = format!("# OwnRMM {version}\n");
    for (_, name, sum) in sorted {
        text.push_str(&format!("{sum}  {name}\n"));
    }
    Ok(text)
}

/// Signs a list and gives the text of its signature file.
///
/// # Errors
///
/// [`SignatureError::WrongKeyFamily`] when the key is no release key.
pub fn sign_list(key: &SigningKey, list: &str) -> Result<String, SignatureError> {
    let signature = key.sign_file(Purpose::ReleaseFiles, list.as_bytes())?;
    let mut blob = b"SSHSIG".to_vec();
    blob.extend_from_slice(&1_u32.to_be_bytes());
    push_ssh_string(&mut blob, &ssh_key(&key.public_key()));
    push_ssh_string(&mut blob, Purpose::ReleaseFiles.as_str().as_bytes());
    push_ssh_string(&mut blob, b"");
    push_ssh_string(&mut blob, SSH_HASH.as_bytes());
    let mut signed = Vec::new();
    push_ssh_string(&mut signed, KEY_TYPE.as_bytes());
    push_ssh_string(&mut signed, &signature);
    push_ssh_string(&mut blob, &signed);

    let mut text = String::from("-----BEGIN SSH SIGNATURE-----\n");
    let encoded = padded_base64(&blob);
    // The encoding is ASCII, so every byte is a character.
    for (at, character) in encoded.chars().enumerate() {
        if at > 0 && at % 70 == 0 {
            text.push('\n');
        }
        text.push(character);
    }
    text.push_str("\n-----END SSH SIGNATURE-----\n");
    Ok(text)
}

/// The line that names a release key to `ssh-keygen -f`. It is no secret.
#[must_use]
pub fn signer_line(key: &PublicKey) -> String {
    format!("{SIGNER} {KEY_TYPE} {}", padded_base64(&ssh_key(key)))
}

/// A public key as SSH writes it (RFC 8709, section 4).
fn ssh_key(key: &PublicKey) -> Vec<u8> {
    let mut blob = Vec::new();
    push_ssh_string(&mut blob, KEY_TYPE.as_bytes());
    push_ssh_string(&mut blob, &key.to_bytes());
    blob
}

/// The base64 of RFC 4648, section 4, which OpenSSH reads. OwnRMM writes section 5 without padding everywhere else (PR-13).
fn padded_base64(bytes: &[u8]) -> String {
    let mut text = b64_encode(bytes).replace('-', "+").replace('_', "/");
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::KeyFamily;

    fn release_key(seed: u8) -> SigningKey {
        SigningKey::from_seed(KeyFamily::Release, &[seed; 32])
    }

    fn file(name: &str) -> (String, Sha256Hex) {
        (name.to_owned(), Sha256Hex::of(name.as_bytes()))
    }

    #[test]
    fn up_42_a_list_is_what_sha256sum_writes_with_the_version_first() {
        let files = [file("ownrmm-agent-x64.msi"), file("Msi.cs"), file("ownrmm-agent-arm64.msi")];
        let text = list_text(Version::new(1, 4, 0), &files).expect("a list");
        let expected = format!(
            "# OwnRMM 1.4.0\n{}  Msi.cs\n{}  ownrmm-agent-arm64.msi\n{}  ownrmm-agent-x64.msi\n",
            files[1].1, files[2].1, files[0].1
        );
        assert_eq!(text, expected);
    }

    #[test]
    fn up_42_a_list_has_every_name_once_and_no_name_that_could_be_taken_for_something_else() {
        let version = Version::new(1, 4, 0);
        assert!(list_text(version, &[]).is_err());
        assert!(list_text(version, &[file("a.msi"), file("a.msi")]).is_err());
        assert!(list_text(version, &[file("a.msi"), file("A.MSI")]).is_err());
        let long = "a".repeat(FILE_NAME_BYTES + 1);
        for name in ["", "-c", ".msi", "a b", "a/b", r"a\b", "a\nb", "ä.msi", "#a", "*a", &long] {
            assert!(!is_listed_name(name), "{name}");
            assert!(list_text(version, &[file(name)]).is_err(), "{name}");
        }
        let many: Vec<_> = (0..=LISTED_FILES).map(|number| file(&format!("f{number}"))).collect();
        assert!(list_text(version, &many).is_err());
        assert!(list_text(version, &many[1..]).is_ok());
    }

    #[test]
    fn up_42_only_a_release_key_signs_a_list_and_no_other_purpose_has_this_form() {
        for family in [KeyFamily::Device, KeyFamily::Operator, KeyFamily::TenantRoot] {
            let other = SigningKey::from_seed(family, &[1; 32]);
            assert_eq!(sign_list(&other, "x"), Err(SignatureError::WrongKeyFamily));
        }
        let key = release_key(1);
        for purpose in Purpose::ALL {
            let signed = key.sign_file(purpose, b"x");
            assert_eq!(signed.is_ok(), purpose == Purpose::ReleaseFiles, "{purpose:?}");
        }
        // Neither form is ever taken for the other, with the same key and the same bytes.
        let (public, purpose) = (key.public_key(), Purpose::ReleaseFiles);
        let (bare, as_file) = (key.sign(purpose, b"x").expect("signs"), key.sign_file(purpose, b"x").expect("signs"));
        assert_eq!(public.verify_file(purpose, b"x", &as_file), Ok(()));
        assert_eq!(public.verify_file(purpose, b"x", &bare), Err(SignatureError::BadSignature));
        assert_eq!(public.verify(purpose, b"x", &as_file), Err(SignatureError::BadSignature));
        assert_eq!(public.verify_file(purpose, b"y", &as_file), Err(SignatureError::BadSignature));
    }

    #[test]
    fn up_42_the_signature_is_the_one_that_openssh_makes_itself() {
        // Made with OpenSSH 10.6 from a key file with the seed 01 01 ... 01:
        // printf 'a list\n' | ssh-keygen -Y sign -n ownrmm.v1.release-files -f <key file>
        const OPENSSH: &str = include_str!("../fixtures/release-files/openssh.sig");
        const LINE: &str = include_str!("../fixtures/release-files/signer.txt");
        let key = release_key(1);
        assert_eq!(sign_list(&key, "a list\n").expect("signs"), OPENSSH);
        assert_eq!(signer_line(&key.public_key()), LINE.trim_end());
    }
}
