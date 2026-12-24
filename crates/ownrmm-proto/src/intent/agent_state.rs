//! What a running agent says on its own PC about signed-script mode, for the signing tool there
//! (`docs/spec/signed-intent.md`, `SI-74`).

use std::fmt;

use super::trust::{TrustAnchor, USE_SCRIPT};
use crate::encoding::is_name;
use crate::error::DecodeError;

/// The registry key that holds it, below `HKEY_LOCAL_MACHINE`, in the 64-bit view.
pub const AGENT_STATE_KEY: &str = r"SOFTWARE\OwnRMMAgentState";
/// The value's name.
pub const AGENT_STATE_VALUE: &str = "State";
/// The name of the service that says it.
pub const AGENT_SERVICE: &str = "OwnRMMAgent";
const PREFIX: &str = "ownrmm-agent-state-v1";
/// The longest name of something that is enforced.
const NAME_BYTES: usize = 32;

/// What one process of the agent enforces, and for whose root key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentState {
    /// The process that says it.
    pub process_id: u32,
    /// The names of what it enforces, as in the report to the server (`SI-38`).
    pub enforces: Vec<String>,
    /// The anchor in force.
    pub trust: TrustAnchor,
}

impl AgentState {
    /// Whether it starts no script that nobody signed.
    #[must_use]
    pub fn enforces_script(&self) -> bool {
        self.enforces.iter().any(|name| name == USE_SCRIPT)
    }

    /// Reads the one form of `SI-74`, item 1.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for anything else.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        let mut parts = text.split(' ');
        let (Some(PREFIX), Some(process), Some(enforces), Some(trust), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(DecodeError::Invalid);
        };
        let state = Self {
            process_id: process.parse().map_err(|_| DecodeError::Invalid)?,
            enforces: enforces.split('+').map(str::to_owned).collect(),
            trust: TrustAnchor::parse(trust)?,
        };
        let named = |name: &String| is_name(name, NAME_BYTES, |byte| byte.is_ascii_lowercase() || byte == b'_');
        // Writing it again settles the rest, like a zero in front of the number.
        let good = state.process_id != 0 && state.enforces.iter().all(named) && state.to_string() == text;
        if good { Ok(state) } else { Err(DecodeError::Invalid) }
    }
}

impl fmt::Display for AgentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX} {} {} {}", self.process_id, self.enforces.join("+"), self.trust)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Id;
    use crate::sign::{KeyFamily, SigningKey};

    #[test]
    fn si_74_one_form_and_nothing_else() {
        let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32]).public_key();
        let trust = TrustAnchor::new(Id::from_bytes([2; 16]), root, 3).expect("an anchor");
        let state = AgentState { process_id: 4711, enforces: vec!["script".to_owned()], trust: trust.clone() };
        let text = state.to_string();
        assert_eq!(text, format!("ownrmm-agent-state-v1 4711 script {trust}"));
        assert_eq!(AgentState::parse(&text), Ok(state.clone()));
        assert!(state.enforces_script());
        let two = text.replace("script", "protection+script");
        assert!(AgentState::parse(&two).expect("a state").enforces_script(), "a later agent enforces more");
        let other = AgentState::parse(&text.replace("script", "protection")).expect("a state");
        assert!(!other.enforces_script());
        for wrong in [
            String::new(),
            text.replace("-v1", "-v2"),
            text.replace("4711", "0"),
            text.replace("4711", "04711"),
            text.replace("4711", "+4711"),
            text.replace("4711", "4294967296"),
            text.replace("script", ""),
            text.replace("script", "script+"),
            text.replace("script", "Script"),
            text.replace(' ', "  "),
            format!("{text} "),
            format!(" {text}"),
            format!("{text}\n"),
            text.replace(".3.", ".4."),
        ] {
            assert_eq!(AgentState::parse(&wrong), Err(DecodeError::Invalid), "{wrong:?}");
        }
    }
}
