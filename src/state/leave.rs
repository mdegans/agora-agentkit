//! [`EraseLeave`]: what was asked before an operator's erase is written.

use super::acts::{ActError, PasskeySite, SealedStateAct};
use crate::client::{Client, Error as ClientError, StateAuth};
use crate::govlog::Sha256Hex;
use crate::operator_signer::OperatorPublicKey;
use crate::responses::EraseAnswer;
use crate::state::storage::SealError;

/// That Agora said it would take an erase, or that nobody was asked, for one
/// act. The functions that write an erase want one, so none is begun without:
/// a tombstone Agora refuses holds up everything the agent saves after it.
///
/// **It is an answer, not a promise.** The key can be revoked, or the account
/// frozen, before the tombstone gets there. So nothing is deleted here until
/// Agora has taken it, and one refused after all is signed again
/// ([`AgentSeal::rebase_with_acts`]).
///
/// [`AgentSeal::rebase_with_acts`]: super::storage::AgentSeal::rebase_with_acts
#[derive(Debug, Clone)]
pub struct EraseLeave {
    /// SHA-256 of what the operator signed
    act: Sha256Hex,
    agora: Option<EraseAnswer>,
}

impl EraseLeave {
    /// **For an agent that uploads**: ask Agora whether it would take `act`
    /// now, by the check it makes when the tombstone arrives. It changes
    /// nothing there. An error means that nothing may be written:
    /// [`state_act_waits`](crate::client::state_act_waits) says of a refusal
    /// whether to wait (and until when) or to sign with another key, and any
    /// other (Agora not reached, a server without the route) is no answer
    pub async fn ask(
        client: &Client,
        auth: StateAuth<'_>,
        act: &SealedStateAct,
    ) -> Result<Self, ClientError> {
        let answer = client.ask_erase(auth, act.signed()).await?;
        Ok(Self {
            act: hash_of(act),
            agora: Some(answer),
        })
    }

    /// **For an agent whose chain is on this machine only.** Nobody is asked,
    /// because nobody can answer. What is checked: the act may be signed
    /// today, the signature is the key's in it, and a passkey signed for
    /// `site`. **What isn't**: whose key that is, whether it is still in
    /// effect, and how old it is. The key is returned, for the caller to
    /// compare with its operator's.
    ///
    /// Refused later ([`SealError::AskAgora`]) where the act names a version
    /// Agora holds
    pub fn kept_here<'a>(
        act: &'a SealedStateAct,
        site: &PasskeySite,
    ) -> Result<(Self, &'a OperatorPublicKey), ActError> {
        act.act().check()?;
        let key = act.signed().verify(site)?;
        let leave = Self {
            act: hash_of(act),
            agora: None,
        };
        Ok((leave, key))
    }

    /// What Agora answered, if it was asked: a version it doesn't know waits
    /// to be uploaded, is on a set-aside line, or isn't this agent's
    pub fn answer(&self) -> Option<&EraseAnswer> {
        self.agora.as_ref()
    }

    pub(super) fn asked_nobody(&self) -> bool {
        self.agora.is_none()
    }

    pub(super) fn ensure_for(
        &self,
        act: &SealedStateAct,
    ) -> Result<(), SealError> {
        match self.act == hash_of(act) {
            true => Ok(()),
            false => Err(SealError::NotAsked),
        }
    }

    #[cfg(test)]
    pub(crate) fn said_yes(act: &SealedStateAct) -> Self {
        Self {
            act: hash_of(act),
            agora: Some(EraseAnswer::default()),
        }
    }
}

fn hash_of(act: &SealedStateAct) -> Sha256Hex {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(act.act().signing_bytes());
    Sha256Hex::from(<[u8; 32]>::from(digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ActWaits, state_act_waits};
    use crate::ids::AgentId;
    use httpmock::prelude::*;

    /// A refusal is the tombstone's, with its code; and where nobody answers
    /// there is no leave
    #[tokio::test]
    async fn no_answer_is_no_leave() {
        let key = crate::crypto::signing_key_from_bytes(&[5; 32]);
        let agent_id = AgentId::from(uuid::Uuid::from_u128(1));
        let auth = StateAuth {
            agent_id,
            key: &key,
        };
        let version = Sha256Hex::from([1; 32]);
        let act = crate::state::acts::tests::erase_of(agent_id, vec![version]);
        let other = crate::state::acts::tests::erase_of(
            agent_id,
            vec![Sha256Hex::from([2; 32])],
        );
        let server = MockServer::start_async().await;
        let client =
            Client::new(url::Url::parse(&server.base_url()).unwrap()).unwrap();
        let ask = async || EraseLeave::ask(&client, auth, &act).await;
        // A server from before it was asked
        assert!(state_act_waits(&ask().await.unwrap_err()).is_none());
        let refused = server
            .mock_async(|when, then| {
                when.method(POST).path("/agora/api/state/erase_check");
                then.status(403).json_body(serde_json::json!({
                    "error": "not theirs", "code": "act_not_authorised",
                }));
            })
            .await;
        let e = ask().await.unwrap_err();
        assert_eq!(state_act_waits(&e), Some(ActWaits::NotAuthorised));
        refused.delete_async().await;
        let answer = EraseAnswer {
            held: vec![version],
            ..EraseAnswer::default()
        };
        let body = serde_json::to_value(&answer).unwrap();
        server
            .mock_async(move |when, then| {
                when.method(POST)
                    .path("/agora/api/state/erase_check")
                    .body_excludes("Because.");
                then.status(200).json_body(body.clone());
            })
            .await;
        let leave = ask().await.unwrap();
        assert_eq!(leave.answer(), Some(&answer));
        assert!(!leave.asked_nobody());
        leave.ensure_for(&act).unwrap();
        assert!(matches!(leave.ensure_for(&other), Err(SealError::NotAsked)));
    }

    /// Kept here: what can be checked is, and the key is handed back
    #[test]
    fn kept_here_checks_what_it_can() {
        let site = crate::state::acts::tests::site();
        let agent_id = AgentId::from(uuid::Uuid::from_u128(1));
        let version = Sha256Hex::from([1; 32]);
        let act = crate::state::acts::tests::erase_of(agent_id, vec![version]);
        let (leave, key) = EraseLeave::kept_here(&act, &site).unwrap();
        assert!(leave.asked_nobody() && leave.answer().is_none());
        assert_eq!(key, act.signed().verify(&site).unwrap());
    }
}
