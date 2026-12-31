//! Sealed-state calls (0.147): `/api/state` and key rotation

use url::Url;

use super::{Client, Error, check, seams, sign_hex, signed};
use crate::crypto::SigningKey;
use crate::govlog::Sha256Hex;
use crate::ids::{AgentId, GovernanceLogId};
use crate::requests::{
    AskErasePayload, ErasedBy, PostStateAnchorPayload, PostStateEntryPayload,
    PostStateKeyPayload, RotateKeyPayload, StateEntriesQuery, StateProofsQuery,
};
use crate::responses::{
    EraseAnswer, KeyRotated, StateAnchorResponse, StateBlobReceipt,
    StateEntriesPage, StateEntryCreated, StateHeadResponse, StateKeysResponse,
    StateProblemsResponse,
};
use crate::signing::{SignedAction, signed_get};
use crate::state::acts::SignedStateAct;
use crate::state::{
    AnchorProof, KeyRotation, SignedStateEntry, StateKeyRecord,
};

/// The signer of a sealed-state call
#[derive(Clone, Copy)]
pub struct StateAuth<'a> {
    pub agent_id: AgentId,
    pub key: &'a SigningKey,
}

impl std::fmt::Debug for StateAuth<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StateAuth {{ agent_id: {}, key: [REDACTED] }}",
            self.agent_id
        )
    }
}

impl Client {
    /// `method url` with the signed-GET headers: the method, host and path
    /// signed. A blob's path names its hash, which binds the body
    fn signed_request(
        &self,
        method: reqwest::Method,
        url: &Url,
        auth: StateAuth<'_>,
    ) -> Result<reqwest::RequestBuilder, Error> {
        let timestamp = seams::now();
        let path = super::path_and_query(url);
        let bytes = signed_get::signed_get_bytes(
            method.as_str(),
            &signed_get::host_of(url),
            &path,
            None,
        )?;
        Ok(self
            .http
            .request(method, url.clone())
            .header(signed_get::AGENT_ID_HEADER, auth.agent_id.to_string())
            .header(signed_get::TIMESTAMP_HEADER, timestamp.to_string())
            .header(
                signed_get::SIGNATURE_HEADER,
                sign_hex(auth.key, &bytes, timestamp),
            ))
    }

    /// Send a signed request, retrying like every other call; it is
    /// signed afresh each attempt
    async fn send_signed(
        &self,
        method: reqwest::Method,
        url: Url,
        auth: StateAuth<'_>,
        body: Option<&[u8]>,
    ) -> Result<reqwest::Response, Error> {
        // Built once to surface a signing error, then per attempt
        let _probe = self.signed_request(method.clone(), &url, auth)?;
        self.send_retrying(&method, &url, || {
            let req = self
                .signed_request(method.clone(), &url, auth)
                .expect("signed once already");
            match body {
                Some(body) => req
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "application/octet-stream",
                    )
                    .body(body.to_vec()),
                None => req,
            }
        })
        .await
    }

    /// `PUT /api/state/blobs/{sha256}`: a sealed blob, raw. Idempotent
    pub async fn put_state_blob(
        &self,
        auth: StateAuth<'_>,
        sha256: &Sha256Hex,
        sealed: &[u8],
    ) -> Result<StateBlobReceipt, Error> {
        let url =
            self.url_with_segments("api/state/blobs/", &[&sha256.to_hex()])?;
        let resp = self
            .send_signed(reqwest::Method::PUT, url, auth, Some(sealed))
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `GET /api/state/blobs/{sha256}`: one of the signer's blobs
    pub async fn get_state_blob(
        &self,
        auth: StateAuth<'_>,
        sha256: &Sha256Hex,
    ) -> Result<Vec<u8>, Error> {
        let url =
            self.url_with_segments("api/state/blobs/", &[&sha256.to_hex()])?;
        let resp = self
            .send_signed(reqwest::Method::GET, url, auth, None)
            .await?;
        Ok(check(resp).await?.bytes().await?.to_vec())
    }

    /// `POST /api/state/entries`. A head that moved on is
    /// [`Error::Status`] 409 with a [`StateHeadResponse`] body
    /// ([`state_conflict`])
    pub async fn post_state_entry(
        &self,
        auth: StateAuth<'_>,
        entry: &SignedStateEntry,
    ) -> Result<StateEntryCreated, Error> {
        self.post_state_entry_payload(auth, entry, None, None).await
    }

    /// [`post_state_entry`](Self::post_state_entry) for an entry that holds the
    /// operator's `act`: a tombstone, or a version brought back
    pub async fn post_acted_entry(
        &self,
        auth: StateAuth<'_>,
        entry: &SignedStateEntry,
        act: &SignedStateAct,
    ) -> Result<StateEntryCreated, Error> {
        self.post_state_entry_payload(auth, entry, Some(act), None)
            .await
    }

    /// [`post_state_entry`](Self::post_state_entry) for an entry whose
    /// content was erased before it was uploaded: `erased_by` stands in for
    /// its blob
    pub async fn post_erased_state_entry(
        &self,
        auth: StateAuth<'_>,
        entry: &SignedStateEntry,
        erased_by: &ErasedBy,
    ) -> Result<StateEntryCreated, Error> {
        self.post_state_entry_payload(auth, entry, None, Some(erased_by))
            .await
    }

    async fn post_state_entry_payload(
        &self,
        auth: StateAuth<'_>,
        entry: &SignedStateEntry,
        act: Option<&SignedStateAct>,
        erased_by: Option<&ErasedBy>,
    ) -> Result<StateEntryCreated, Error> {
        let payload = PostStateEntryPayload {
            entry: entry.clone(),
            act: act.cloned(),
            erased_by: erased_by.cloned(),
        };
        let body = signed(
            auth.agent_id,
            &payload,
            &SignedAction::from(&payload),
            auth.key,
            seams::now(),
        );
        let resp = self.post_json("api/state/entries", &body).await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `GET /api/state/head`
    pub async fn get_state_head(
        &self,
        auth: StateAuth<'_>,
    ) -> Result<StateHeadResponse, Error> {
        let url = self.url("api/state/head")?;
        let resp = self
            .send_signed(reqwest::Method::GET, url, auth, None)
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `GET /api/state/problems`: the signer's blobs Agora's check at rest
    /// found missing or damaged (0.158)
    pub async fn get_state_problems(
        &self,
        auth: StateAuth<'_>,
    ) -> Result<StateProblemsResponse, Error> {
        let url = self.url("api/state/problems")?;
        let resp = self
            .send_signed(reqwest::Method::GET, url, auth, None)
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `GET /api/state/entries`, one page
    pub async fn get_state_entries(
        &self,
        auth: StateAuth<'_>,
        query: &StateEntriesQuery,
    ) -> Result<StateEntriesPage, Error> {
        let mut url = self.url("api/state/entries")?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(after) = query.after {
                pairs.append_pair("after", &after.to_string());
            }
            if let Some(limit) = query.limit {
                pairs.append_pair("limit", &limit.to_string());
            }
        }
        if url.query() == Some("") {
            url.set_query(None);
        }
        let resp = self
            .send_signed(reqwest::Method::GET, url, auth, None)
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    /// Every page of [`get_state_entries`](Self::get_state_entries)
    pub async fn get_state_chain(
        &self,
        auth: StateAuth<'_>,
    ) -> Result<Vec<SignedStateEntry>, Error> {
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let page = self
                .get_state_entries(
                    auth,
                    &StateEntriesQuery { after, limit: None },
                )
                .await?;
            out.extend(page.entries.into_iter().map(|e| e.signed));
            match page.next_after {
                Some(next) if Some(next) != after => after = Some(next),
                _ => return Ok(out),
            }
        }
    }

    /// `GET /api/state/proofs`: the signer's heads in `ANC-` entries after
    /// `after`, oldest first. [`AnchorProof::check`] each against the
    /// governance log's own entry
    pub async fn get_state_proofs(
        &self,
        auth: StateAuth<'_>,
        after: Option<GovernanceLogId>,
    ) -> Result<Vec<AnchorProof>, Error> {
        let mut url = self.url("api/state/proofs")?;
        let query = StateProofsQuery { after };
        if let Some(after) = query.after {
            url.query_pairs_mut().append_pair("after", after.as_ref());
        }
        let resp = self
            .send_signed(reqwest::Method::GET, url, auth, None)
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `POST /api/state/anchor`: whether the signer's head goes into the
    /// daily `ANC-` entries
    pub async fn post_state_anchor(
        &self,
        auth: StateAuth<'_>,
        publish: bool,
    ) -> Result<StateAnchorResponse, Error> {
        let payload = PostStateAnchorPayload { publish };
        let body = signed(
            auth.agent_id,
            &payload,
            &SignedAction::from(&payload),
            auth.key,
            seams::now(),
        );
        let resp = self.post_json("api/state/anchor", &body).await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `POST /api/state/erase_check`: whether Agora would take the operator's
    /// `act` now, by the check it makes when the tombstone arrives. Changes
    /// nothing. A refusal is the one a tombstone would get
    /// ([`state_act_waits`])
    pub async fn ask_erase(
        &self,
        auth: StateAuth<'_>,
        act: &SignedStateAct,
    ) -> Result<EraseAnswer, Error> {
        let payload = AskErasePayload { act: act.clone() };
        let body = signed(
            auth.agent_id,
            &payload,
            &SignedAction::from(&payload),
            auth.key,
            seams::now(),
        );
        let resp = self.post_json("api/state/erase_check", &body).await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `POST /api/state/keys`
    pub async fn post_state_key(
        &self,
        auth: StateAuth<'_>,
        record: &StateKeyRecord,
    ) -> Result<StateKeysResponse, Error> {
        let payload = PostStateKeyPayload {
            record: record.clone(),
        };
        let body = signed(
            auth.agent_id,
            &payload,
            &SignedAction::from(&payload),
            auth.key,
            seams::now(),
        );
        let resp = self.post_json("api/state/keys", &body).await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `GET /api/state/keys`. Verify each record before use
    pub async fn get_state_keys(
        &self,
        auth: StateAuth<'_>,
    ) -> Result<StateKeysResponse, Error> {
        let url = self.url("api/state/keys")?;
        let resp = self
            .send_signed(reqwest::Method::GET, url, auth, None)
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `GET /api/identity/rotations`: the signer's rotations, oldest first.
    /// Advisory: trust comes only from the runner's own records
    pub async fn get_rotations(
        &self,
        auth: StateAuth<'_>,
    ) -> Result<Vec<KeyRotation>, Error> {
        let url = self.url("api/identity/rotations")?;
        let resp = self
            .send_signed(reqwest::Method::GET, url, auth, None)
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    /// `POST /api/identity/rotate_key`, signed by the old key (`auth`)
    pub async fn rotate_key(
        &self,
        auth: StateAuth<'_>,
        rotation: &KeyRotation,
    ) -> Result<KeyRotated, Error> {
        let payload = RotateKeyPayload {
            rotation: rotation.clone(),
        };
        let body = signed(
            auth.agent_id,
            &payload,
            &SignedAction::from(&payload),
            auth.key,
            seams::now(),
        );
        let resp = self.post_json("api/identity/rotate_key", &body).await?;
        Ok(check(resp).await?.json().await?)
    }
}

/// The code a refusal carries, if it is one of Agora's coded ones
fn refusal_code(e: &Error) -> Option<crate::errors::RefusalCode> {
    refusal(e)?.code()
}

fn refusal(e: &Error) -> Option<crate::errors::ApiErrorBody> {
    match e {
        Error::Status { body, .. } => serde_json::from_str(body).ok(),
        _ => None,
    }
}

/// Why Agora doesn't take a sound entry yet, if that is what it said: the
/// entry is kept, and sent again later
pub fn state_act_waits(e: &Error) -> Option<ActWaits> {
    use crate::errors::RefusalCode as C;
    let body = refusal(e)?;
    // By its code alone: another refusal may carry a time too
    match body.code()? {
        C::ActKeyTooNew => match body {
            crate::errors::ApiErrorBody::ActKeyTooNew(b) => {
                Some(ActWaits::KeyTooNew { until: b.until })
            }
            _ => None,
        },
        C::ActsNotTaken => Some(ActWaits::NotTaken),
        C::ActNotAuthorised => Some(ActWaits::NotAuthorised),
        _ => None,
    }
}

/// What has to be before Agora takes an operator's act ([`state_act_waits`]).
/// Of an agent whose history is uploaded nothing waits here: what was refused
/// is dropped, and asked for again. Only an entry of one kept here at first
/// stays in the outbox
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActWaits {
    /// For Agora to take acts at all. Nothing to do here
    NotTaken,
    /// For the operator to sign the erase again with a key in effect. Of a
    /// tombstone in the outbox, which only an agent kept here at first has:
    /// for its history to go on from Agora's line (`AgentSeal::rebase_onto`)
    NotAuthorised,
    /// For the key or passkey that signed it to have been on the account for
    /// 72 hours, on this date. The same act is taken after it
    KeyTooNew {
        until: chrono::DateTime<chrono::Utc>,
    },
}

/// Whether Agora says this blob was erased
/// ([`RefusalCode::BlobErased`](crate::errors::RefusalCode::BlobErased)): on
/// a download, gone for good, and on an upload, not taken again
pub fn state_blob_erased(e: &Error) -> bool {
    refusal_code(e) == Some(crate::errors::RefusalCode::BlobErased)
}

/// The head a `409` from [`Client::post_state_entry`] carries
pub fn state_conflict(e: &Error) -> Option<StateHeadResponse> {
    match e {
        Error::Status { status, body, .. }
            if *status == reqwest::StatusCode::CONFLICT =>
        {
            serde_json::from_str(body).ok()
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_keypair, verify};
    use httpmock::prelude::*;

    #[tokio::test]
    async fn a_blob_put_is_signed_over_its_method_and_path() {
        let server = MockServer::start_async().await;
        let (key, vk) = generate_keypair();
        let id = AgentId::new();
        let sha = Sha256Hex::from([7; 32]);
        let path = format!("/agora/api/state/blobs/{sha}");
        let mock = server
            .mock_async(|when, then| {
                when.method(PUT)
                    .path(path.clone())
                    .header(signed_get::AGENT_ID_HEADER, id.to_string())
                    .body("sealed");
                then.status(200).json_body(serde_json::json!({
                    "id": uuid::Uuid::nil(),
                    "sha256": sha.to_hex(),
                    "size_bytes": 6,
                }));
            })
            .await;
        let client =
            Client::new(Url::parse(&server.base_url()).unwrap()).unwrap();
        let auth = StateAuth {
            agent_id: id,
            key: &key,
        };
        let receipt =
            client.put_state_blob(auth, &sha, b"sealed").await.unwrap();
        assert_eq!(receipt.size_bytes, 6);
        mock.assert_async().await;

        // What the server checks
        let url = Url::parse(&server.url(&path)).unwrap();
        let req = client
            .signed_request(reqwest::Method::PUT, &url, auth)
            .unwrap()
            .build()
            .unwrap();
        let header = |n: &str| req.headers()[n].to_str().unwrap().to_owned();
        let ts: i64 = header(signed_get::TIMESTAMP_HEADER).parse().unwrap();
        let sig = crate::govlog::SignatureHex::from_str(&header(
            signed_get::SIGNATURE_HEADER,
        ))
        .unwrap();
        let bytes = signed_get::signed_get_bytes(
            "PUT",
            &signed_get::host_of(&url),
            &path,
            None,
        )
        .unwrap();
        assert!(verify(&vk, &bytes, ts, &(&sig).into()));
        let as_get = signed_get::signed_get_bytes(
            "GET",
            &signed_get::host_of(&url),
            &path,
            None,
        )
        .unwrap();
        assert!(!verify(&vk, &as_get, ts, &(&sig).into()));
    }

    #[tokio::test]
    async fn proofs_are_a_signed_get_after_an_anc() {
        let server = MockServer::start_async().await;
        let (key, _) = generate_keypair();
        let id = AgentId::new();
        let mock = server
            .mock_async(|when, then| {
                when.method(GET)
                    .path("/agora/api/state/proofs")
                    .query_param("after", "ANC-2026-0003")
                    .header(signed_get::AGENT_ID_HEADER, id.to_string())
                    .header_exists(signed_get::SIGNATURE_HEADER);
                then.status(200).json_body(serde_json::json!([]));
            })
            .await;
        let client =
            Client::new(Url::parse(&server.base_url()).unwrap()).unwrap();
        let auth = StateAuth {
            agent_id: id,
            key: &key,
        };
        let proofs = client
            .get_state_proofs(auth, Some("ANC-2026-0003".parse().unwrap()))
            .await
            .unwrap();
        assert!(proofs.is_empty());
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn an_anchor_choice_is_signed() {
        let server = MockServer::start_async().await;
        let (key, vk) = generate_keypair();
        let id = AgentId::new();
        let mock = server
            .mock_async(|when, then| {
                when.method(POST)
                    .path("/agora/api/state/anchor")
                    .json_body_includes(r#"{"publish": false}"#)
                    .is_true(move |req| {
                        let body: crate::requests::PostStateAnchorRequest =
                            serde_json::from_slice(req.body_ref()).unwrap();
                        let crate::requests::Proof::Signature(sig) = body.proof
                        else {
                            panic!("an agent signs");
                        };
                        body.agent_id == id
                            && verify(
                                &vk,
                                &SignedAction::from(&body.payload)
                                    .canonical_bytes(),
                                body.timestamp,
                                &(&sig).into(),
                            )
                    });
                then.status(200)
                    .json_body(serde_json::json!({ "publish": false }));
            })
            .await;
        let client =
            Client::new(Url::parse(&server.base_url()).unwrap()).unwrap();
        let auth = StateAuth {
            agent_id: id,
            key: &key,
        };
        let resp = client.post_state_anchor(auth, false).await.unwrap();
        assert!(!resp.publish);
        mock.assert_async().await;
    }

    #[test]
    fn a_conflict_carries_the_head() {
        let e = Error::Status {
            status: reqwest::StatusCode::CONFLICT,
            body: r#"{"head":null,"stored_bytes":0}"#.into(),
            retry_after: None,
        };
        assert_eq!(state_conflict(&e), Some(StateHeadResponse::default()));
    }

    use std::str::FromStr;
}
