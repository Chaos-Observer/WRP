//! Bounded semantic checkpoints for trusted replica installation.
//! Contains accepted opaque-envelope history. Never expose as a public projection.
use super::*;

pub const SNAPSHOT_PROFILE: &str = "wrp-social-history/1";
pub const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotError {
    Budget,
    Encoding,
    Profile,
    History,
}
impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Budget => f.write_str("social checkpoint exceeds budget"),
            Self::Encoding => f.write_str("invalid social checkpoint encoding"),
            Self::Profile => f.write_str("unsupported social checkpoint profile"),
            Self::History => f.write_str("invalid social checkpoint history"),
        }
    }
}
impl std::error::Error for SnapshotError {}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    profile: String,
    records: Vec<(Intent, Decision)>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundCheckpoint {
    profile: String,
    domain: [u8; 32],
    policy: [u8; 32],
    records: Vec<(Intent, Decision)>,
}
impl SocialState {
    pub fn encode_checkpoint(&self) -> Result<Vec<u8>, SnapshotError> {
        if self.operations.len() > MAX_OPERATIONS {
            return Err(SnapshotError::Budget);
        }
        let mut records: Vec<_> = self.operations.values().cloned().collect();
        records.sort_by_key(|(_, decision)| decision.revision);
        let bytes = serde_json::to_vec(&Checkpoint {
            profile: SNAPSHOT_PROFILE.into(),
            records,
        })
        .map_err(|_| SnapshotError::Encoding)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::Budget);
        }
        Ok(bytes)
    }
    /// Encode a checkpoint together with the domain and static authorization
    /// policy selected by the installation layer. These fields are context
    /// bindings, not signatures. The receiving layer must still authenticate
    /// the sender and persist the expected values before installing state.
    pub fn encode_checkpoint_bound(
        &self,
        domain: [u8; 32],
        policy: [u8; 32],
    ) -> Result<Vec<u8>, SnapshotError> {
        let unbound: Checkpoint = serde_json::from_slice(&self.encode_checkpoint()?)
            .map_err(|_| SnapshotError::Encoding)?;
        let bytes = serde_json::to_vec(&BoundCheckpoint {
            profile: unbound.profile,
            domain,
            policy,
            records: unbound.records,
        })
        .map_err(|_| SnapshotError::Encoding)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::Budget);
        }
        Ok(bytes)
    }

    /// Decode a context-bound checkpoint only when its domain and policy match
    /// the caller's already authenticated installation context.
    pub fn decode_checkpoint_bound(
        bytes: &[u8],
        domain: [u8; 32],
        policy: [u8; 32],
    ) -> Result<Self, SnapshotError> {
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::Budget);
        }
        let bound: BoundCheckpoint =
            serde_json::from_slice(bytes).map_err(|_| SnapshotError::Encoding)?;
        if bound.profile != SNAPSHOT_PROFILE || bound.domain != domain || bound.policy != policy {
            return Err(SnapshotError::Profile);
        }
        let unbound = serde_json::to_vec(&Checkpoint {
            profile: bound.profile,
            records: bound.records,
        })
        .map_err(|_| SnapshotError::Encoding)?;
        Self::decode_checkpoint(&unbound)
    }

    /// Replay all accepted intent/decision pairs. Internal maps, cached queue
    /// sizes, room admission generations and cursors are recomputed, never trusted.
    pub fn decode_checkpoint(bytes: &[u8]) -> Result<Self, SnapshotError> {
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::Budget);
        }
        let checkpoint: Checkpoint =
            serde_json::from_slice(bytes).map_err(|_| SnapshotError::Encoding)?;
        if checkpoint.profile != SNAPSHOT_PROFILE {
            return Err(SnapshotError::Profile);
        }
        if checkpoint.records.len() > MAX_OPERATIONS {
            return Err(SnapshotError::Budget);
        }
        let mut payload_bytes = 0usize;
        let mut message_count = 0usize;
        for (intent, _) in &checkpoint.records {
            if let Command::Direct { envelope, .. } | Command::Post { envelope, .. } =
                &intent.command
            {
                if envelope.is_empty() || envelope.len() > MAX_ENVELOPE_BYTES {
                    return Err(SnapshotError::History);
                }
                payload_bytes = payload_bytes
                    .checked_add(envelope.len())
                    .ok_or(SnapshotError::Budget)?;
                message_count += 1;
                if payload_bytes > MAX_QUEUE_BYTES || message_count > MAX_MESSAGES {
                    return Err(SnapshotError::Budget);
                }
            }
        }
        let mut restored = Self::default();
        for (intent, decision) in checkpoint.records {
            if decision.replayed
                || decision.revision
                    != restored
                        .revision
                        .checked_add(1)
                        .ok_or(SnapshotError::History)?
            {
                return Err(SnapshotError::History);
            }
            let computed = restored.apply(intent).map_err(|_| SnapshotError::History)?;
            if computed != decision {
                return Err(SnapshotError::History);
            }
        }
        Ok(restored)
    }
    /// Only meaningful for semantically validated states. Every previously
    /// accepted actor-scoped key, exact command and decision must be preserved.
    pub fn extends_history(&self, previous: &Self) -> bool {
        self.revision >= previous.revision
            && previous
                .operations
                .iter()
                .all(|(key, value)| self.operations.get(key) == Some(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    fn actor(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }
    fn key(n: u8) -> wrp_core::OperationId {
        wrp_core::OperationId([n; 16])
    }
    fn submit(state: &mut SocialState, actor_id: u8, operation: u8, command: Command) {
        assert!(
            !state
                .submit(actor(actor_id), key(operation), command)
                .unwrap()
                .replayed
        );
    }
    fn sample() -> SocialState {
        let mut s = SocialState::default();
        let room = RoomId([7; 16]);
        submit(&mut s, 2, 1, Command::Follow(actor(1)));
        submit(
            &mut s,
            1,
            1,
            Command::Direct {
                to: actor(2),
                envelope: vec![1, 2, 3],
            },
        );
        submit(&mut s, 1, 2, Command::CreateRoom(room));
        submit(
            &mut s,
            1,
            3,
            Command::Post {
                room,
                envelope: vec![4],
            },
        );
        submit(
            &mut s,
            1,
            4,
            Command::Invite {
                room,
                member: actor(2),
            },
        );
        submit(&mut s, 2, 2, Command::AcceptInvite(room));
        submit(
            &mut s,
            1,
            5,
            Command::Post {
                room,
                envelope: vec![5],
            },
        );
        s
    }
    fn encoded(value: Value) -> Vec<u8> {
        serde_json::to_vec(&value).unwrap()
    }
    #[test]
    fn semantic_checkpoint_roundtrip_preserves_original_keys_cursors_and_membership() {
        let s = sample();
        let bytes = s.encode_checkpoint().unwrap();
        let mut restored = SocialState::decode_checkpoint(&bytes).unwrap();
        assert_eq!(restored, s);
        assert_eq!(restored.encode_checkpoint().unwrap(), bytes);
        assert!(restored.extends_history(&s));
        assert!(s.extends_history(&restored));
        let room = RoomId([7; 16]);
        let page = restored
            .read_mailbox(actor(2), MailboxScope::Room(room), None, 10)
            .unwrap();
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].envelope, vec![5]);
        assert!(
            restored
                .submit(
                    actor(1),
                    key(1),
                    Command::Direct {
                        to: actor(2),
                        envelope: vec![1, 2, 3]
                    }
                )
                .unwrap()
                .replayed
        );
        assert_eq!(
            restored.submit(
                actor(1),
                key(1),
                Command::Direct {
                    to: actor(2),
                    envelope: vec![8]
                }
            ),
            Err(Error::Conflict)
        );
        submit(
            &mut restored,
            1,
            6,
            Command::RemoveMember {
                room,
                member: actor(2),
            },
        );
        assert_eq!(
            restored.read_mailbox(actor(2), MailboxScope::Room(room), Some(&page.cursor), 10),
            Err(Error::Forbidden)
        );
        let revoked =
            SocialState::decode_checkpoint(&restored.encode_checkpoint().unwrap()).unwrap();
        assert!(revoked.extends_history(&s));
        assert!(!s.extends_history(&revoked));
        assert_eq!(revoked.room_role(actor(2), room), Err(Error::Forbidden));
    }
    #[test]
    fn checkpoints_reject_gaps_reordering_forged_decisions_and_payload_changes() {
        let bytes = sample().encode_checkpoint().unwrap();
        let original: Value = serde_json::from_slice(&bytes).unwrap();
        let mut variants = Vec::new();
        let mut v = original.clone();
        v["records"].as_array_mut().unwrap().remove(0);
        variants.push(v);
        let mut v = original.clone();
        v["records"].as_array_mut().unwrap().swap(0, 1);
        variants.push(v);
        let mut v = original.clone();
        v["records"][1][1]["replayed"] = json!(true);
        variants.push(v);
        let mut v = original.clone();
        v["records"][1][1]["revision"] = json!(3);
        variants.push(v);
        let mut v = original.clone();
        v["records"][1][1]["message_cursor"] = json!(90);
        variants.push(v);
        let mut v = original.clone();
        v["records"][1][0]["actor"] = json!(vec![3; 32]);
        variants.push(v);
        let mut v = original.clone();
        v["records"][1][0]["expected_revision"] = json!(8);
        variants.push(v);
        let mut v = original.clone();
        v["records"][1][0]["command"]["Direct"]["envelope"] = json!([]);
        variants.push(v);
        let mut v = original.clone();
        let record = v["records"][0].clone();
        v["records"].as_array_mut().unwrap().push(record);
        variants.push(v);
        for v in variants {
            assert_eq!(
                SocialState::decode_checkpoint(&encoded(v)),
                Err(SnapshotError::History)
            );
        }
        let mut future = original.clone();
        future["profile"] = json!("future/2");
        assert_eq!(
            SocialState::decode_checkpoint(&encoded(future)),
            Err(SnapshotError::Profile)
        );
        let mut unknown = original;
        unknown["surprise"] = json!(true);
        assert_eq!(
            SocialState::decode_checkpoint(&encoded(unknown)),
            Err(SnapshotError::Encoding)
        );
        assert_eq!(
            SocialState::decode_checkpoint(b"{"),
            Err(SnapshotError::Encoding)
        );
        assert_eq!(
            SocialState::decode_checkpoint(&[]),
            Err(SnapshotError::Budget)
        );
        let mut trailing = bytes;
        trailing.extend_from_slice(b" false");
        assert_eq!(
            SocialState::decode_checkpoint(&trailing),
            Err(SnapshotError::Encoding)
        );
    }
    #[test]
    fn same_revision_alternate_valid_history_is_not_a_prefix() {
        let s = sample();
        let mut altered: Value = serde_json::from_slice(&s.encode_checkpoint().unwrap()).unwrap();
        altered["records"][1][0]["command"]["Direct"]["envelope"] = json!([8, 8, 8]);
        let alternative = SocialState::decode_checkpoint(&encoded(altered)).unwrap();
        assert_eq!(s.revision(), alternative.revision());
        assert!(!alternative.extends_history(&s));
        assert!(!s.extends_history(&alternative));
        let mut larger = alternative.clone();
        submit(&mut larger, 1, 6, Command::Unfollow(actor(2)));
        assert!(!larger.extends_history(&s));
    }
    #[test]
    fn budgets_are_checked_before_history_is_applied() {
        let record = (
            Intent {
                actor: actor(1),
                operation: key(1),
                expected_revision: 0,
                command: Command::Follow(actor(2)),
            },
            Decision {
                revision: 1,
                message_cursor: None,
                replayed: false,
            },
        );
        let bytes = serde_json::to_vec(&Checkpoint {
            profile: SNAPSHOT_PROFILE.into(),
            records: vec![record; MAX_OPERATIONS + 1],
        })
        .unwrap();
        assert_eq!(
            SocialState::decode_checkpoint(&bytes),
            Err(SnapshotError::Budget)
        );
        assert_eq!(
            SocialState::decode_checkpoint(&vec![b' '; MAX_SNAPSHOT_BYTES + 1]),
            Err(SnapshotError::Budget)
        );
        let mut source = sample();
        submit(
            &mut source,
            1,
            6,
            Command::Direct {
                to: actor(2),
                envelope: vec![255; MAX_ENVELOPE_BYTES],
            },
        );
        let restored =
            SocialState::decode_checkpoint(&source.encode_checkpoint().unwrap()).unwrap();
        assert_eq!(restored, source);
        let mut v: Value = serde_json::from_slice(&source.encode_checkpoint().unwrap()).unwrap();
        v["records"][7][0]["command"]["Direct"]["envelope"] =
            json!(vec![255; MAX_ENVELOPE_BYTES + 1]);
        assert_eq!(
            SocialState::decode_checkpoint(&encoded(v)),
            Err(SnapshotError::History)
        );
    }
    #[test]
    fn aggregate_payload_and_message_count_are_bounded_before_replay() {
        let make = |envelope: Vec<u8>, count: usize| {
            let record = (
                Intent {
                    actor: actor(1),
                    operation: key(1),
                    expected_revision: 0,
                    command: Command::Direct {
                        to: actor(2),
                        envelope,
                    },
                },
                Decision {
                    revision: 1,
                    message_cursor: Some(1),
                    replayed: false,
                },
            );
            serde_json::to_vec(&Checkpoint {
                profile: SNAPSHOT_PROFILE.into(),
                records: vec![record; count],
            })
            .unwrap()
        };
        let count = make(vec![1], MAX_MESSAGES + 1);
        assert_eq!(
            SocialState::decode_checkpoint(&count),
            Err(SnapshotError::Budget)
        );
        let bytes = make(
            vec![1; MAX_ENVELOPE_BYTES],
            MAX_QUEUE_BYTES / MAX_ENVELOPE_BYTES + 1,
        );
        assert!(bytes.len() < MAX_SNAPSHOT_BYTES);
        assert_eq!(
            SocialState::decode_checkpoint(&bytes),
            Err(SnapshotError::Budget)
        );
        let bad =
            SocialState::decode_checkpoint(br#"{"sensitive-test-payload":true}"#).unwrap_err();
        assert!(!bad.to_string().contains("sensitive-test-payload"));
    }
    #[test]
    fn bound_checkpoint_rejects_wrong_domain_or_policy_and_roundtrips() {
        let state = sample();
        let domain = [7; 32];
        let policy = [8; 32];
        let bytes = state.encode_checkpoint_bound(domain, policy).unwrap();
        assert_eq!(
            SocialState::decode_checkpoint_bound(&bytes, domain, policy).unwrap(),
            state
        );
        assert_eq!(
            SocialState::decode_checkpoint_bound(&bytes, [9; 32], policy),
            Err(SnapshotError::Profile)
        );
        assert_eq!(
            SocialState::decode_checkpoint_bound(&bytes, domain, [9; 32]),
            Err(SnapshotError::Profile)
        );
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["surprise"] = json!(true);
        assert_eq!(
            SocialState::decode_checkpoint_bound(&encoded(value), domain, policy),
            Err(SnapshotError::Encoding)
        );
    }

    #[test]
    fn departure_and_readmission_do_not_restore_a_previous_mailbox_cursor() {
        let mut state = sample();
        let room = RoomId([7; 16]);
        let before = state
            .read_mailbox(actor(2), MailboxScope::Room(room), None, 10)
            .unwrap();
        submit(&mut state, 2, 3, Command::LeaveRoom(room));
        submit(
            &mut state,
            1,
            6,
            Command::Invite {
                room,
                member: actor(2),
            },
        );
        submit(&mut state, 2, 4, Command::AcceptInvite(room));
        let restored = SocialState::decode_checkpoint(&state.encode_checkpoint().unwrap()).unwrap();
        assert_eq!(
            restored.read_mailbox(actor(2), MailboxScope::Room(room), Some(&before.cursor), 10),
            Err(Error::InvalidCursor)
        );
        let current = restored
            .read_mailbox(actor(2), MailboxScope::Room(room), None, 10)
            .unwrap();
        assert!(current.messages.is_empty());
        assert!(current.cursor.generation > before.cursor.generation);
        assert_eq!(
            current,
            state
                .read_mailbox(actor(2), MailboxScope::Room(room), None, 10)
                .unwrap()
        );
    }
}
