use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub channel: Channel,
    pub epoch: u32,
    pub reader: Member,
    pub position: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub messages: Vec<Ciphertext>,
    pub cursor: Cursor,
}

impl State {
    /// The host must finish its current quorum barrier before serving this view.
    pub fn epoch_for(&self, peer: NodeId, now: u64) -> Result<&EpochChange> {
        self.current(peer, now)?;
        let index = self.latest_epoch_index.ok_or(Rejection::Epoch)?;
        let Entry::Commit { change, .. } = &self.log[index] else {
            return Err(Rejection::Invalid);
        };
        let Action::Install { change, .. } = &change.action else {
            return Err(Rejection::Invalid);
        };
        Ok(change)
    }

    /// Return the next contiguous transition. A device rejoining after removal
    /// must use its new welcome. Missing intervening epochs are not skipped.
    pub fn transition_after(&self, peer: NodeId, now: u64, after: u32) -> Result<&EpochChange> {
        let (active, grant) = self.current(peer, now)?;
        if after >= active.epoch() {
            return Err(Rejection::Epoch);
        }
        let who = Member {
            device: grant.device(),
            enrollment: grant.enrollment(),
        };
        let mut next = None;
        for item in &self.log {
            if let Entry::Commit { change, .. } = item {
                if let Action::Install {
                    members,
                    change: epoch,
                } = &change.action
                {
                    if epoch.epoch > after {
                        if !members.contains(&who) {
                            return Err(Rejection::Forbidden);
                        }
                        if next.is_none() {
                            next = Some(epoch.as_ref());
                        }
                    }
                }
            }
        }
        next.ok_or(Rejection::Epoch)
    }

    pub fn read(
        &self,
        peer: NodeId,
        now: u64,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<Page> {
        let (roster, grant) = self.current(peer, now)?;
        let reader = Member {
            device: grant.device(),
            enrollment: grant.enrollment(),
        };
        if !(1..=4).contains(&limit) {
            return Err(Rejection::Invalid);
        }
        let mut position = 0;
        if let Some(c) = cursor {
            if c.reader != reader
                || c.channel != roster.channel()
                || c.epoch != roster.epoch()
                || c.position as usize > self.messages.len()
            {
                return Err(Rejection::Invalid);
            }
            position = c.position as usize;
        }
        let mut messages = Vec::new();
        // A sender may have another enrolled device on the same account.
        // Only skip the physical sending device's own packet.
        for &index in &self.messages[position..] {
            let Entry::Commit { change, .. } = &self.log[index] else {
                return Err(Rejection::Invalid);
            };
            let Action::Send(packet) = &change.action else {
                return Err(Rejection::Invalid);
            };
            position += 1;
            if packet.sender != reader.device {
                messages.push(packet.as_ref().clone());
                if messages.len() == limit {
                    break;
                }
            }
        }
        Ok(Page {
            messages,
            cursor: Cursor {
                channel: roster.channel(),
                epoch: roster.epoch(),
                reader,
                position: position as u32,
            },
        })
    }
}
