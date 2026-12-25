//! Synthetic local governor sets and attestors. Random trial keys never
//! leave this process. A read-index snapshot is checked independently of
//! the signature, including after the simulated loss of the source leader.
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use wrp_core::{
    asset_instance::{AssetInstanceId, DomainId},
    transfer::Receipt,
    OperationId,
};
use wrp_node::Result;
use wrp_protocol::{
    interop::{Agreement, Domain, Enrollment, Pair, Side, Terms},
    membership::{Governors, Signature},
    transfer_proof::SignedTransferReceipt,
};
use wrp_replication::seam::{checkpoint, mapping, object, permission, remedy, Finality};
use wrp_world::seam::{Avatar, Map, Region, Zone};

fn key() -> Result<Ed25519KeyPair> {
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "trial_key_unavailable")?;
    Ed25519KeyPair::from_pkcs8(doc.as_ref()).map_err(|_| "trial_key_invalid".into())
}
fn public(k: &Ed25519KeyPair) -> [u8; 32] {
    k.public_key().as_ref().try_into().expect("Ed25519 key")
}

pub(super) struct Authority {
    governors: Governors,
    members: [Ed25519KeyPair; 3],
    attestor: Ed25519KeyPair,
    pub domain: Domain,
}
impl Authority {
    pub fn new(region: Region, rules: [u8; 32]) -> Result<Self> {
        let members = [key()?, key()?, key()?];
        let governors =
            Governors::new(&members.each_ref().map(public), 2).ok_or("invalid_governors")?;
        let attestor = key()?;
        let domain = Domain {
            id: region.domain,
            epoch: 1,
            configuration: region.configuration,
            governance: governors.commitment(),
            rules,
            attestor: public(&attestor),
        };
        Ok(Self {
            governors,
            members,
            attestor,
            domain,
        })
    }
    fn sign(&self, t: &Terms, side: Side) -> Result<Vec<Signature>> {
        let data = t.signing_bytes(side).map_err(|_| "invalid_terms")?;
        Ok(self.members[..2]
            .iter()
            .map(|k| Signature {
                key: public(k),
                proof: k
                    .sign(&data)
                    .as_ref()
                    .try_into()
                    .expect("Ed25519 signature"),
            })
            .collect())
    }
    pub fn review(
        &self,
        east: &Self,
        layout: Map,
        avatar: Avatar,
        transfer: OperationId,
    ) -> Result<Agreement> {
        let domains = Pair {
            source: self.domain,
            target: east.domain,
        };
        let terms = Terms {
            domains,
            transfer,
            asset: AssetInstanceId(avatar.actor.0),
            generation: avatar.generation,
            beneficiary: avatar.actor,
            object: object(avatar),
            mapping: mapping(layout),
            permissions: permission(),
            remedy: remedy(),
            not_before: 1,
            expires: 100,
        };
        let enrolled = Enrollment {
            local_view: domains,
            source: &self.governors,
            target: &east.governors,
        };
        Agreement::review(
            &enrolled,
            terms,
            &self.sign(&terms, Side::Source)?,
            &east.sign(&terms, Side::Target)?,
        )
        .map_err(|_| "review_refused".into())
    }
    pub fn attest(&self, receipt: Receipt, state: &Zone) -> Result<SignedTransferReceipt> {
        if self.domain.id != receipt.domain
            || state.transfers().get(receipt.contract.transfer) != Some(&receipt)
        {
            return Err("unconfirmed_receipt".into());
        }
        let mut proof = SignedTransferReceipt {
            receipt,
            signer_domain: self.domain.id,
            checkpoint: checkpoint(state)?,
            public_key: public(&self.attestor),
            signature: Vec::new(),
        };
        proof.signature = self.attestor.sign(&proof.signed_bytes()?).as_ref().to_vec();
        Ok(proof)
    }
}

pub(super) struct ReadIndex<'a>(pub Option<&'a Zone>);
impl Finality for ReadIndex<'_> {
    fn confirmed(
        &self,
        domain: DomainId,
        configuration: [u8; 32],
        digest: [u8; 32],
    ) -> Option<&Zone> {
        let state = self.0?;
        let (map, side) = state.layout()?;
        let region = map.region(side);
        (region.domain == domain
            && region.configuration == configuration
            && checkpoint(state).ok() == Some(digest))
        .then_some(state)
    }
}
