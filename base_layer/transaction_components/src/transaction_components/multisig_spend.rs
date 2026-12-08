// Copyright 2018 The Tari Project
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
// disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
// following disclaimer in the documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
// products derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
// INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
// USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE
//
// Portions of this file were originally copyrighted (c) 2018 The Grin Developers, issued under the Apache License,
// Version 2.0, available at http://www.apache.org/licenses/LICENSE-2.0.

use blake2::Blake2b;
use digest::consts::U32;
use tari_common_types::types::{FixedHash, UncompressedPublicKey, UncompressedSignature};
use tari_hashing::TransactionHashDomain;

use super::{MAX_TRANSACTION_INPUTS, MAX_TRANSACTION_OUTPUTS, TransactionInput, TransactionKernel, TransactionOutput};
use crate::consensus::DomainSeparatedConsensusHasher;

/// LocalNet prototype: the last two input stack entries are detached CheckSig approvals.
pub const LOCAL_GATE: [u8; 32] = *b"Tari local spend witness v1.....";

pub fn validate_local_witness(
    body: &crate::aggregated_body::AggregateBody,
) -> Result<(), crate::validation::AggregatedBodyValidationError> {
    use crate::validation::AggregatedBodyValidationError as Error;
    use tari_script::{ExecutionStack, Opcode, TariScript};
    let invalid = || Error::ConsensusError("invalid local multisig spend witness".into());
    for input in body.inputs() {
        let script = input.script()?;
        let [
            Opcode::Drop,
            Opcode::Drop,
            Opcode::CheckMultiSigVerifyAggregatePubKey(2, 3, keys, tag),
        ] = script.as_slice()
        else {
            continue;
        };
        if **tag != LOCAL_GATE {
            continue;
        }
        if body.inputs().len() != 1
            || input.input_data.size() != 4
            || keys.len() != 3
            || keys.iter().enumerate().any(|(i, k)| {
                keys[..i].contains(k)
                    || k.to_public_key()
                        .map_or(true, |p| p == UncompressedPublicKey::default())
            })
        {
            return Err(invalid());
        }
        let mut kernels = body.kernels().iter().filter(|k| !k.is_coinbase());
        let kernel = kernels.next().ok_or_else(invalid)?;
        if kernels.next().is_some() {
            return Err(invalid());
        }
        let outputs: Vec<_> = body
            .outputs()
            .iter()
            .filter(|o| !o.is_coinbase())
            .map(TransactionOutput::hash)
            .collect();
        if outputs.is_empty() || outputs.len() > MAX_TRANSACTION_OUTPUTS {
            return Err(invalid());
        }
        let id = input.output_hash();
        let message = digest(
            tari_common::configuration::Network::LocalNet.as_byte(),
            &id,
            vec![id.clone()],
            outputs,
            &kernel.hash(),
        )
        .ok_or_else(invalid)?;
        let witness = input.input_data.clone().pop_num_items(2).map_err(|_| invalid())?;
        TariScript::new(vec![Opcode::CheckMultiSigVerifyAggregatePubKey(
            2,
            3,
            keys.clone(),
            Box::new(message),
        )])
        .and_then(|s| s.execute(&ExecutionStack::new(witness)))
        .map_err(|_| invalid())?;
    }
    Ok(())
}

/// Derive the approval message from resolved group elements, never a coordinator's claimed digest.
pub fn approval_message(
    network: u8,
    policy: &FixedHash,
    inputs: &[TransactionInput],
    outputs: &[TransactionOutput],
    kernel: &TransactionKernel,
) -> Option<[u8; 32]> {
    if !(1..=MAX_TRANSACTION_INPUTS).contains(&inputs.len()) || !(1..=MAX_TRANSACTION_OUTPUTS).contains(&outputs.len())
    {
        return None;
    }
    let inputs = inputs.iter().map(TransactionInput::output_hash).collect();
    let outputs = outputs.iter().map(TransactionOutput::hash).collect();
    digest(network, policy, inputs, outputs, &kernel.hash())
}

fn digest(
    network: u8,
    policy: &FixedHash,
    mut inputs: Vec<FixedHash>,
    mut outputs: Vec<FixedHash>,
    kernel: &FixedHash,
) -> Option<[u8; 32]> {
    for ids in [&mut inputs, &mut outputs] {
        ids.sort_unstable();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return None;
        }
    }
    Some(
        DomainSeparatedConsensusHasher::<TransactionHashDomain, Blake2b<U32>>::new("multisig_spend_v1")
            .chain(&network)
            .chain(policy)
            .chain(&inputs)
            .chain(&outputs)
            .chain(kernel)
            .finalize()
            .into(),
    )
}

/// Keys and threshold must come from the spent output's policy, not the witness.
pub fn quorum_approved(
    message: &[u8; 32],
    keys: &[UncompressedPublicKey],
    threshold: usize,
    approvals: &[(u8, UncompressedSignature)],
) -> bool {
    if keys.len() > 255
        || threshold == 0
        || approvals.len() != threshold
        || threshold > keys.len()
        || approvals.windows(2).any(|p| p[0].0 >= p[1].0)
        || keys
            .iter()
            .enumerate()
            .any(|(i, k)| *k == UncompressedPublicKey::default() || keys[..i].contains(k))
    {
        return false;
    }
    approvals
        .iter()
        .all(|(i, sig)| keys.get(usize::from(*i)).is_some_and(|key| sig.verify(key, message)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tari_crypto::keys::PublicKey;

    #[test]
    fn approvals_require_distinct_authorized_members_and_the_same_message() {
        let mut rng = rand::rng();
        let pairs: Vec<_> = (0..3)
            .map(|_| UncompressedPublicKey::random_keypair(&mut rng))
            .collect();
        let keys: Vec<_> = pairs.iter().map(|(_, pk)| pk.clone()).collect();
        let approvals: Vec<_> = [0u8, 2]
            .into_iter()
            .map(|i| {
                (
                    i,
                    UncompressedSignature::sign(&pairs[usize::from(i)].0, [1; 32], &mut rng).unwrap(),
                )
            })
            .collect();
        assert!(quorum_approved(&[1; 32], &keys, 2, &approvals));
        assert!(!quorum_approved(&[2; 32], &keys, 2, &approvals));
        assert!(!quorum_approved(&[1; 32], &keys, 2, &approvals[..1]));
        assert!(!quorum_approved(
            &[1; 32],
            &keys,
            2,
            &[approvals[0].clone(), approvals[0].clone()]
        ));
    }
    #[test]
    fn binds_outputs_and_kernel_but_not_group_order() {
        let h = |i| FixedHash::new([i; 32]);
        let msg = |outputs, kernel| digest(1, &h(0), vec![h(1)], outputs, &h(kernel));
        let original = msg(vec![h(2), h(3)], 4).unwrap();
        assert_eq!(Some(original), msg(vec![h(3), h(2)], 4));
        assert_ne!(Some(original), msg(vec![h(2), h(5)], 4));
        assert_ne!(Some(original), msg(vec![h(2), h(3)], 5));
        assert!(msg(vec![h(2), h(2)], 4).is_none());
    }
}
