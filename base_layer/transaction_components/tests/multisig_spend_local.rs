// Copyright 2026 The Tari Project
// SPDX-License-Identifier: BSD-3-Clause

use tari_common_types::types::CompressedPublicKey;
use tari_common_types::types::{FixedHash, UncompressedPublicKey, UncompressedSignature};
use tari_crypto::keys::PublicKey;
use tari_script::{
    CheckSigSchnorrSignature, CompressedCheckSigSchnorrSignature, ExecutionStack, Opcode, StackItem, TariScript,
};
use tari_transaction_components::{
    aggregated_body::AggregateBody,
    key_manager::KeyManager,
    test_helpers,
    transaction_components::{
        SpentOutput,
        multisig_spend::{LOCAL_GATE, validate_local_witness},
    },
};
use tari_transaction_components::{
    crypto_factories::CryptoFactories,
    key_manager::TransactionKeyManagerInterface,
    test_helpers::{TestParams, UtxoTestParams, create_consensus_manager, create_transaction_with},
    transaction_components::{Transaction, WalletOutput},
    validation::transaction::TransactionInternalConsistencyValidator,
};

#[test]
fn signed_payment_controls_and_redirected_witness() {
    signed_payment_fixture(|_, vault| vault, |_, _, _, _| {});
}

pub fn signed_payment_fixture(
    fund: impl FnOnce(&KeyManager, WalletOutput) -> WalletOutput,
    run: impl FnOnce(&KeyManager, Transaction, Transaction, Transaction),
) {
    let mut rng = rand::rng();
    let members: Vec<_> = (0..3).map(|_| CompressedPublicKey::random_keypair(&mut rng)).collect();
    let script = TariScript::new(vec![
        Opcode::Drop,
        Opcode::Drop,
        Opcode::CheckMultiSigVerifyAggregatePubKey(
            2,
            3,
            members.iter().map(|p| p.1.clone()).collect(),
            Box::new(LOCAL_GATE),
        ),
    ])
    .unwrap();
    let sign = |msg: [u8; 32]| {
        members[..2]
            .iter()
            .map(|(key, _)| {
                StackItem::Signature(CompressedCheckSigSchnorrSignature::new_from_schnorr(
                    CheckSigSchnorrSignature::sign(key, msg, &mut rand::rng()).unwrap(),
                ))
            })
            .collect::<Vec<_>>()
    };
    let km = KeyManager::new_random().unwrap();
    let mut vault = TestParams::new(&km).create_input(
        UtxoTestParams {
            value: 100_000.into(),
            script,
            ..Default::default()
        },
        &km,
    );
    vault = fund(&km, vault);
    vault.set_script_key_id(
        km.create_encrypted_key(members[0].0.clone() + members[1].0.clone(), None)
            .unwrap(),
    );
    let set_witness = |vault: &mut tari_transaction_components::transaction_components::WalletOutput, msg| {
        let mut items = sign(LOCAL_GATE);
        items.extend(sign(msg));
        vault.set_input_data(ExecutionStack::new(items));
    };
    set_witness(&mut vault, LOCAL_GATE);
    let draft = || {
        let p = TestParams::new(&km);
        let output = p.create_input(
            UtxoTestParams {
                value: 50_000.into(),
                ..Default::default()
            },
            &km,
        );
        create_transaction_with(
            0,
            5.into(),
            vec![vault.clone()],
            vec![(output, p.sender_offset_key_id)],
            &km,
        )
        .0
    };
    let a = draft();
    let b = draft();
    let message = |tx: &Transaction| {
        approval_message(
            tari_common::configuration::Network::LocalNet.as_byte(),
            &tx.body.inputs()[0].output_hash(),
            tx.body.inputs(),
            tx.body.outputs(),
            &tx.body.kernels()[0],
        )
        .unwrap()
    };
    let finalize = |tx: &Transaction, msg, count| {
        let mut input = vault.clone();
        let mut items = sign(LOCAL_GATE);
        items.extend(sign(msg).into_iter().take(count));
        input.set_input_data(ExecutionStack::new(items));
        Transaction::new(
            vec![input.to_transaction_input(&km).unwrap()],
            tx.body.outputs().clone(),
            tx.body.kernels().clone(),
            tx.offset.clone(),
            tx.script_offset.clone(),
        )
    };
    let validator =
        TransactionInternalConsistencyValidator::new(false, create_consensus_manager(), CryptoFactories::default());
    let check = |tx: &Transaction| validator.validate(tx, None, None, u64::MAX);
    let valid_a = finalize(&a, message(&a), 2);
    let valid_b = finalize(&b, message(&b), 2);
    let redirected = finalize(&b, message(&a), 2);
    check(&valid_a).unwrap();
    check(&valid_b).unwrap();
    assert!(
        check(&redirected)
            .unwrap_err()
            .to_string()
            .contains("invalid local multisig spend witness")
    );
    for count in [0, 1] {
        assert!(
            check(&finalize(&a, message(&a), count))
                .unwrap_err()
                .to_string()
                .contains("invalid local multisig spend witness")
        );
    }
    run(&km, valid_a, valid_b, redirected);
}

#[test]
fn local_body_witness_rejects_a_different_recipient_output() {
    let mut rng = rand::rng();
    let members: Vec<_> = (0..3).map(|_| CompressedPublicKey::random_keypair(&mut rng)).collect();
    let script = TariScript::new(vec![
        Opcode::Drop,
        Opcode::Drop,
        Opcode::CheckMultiSigVerifyAggregatePubKey(
            2,
            3,
            members.iter().map(|(_, pk)| pk.clone()).collect(),
            Box::new(LOCAL_GATE),
        ),
    ])
    .unwrap();
    let km = KeyManager::new_random().unwrap();
    let output = |script: &TariScript| {
        test_helpers::create_utxo(
            100.into(),
            &km,
            &Default::default(),
            script,
            &Default::default(),
            0.into(),
        )
        .0
    };
    let mut input = TransactionInput::new_current_version(
        SpentOutput::create_from_output(output(&script)),
        Default::default(),
        Default::default(),
    );
    let recipient =
        |i: usize| output(&TariScript::new(vec![Opcode::PushPubKey(Box::new(members[i].1.clone()))]).unwrap());
    let approved = recipient(0);
    let redirected = recipient(1);
    approved.verify_metadata_signature().unwrap();
    redirected.verify_metadata_signature().unwrap();
    let kernel = test_helpers::create_test_kernel(1.into(), 0, Default::default());
    let message = approval_message(
        tari_common::configuration::Network::LocalNet.as_byte(),
        &input.output_hash(),
        std::slice::from_ref(&input),
        std::slice::from_ref(&approved),
        &kernel,
    )
    .unwrap();
    let mut items = Vec::new();
    for msg in [LOCAL_GATE, message] {
        for (key, _) in &members[..2] {
            items.push(StackItem::Signature(
                CompressedCheckSigSchnorrSignature::new_from_schnorr(
                    CheckSigSchnorrSignature::sign(key, msg, &mut rng).unwrap(),
                ),
            ));
        }
    }
    input.input_data = ExecutionStack::new(items);
    script.execute(&input.input_data).unwrap();
    let body = |out| AggregateBody::new_unsorted(vec![input.clone()], vec![out], vec![kernel.clone()]);
    validate_local_witness(&body(approved)).unwrap();
    assert!(
        matches!(validate_local_witness(&body(redirected)), Err(tari_transaction_components::validation::AggregatedBodyValidationError::ConsensusError(msg)) if msg == "invalid local multisig spend witness")
    );
}
use tari_transaction_components::{
    MicroMinotari,
    transaction_components::{
        TransactionInput, TransactionKernel, TransactionOutput,
        multisig_spend::{approval_message, quorum_approved},
    },
};

#[test]
fn detached_approvals_cover_the_resolved_body() {
    let mut rng = rand::rng();
    let members: Vec<_> = (0..3)
        .map(|_| UncompressedPublicKey::random_keypair(&mut rng))
        .collect();
    let keys: Vec<_> = members.iter().map(|(_, pk)| pk.clone()).collect();
    let inputs = [TransactionInput::default()];
    let policy = FixedHash::new([3; 32]);
    let mut outputs = [TransactionOutput::default(), TransactionOutput::default()];
    outputs[0].minimum_value_promise = MicroMinotari(10);
    outputs[1].minimum_value_promise = MicroMinotari(20);
    let kernel = TransactionKernel::default();
    let message = |outputs: &[TransactionOutput], kernel: &TransactionKernel| {
        approval_message(1, &policy, &inputs, outputs, kernel).unwrap()
    };
    let approved = message(&outputs, &kernel);
    for pair in [[0u8, 1], [0, 2], [1, 2]] {
        let signatures = pair.map(|i| {
            (
                i,
                UncompressedSignature::sign(&members[usize::from(i)].0, approved, &mut rng).unwrap(),
            )
        });
        assert!(quorum_approved(&approved, &keys, 2, &signatures));
        assert!(!quorum_approved(&approved, &keys, 2, &signatures[..1]));
        let mut changed = outputs.clone();
        changed[1].minimum_value_promise = MicroMinotari(21);
        assert!(!quorum_approved(&message(&changed, &kernel), &keys, 2, &signatures));
        let changed_fee = TransactionKernel {
            fee: MicroMinotari(1 + kernel.fee.0),
            ..kernel.clone()
        };
        assert!(!quorum_approved(
            &message(&outputs, &changed_fee),
            &keys,
            2,
            &signatures
        ));
    }
}
