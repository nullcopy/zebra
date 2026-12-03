use secp256k1::{ecdsa, Message, PublicKey, SecretKey};
use zcash_primitives::transaction::TxVersion::{self, V6, V7};
use zcash_script::{
    interpreter::{CallbackTransactionSignatureChecker, Error as InterpreterError},
    script::{self, ComponentType},
    signature,
};

use super::p2sh_lock_script;

const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_2: u8 = 0x52;
const OP_3: u8 = 0x53;
const OP_IF: u8 = 0x63;
const OP_ENDIF: u8 = 0x68;
const OP_DROP: u8 = 0x75;
const OP_NOT: u8 = 0x91;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;
const DIGEST: [u8; 32] = [0x42; 32];

fn push(bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() <= 75, "test values fit in a direct push");
    let len = u8::try_from(bytes.len()).expect("direct push size fits in u8");
    [&[len], bytes].concat()
}

/// Returns a signature and key that pass the checker independently of the hash-type byte.
fn signature_and_key(hash_type: u8) -> (Vec<u8>, Vec<u8>) {
    let key = SecretKey::from_secret_bytes([0xcd; 32]).expect("valid secret key");
    let public_key = PublicKey::from_secret_key(&key).serialize();
    let mut signature = ecdsa::sign(Message::from_digest(DIGEST), &key)
        .serialize_der()
        .to_vec();
    signature.push(hash_type);
    (push(&signature), push(&public_key))
}

fn eval(
    version: TxVersion,
    unlock: &[u8],
    lock: &[u8],
) -> Result<bool, (ComponentType, script::Error)> {
    let checker = CallbackTransactionSignatureChecker {
        sighash: &|_, _| Some(DIGEST),
        lock_time: 2,
        is_final: false,
    };
    script::Raw::from_raw_parts(unlock.to_vec(), lock.to_vec())
        .eval(crate::script_flags(version), &checker)
}

fn assert_not_all(
    result: Result<bool, (ComponentType, script::Error)>,
    expected_component: ComponentType,
) {
    let (component, error) = result.expect_err("non-ALL signatures must fail the script itself");
    assert_eq!(component, expected_component);
    assert!(
        matches!(
            error,
            script::Error::Interpreter(_, InterpreterError::SigHashNotAll)
        ),
        "unexpected script error: {error:?}"
    );
}

#[test]
fn checksig_rejects_non_all_even_when_a_false_result_would_pass() {
    let lock = [OP_0, OP_CHECKSIG, OP_NOT];
    for hash_type in [0x00, 0x02, 0x03, 0x04, 0x80, 0x81, 0x82, 0x83, 0xff] {
        // A valid DER signature against the empty public key fails only its signature check.
        let (signature, _) = signature_and_key(hash_type);
        assert_eq!(eval(V6, &signature, &lock), Ok(true));
        assert_not_all(eval(V7, &signature, &lock), ComponentType::PubKey);
    }

    assert_eq!(eval(V7, &[OP_0], &lock), Ok(true));
}

#[test]
fn checksig_enforces_all_before_der_validation() {
    let lock = [OP_0, OP_CHECKSIG, OP_NOT];
    assert_not_all(eval(V7, &push(&[0x81]), &lock), ComponentType::PubKey);
    assert!(matches!(
        eval(V7, &push(&[0x01]), &lock),
        Err((
            ComponentType::PubKey,
            script::Error::Interpreter(
                _,
                InterpreterError::SignatureEncoding(signature::Error::SigDER(_))
            )
        ))
    ));
}

#[test]
fn multisig_checks_candidates_skipped_after_an_early_failure() {
    let lock = [OP_2, OP_0, OP_0, OP_2, OP_CHECKMULTISIG, OP_NOT];
    // The top signature is empty and fails against the first key. There are then fewer keys
    // than signatures, so the other candidate is never passed to the signature checker.
    let unlock = |candidate: &[u8]| [&[OP_0][..], candidate, &[OP_0]].concat();
    let (well_formed, _) = signature_and_key(0x81);
    let malformed = push(&[0x81]);
    for candidate in [well_formed, malformed] {
        let non_all = unlock(&candidate);
        assert_eq!(eval(V6, &non_all, &lock), Ok(true));
        assert_not_all(eval(V7, &non_all, &lock), ComponentType::PubKey);
    }
    assert_eq!(eval(V7, &unlock(&push(&[0x01])), &lock), Ok(true));
    assert_eq!(eval(V7, &unlock(&[OP_0]), &lock), Ok(true));
}

#[test]
fn verify_forms_enforce_all_without_rejecting_valid_all_signatures() {
    for hash_type in [0x01, 0x81] {
        let (signature, key) = signature_and_key(hash_type);
        let checksig_lock = [key.as_slice(), &[OP_CHECKSIGVERIFY, OP_1]].concat();
        let multisig_lock = [
            &[OP_1][..],
            key.as_slice(),
            &[OP_1, OP_CHECKMULTISIGVERIFY, OP_1],
        ]
        .concat();
        // CHECKMULTISIG's dummy is not a signature; do not impose NullDummy.
        let multisig_unlock = [push(&[0xff]), signature.clone()].concat();
        for (unlock, lock) in [(signature, checksig_lock), (multisig_unlock, multisig_lock)] {
            assert_eq!(eval(V6, &unlock, &lock), Ok(true));
            let result = eval(V7, &unlock, &lock);
            if hash_type == 0x01 {
                assert_eq!(result, Ok(true));
            } else {
                assert_not_all(result, ComponentType::PubKey);
            }
        }
    }
}

#[test]
fn p2sh_redeem_scripts_enforce_all() {
    let redeem = [OP_0, OP_CHECKSIG, OP_NOT];
    let lock = p2sh_lock_script(&redeem);
    let unlock = |signature: &[u8]| [signature, &push(&redeem)].concat();
    let (signature, _) = signature_and_key(0x81);
    let non_all = unlock(&signature);
    assert_eq!(eval(V6, &non_all, &lock), Ok(true));
    assert_not_all(eval(V7, &non_all, &lock), ComponentType::Redeem);
    assert_eq!(eval(V7, &unlock(&[OP_0]), &lock), Ok(true));
}

#[test]
fn non_signature_data_and_unexecuted_signature_opcodes_are_unrestricted() {
    let non_all = push(&[0x81]);
    let lock = [OP_0, OP_IF, OP_0, OP_CHECKSIG, OP_ENDIF, OP_DROP, OP_1];
    assert_eq!(eval(V7, &non_all, &lock), Ok(true));
}

#[test]
fn executable_unlock_scripts_enforce_all_on_stack_generated_signatures() {
    let unlock = [OP_2, OP_0, OP_CHECKSIG, OP_NOT];
    assert_not_all(eval(V7, &unlock, &[OP_1]), ComponentType::Sig);
}

#[test]
fn checklocktimeverify_is_still_enforced() {
    let lock = |height| [height, OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_1];
    assert_eq!(eval(V7, &[], &lock(OP_2)), Ok(true));
    assert!(matches!(
        eval(V7, &[], &lock(OP_3)),
        Err((
            ComponentType::PubKey,
            script::Error::Interpreter(_, InterpreterError::UnsatisfiedLockTime)
        ))
    ));
}
