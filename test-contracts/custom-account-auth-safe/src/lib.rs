#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    crypto::Hash,
    BytesN, Env,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    InvalidSignature = 1,
}

pub struct Account;

fn verify_signature(env: &Env, payload: &Hash<32>, signature: &BytesN<64>) -> Result<(), Error> {
    env.crypto()
        .ed25519_verify(signature, payload.as_ref(), &BytesN::from_array(env, &[0u8; 32]));
    Ok(())
}

impl CustomAccountInterface for Account {
    type Signature = BytesN<64>;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Self::Signature,
        _contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        verify_signature(&env, &signature_payload, &signature)
    }
}