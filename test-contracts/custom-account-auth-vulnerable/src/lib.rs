#![no_std]
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    crypto::Hash,
    contract, contracterror, contractimpl, BytesN, Env, Vec,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotAuthorized = 1,
}

#[contract]
pub struct CustomAccountAuthVulnerable;

#[contractimpl]
impl CustomAccountInterface for CustomAccountAuthVulnerable {
    type Signature = BytesN<64>;
    type Error = Error;

    fn __check_auth(
        _env: Env,
        _signature_payload: Hash<32>,
        _signature: BytesN<64>,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        Ok(())
    }
}