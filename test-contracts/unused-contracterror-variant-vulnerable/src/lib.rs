#![no_std]

use soroban_sdk::{contract, contracterror, contractimpl, Env};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotAuthorized = 1,
    InsufficientBalance = 2,
    NeverReturned = 3,
}

#[contract]
pub struct UnusedContractErrorVariantContract;

#[contractimpl]
impl UnusedContractErrorVariantContract {
    pub fn withdraw(env: Env, amount: i128) -> Result<i128, Error> {
        if amount <= 0 {
            return Err(Error::InsufficientBalance);
        }
        Ok(amount)
    }
}