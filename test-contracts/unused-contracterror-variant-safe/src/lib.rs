#![no_std]

use soroban_sdk::{contract, contracterror, contractimpl, symbol_short, Env, Symbol};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotAuthorized = 1,
    InsufficientBalance = 2,
    InvalidAmount = 3,
    AlreadyInitialized = 4,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
#[allow(dead_code)]
pub enum LegacyError {
    UnusedOne = 1,
    UnusedTwo = 2,
}

#[contract]
pub struct SafeContract;

#[contractimpl]
impl SafeContract {
    pub fn init(env: Env) -> Result<(), Error> {
        if env.storage().instance().has(&symbol_short!("init")) {
            return Err(Error::AlreadyInitialized);
        }
        env.storage().instance().set(&symbol_short!("init"), &true);
        Ok(())
    }

    pub fn withdraw(env: Env, amount: i128) -> Result<i128, Error> {
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let balance: i128 = env
            .storage()
            .instance()
            .get(&symbol_short!("bal"))
            .unwrap_or(0);
        if balance < amount {
            return Err(Error::InsufficientBalance);
        }
        let new_balance = balance - amount;
        env.storage()
            .instance()
            .set(&symbol_short!("bal"), &new_balance);
        Ok(new_balance)
    }

    pub fn admin_only(env: Env, caller: Symbol) -> Result<(), Error> {
        if caller != symbol_short!("admin") {
            soroban_sdk::panic_with_error!(&env, Error::NotAuthorized);
        }
        Ok(())
    }

    pub fn checked_balance(env: Env) -> Result<i128, Error> {
        let balance: i128 = env
            .storage()
            .instance()
            .get(&symbol_short!("bal"))
            .unwrap_or(0);
        if balance < 0 {
            return Err(Error::InsufficientBalance);
        }
        Ok(balance)
    }
}