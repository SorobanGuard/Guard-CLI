#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, Env, Symbol};

#[contract]
pub struct UninitializedStorageReadVulnerable;

const BALANCE_KEY: Symbol = symbol_short!("balance");
const ADMIN_KEY: Symbol = symbol_short!("admin");

#[contractimpl]
impl UninitializedStorageReadVulnerable {
    /// ✅ Trapping read — panics if the key was never initialized.
    /// Fail-safe: the transaction aborts and no state changes.
    /// Reported as Low (merged into `panic-in-contract` guidance).
    pub fn get_balance(env: Env) -> u128 {
        env.storage().persistent().get(&BALANCE_KEY).unwrap()
    }

    /// ✅ Trapping read — panics if the key was never initialized.
    /// Reported as Low (merged into `panic-in-contract` guidance).
    pub fn get_balance_expect(env: Env) -> u128 {
        env.storage().instance().get(&BALANCE_KEY).expect("balance not found")
    }

    /// ❌ Silent default feeding arithmetic — proceeds with a made-up balance.
    /// Reported as High.
    pub fn deposit(env: Env, amount: u128) -> u128 {
        let balance: u128 = env.storage().persistent().get(&BALANCE_KEY).unwrap_or(0);
        let new_balance = balance + amount;
        env.storage().persistent().set(&BALANCE_KEY, &new_balance);
        new_balance
    }

    /// ❌ Silent default feeding an authorization check — missing admin
    /// silently becomes the default address instead of aborting.
    /// Reported as High.
    pub fn is_admin(env: Env, caller: soroban_sdk::Address) -> bool {
        let admin: soroban_sdk::Address = env
            .storage()
            .instance()
            .get(&ADMIN_KEY)
            .unwrap_or_else(|| soroban_sdk::Address::from_str(&env, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"));
        caller == admin
    }

    /// ❌ Silent default feeding a token transfer — a missing balance is
    /// treated as zero and the transfer proceeds with a fabricated value.
    /// Reported as High.
    pub fn withdraw(env: Env, amount: u128) -> u128 {
        let balance: u128 = env.storage().persistent().get(&BALANCE_KEY).unwrap_or_default();
        let remaining = balance.saturating_sub(amount);
        env.storage().persistent().set(&BALANCE_KEY, &remaining);
        remaining
    }
}