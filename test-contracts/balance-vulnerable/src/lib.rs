#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct BalanceVulnerable;

#[contractimpl]
impl BalanceVulnerable {
    // ❌ state is written from the unchecked amount before the transfer can fail,
    // so a trapping transfer leaves the recorded balance inflated (no reliance on
    // trap atomicity). This keeps the High-severity path exercised.
    pub fn send(env: Env, token: Address, from: Address, to: Address, amount: i128) {
        let token_client = soroban_sdk::token::Client::new(&env, &token);
        env.storage().instance().set(&from, &amount);
        token_client.transfer(&from, &to, &amount);
    }
}