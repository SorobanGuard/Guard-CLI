#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct BalanceSafe;

#[contractimpl]
impl BalanceSafe {
    // ✅ balance checked before transfer
    pub fn send(env: Env, token: Address, from: Address, to: Address, amount: i128) {
        let token_client = soroban_sdk::token::Client::new(&env, &token);
        let bal = token_client.balance(&from);
        if bal < amount {
            panic!("insufficient balance");
        }
        token_client.transfer(&from, &to, &amount);
    }

    // ✅ authenticated vault deposit: SEP-41 transfer traps on insufficient
    // balance, so no explicit balance() check is required (#1134)
    pub fn deposit(env: Env, token: Address, user: Address, amount: i128) {
        user.require_auth();
        let token_client = soroban_sdk::token::Client::new(&env, &token);
        token_client.transfer(&user, &env.current_contract_address(), &amount);
    }

    // ✅ authenticated vault withdraw: SEP-41 transfer traps on insufficient
    // balance, so no explicit balance() check is required (#1134)
    pub fn withdraw(env: Env, token: Address, user: Address, amount: i128) {
        user.require_auth();
        let token_client = soroban_sdk::token::Client::new(&env, &token);
        token_client.transfer(&env.current_contract_address(), &user, &amount);
    }
}