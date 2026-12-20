#![no_std]
use soroban_sdk::{contract, contractimpl, token, Address, Env};

#[contract]
pub struct NoWithdrawPath;

#[contractimpl]
impl NoWithdrawPath {
    /// Accepts tokens into the contract address, but the contract has no
    /// function that can ever send them back out.
    pub fn deposit(env: Env, from: Address, token: Address, amount: i128) {
        from.require_auth();
        let client = token::Client::new(&env, &token);
        client.transfer(&from, &env.current_contract_address(), &amount);
    }
}