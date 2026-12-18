#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, token, Address, Env};

#[contracttype]
pub enum Key {
    Token,
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn sweep(env: Env, to: Address) {
        let t: Address = env.storage().instance().get(&Key::Token).unwrap();
        let c = token::Client::new(&env, &t);
        let bal = c.balance(&env.current_contract_address());
        c.transfer(&env.current_contract_address(), &to, &bal);
    }

    pub fn withdraw(env: Env, to: Address, amount: i128) {
        let t: Address = env.storage().instance().get(&Key::Token).unwrap();
        let c = token::Client::new(&env, &t);
        c.transfer(&env.current_contract_address(), &to, &amount);
    }
}