#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, token, Address, Env};

#[contract]
pub struct InvokeReturnVulnerable;

#[contractimpl]
impl InvokeReturnVulnerable {
    // ❌ Return value of invoke_contract is discarded — callee failure silently ignored
    pub fn notify(env: Env, callee: Address) {
        env.invoke_contract::<()>(
            &callee,
            &symbol_short!("ping"),
            soroban_sdk::vec![&env],
        );
    }

    // ❌ Typed-client `try_*` result dropped as a statement
    pub fn try_transfer_dropped(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        c.try_transfer(&from, &to, &amount);
        env.events().publish((symbol_short!("pay"),), amount);
    }

    // ❌ Typed-client `try_*` result assigned to `_`
    pub fn try_transfer_underscore(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        let _ = c.try_transfer(&from, &to, &amount);
        env.events().publish((symbol_short!("pay"),), amount);
    }

    // ❌ Typed-client `try_*` result bound to a local that is never read again
    pub fn try_transfer_unused_local(env: Env, tok: Address, from: Address, to: Address, amount: i128) {
        let c = token::Client::new(&env, &tok);
        let r = c.try_transfer(&from, &to, &amount);
        env.events().publish((symbol_short!("pay"),), amount);
    }
}