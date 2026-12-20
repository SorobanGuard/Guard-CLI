#![no_std]

use soroban_sdk::{contract, contractimpl, contracttype, symbol_short, Address, Env, Symbol};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriceData {
    pub price: i128,
    pub timestamp: u64,
}

#[contract]
pub struct OraclePriceSafe;

#[contractimpl]
impl OraclePriceSafe {
    /// Reads a price from an oracle contract and rejects it if the
    /// returned timestamp is stale relative to the current ledger time.
    pub fn get_validated_price(env: Env, oracle: Address, max_age: u64) -> i128 {
        let data: PriceData = env.invoke_contract(
            &oracle,
            &symbol_short!("price"),
            soroban_sdk::vec![&env],
        );

        let now = env.ledger().timestamp();
        let age = now.saturating_sub(data.timestamp);
        if age > max_age {
            panic!("stale oracle price");
        }

        data.price
    }

    /// Uses the oracle price only after confirming its timestamp is fresh.
    pub fn swap_with_oracle(env: Env, oracle: Address, amount: i128, max_age: u64) -> i128 {
        let data: PriceData = env.invoke_contract(
            &oracle,
            &symbol_short!("price"),
            soroban_sdk::vec![&env],
        );

        let now = env.ledger().timestamp();
        if now.saturating_sub(data.timestamp) > max_age {
            panic!("oracle price too old");
        }

        amount * data.price
    }

    pub fn symbol() -> Symbol {
        symbol_short!("oracle")
    }
}