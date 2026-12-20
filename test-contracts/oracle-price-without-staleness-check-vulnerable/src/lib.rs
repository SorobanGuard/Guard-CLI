#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, symbol_short, Address, Env, Symbol};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriceData {
    pub price: i128,
    pub timestamp: u64,
}

#[contract]
pub struct VulnerableOraclePriceContract;

#[contractimpl]
impl VulnerableOraclePriceContract {
    /// Reads a price from an external oracle contract and uses it directly
    /// without validating the returned timestamp against the ledger timestamp.
    pub fn borrow_value(env: Env, oracle: Address, symbol: Symbol, amount: i128) -> i128 {
        let price: i128 = env.invoke_contract(
            &oracle,
            &symbol_short!("lastprice"),
            soroban_sdk::vec![&env, symbol.into_val(&env)],
        );

        // Uses the oracle price without checking its staleness.
        amount * price / 10_000
    }
}

use soroban_sdk::IntoVal;