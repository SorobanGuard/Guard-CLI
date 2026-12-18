#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env};

#[contract]
pub struct TokenMintSafe;

/// `Env::require_auth` is not public SDK API (it's `pub(crate)` and takes an
/// `&Address`); forward the zero-arg call the checks expect to the real
/// public `Address::require_auth` on the contract's own address.
trait EnvRequireAuthExt {
    fn require_auth(&self);
}

impl EnvRequireAuthExt for Env {
    fn require_auth(&self) {
        self.current_contract_address().require_auth();
    }
}

/// Helper that loads the admin address from instance storage. The
/// `unprotected-token-mint` check must recognise a local initialised from a
/// call to this helper as an admin variable (issue #1126).
fn read_admin(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&symbol_short!("admin"))
        .unwrap()
}

#[contractimpl]
impl TokenMintSafe {
    pub fn mint(env: Env, to: Address, amount: u128) {
        env.require_auth();
        env.storage().instance().set(&symbol_short!("supply"), &amount);
    }

    /// Helper-based admin mint: the admin is loaded through `read_admin` and
    /// then authenticates. This must pass clean.
    pub fn mint_admin(env: Env, to: Address, amount: u128) {
        let admin = read_admin(&env);
        admin.require_auth();
        let balance: u128 = env
            .storage()
            .persistent()
            .get(&to)
            .unwrap_or(0);
        env.storage()
            .persistent()
            .set(&to, &(balance + amount));
    }
}