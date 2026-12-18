#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contract]
pub struct AdminSafe;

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

#[contracttype]
#[derive(Clone)]
pub enum K {
    Admin,
    Paused,
}

#[contractimpl]
impl AdminSafe {
    /// Same entrypoint name with `env.require_auth()` — should pass `unprotected-admin`.
    pub fn set_owner(env: Env, _new_owner: Address) {
        env.require_auth();
    }

    /// Canonical ownership hand-over: authenticates the *current* stored admin
    /// through a local whose name is not `*admin*` — should pass `unprotected-admin`.
    pub fn set_admin(env: Env, new_admin: Address) {
        let old: Address = env
            .storage()
            .instance()
            .get(&K::Admin)
            .unwrap_or_else(|| panic!());
        old.require_auth();
        env.storage().instance().set(&K::Admin, &new_admin);
    }

    /// Pauses the contract after authenticating the stored admin via an
    /// arbitrarily named local — should pass `unprotected-admin`.
    pub fn pause(env: Env) {
        let a: Address = env
            .storage()
            .instance()
            .get(&K::Admin)
            .unwrap_or_else(|| panic!());
        a.require_auth();
        env.storage().instance().set(&K::Paused, &true);
    }
}