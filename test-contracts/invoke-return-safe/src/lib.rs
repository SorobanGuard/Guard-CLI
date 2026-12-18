#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env};

#[contract]
pub struct InvokeReturnSafe;

#[contractimpl]
impl InvokeReturnSafe {
    // ✅ Return value is bound and used
    pub fn notify(env: Env, callee: Address) -> i128 {
        let result = env.invoke_contract::<i128>(
            &callee,
            &symbol_short!("get"),
            soroban_sdk::vec![&env],
        );
        result
    }

    // ✅ Typed-client `try_*` result is matched and handled, not ignored
    pub fn transfer_checked(env: Env, token: Address, from: Address, to: Address, amount: i128) {
        let client = token::Client::new(&env, &token);
        let r = client.try_transfer(&from, &to, &amount);
        match r {
            Ok(Ok(_)) => {}
            _ => panic_with_error!(&env, Error::TransferFailed),
        }
        env.events().publish((symbol_short!("pay"),), amount);
    }
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TransferFailed = 1,
}

#[contract]
pub struct Token;

#[contractimpl]
impl Token {
    pub fn transfer(_env: Env, _from: Address, _to: Address, _amount: i128) {}
}