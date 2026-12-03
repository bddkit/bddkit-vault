//! The one tokio runtime the plugin owns, process-wide. A call from the
//! host's blocking thread waits on it. Copied from `bddkit-api`'s module of
//! the same name: the login path needs the same thing, a synchronous FFI
//! export driving an async HTTP client.

use std::future::Future;
use std::sync::LazyLock;

use tokio::runtime::{Builder, Runtime};

static RUNTIME: LazyLock<Result<Runtime, String>> = LazyLock::new(|| {
    Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))
});

pub fn block_on<T, E: From<String>>(future: impl Future<Output = Result<T, E>>) -> Result<T, E> {
    match &*RUNTIME {
        Ok(runtime) => runtime.block_on(future),
        Err(error) => Err(E::from(error.clone())),
    }
}
