//! The model's program, without candle's threads the first time it is
//! started: it leaves the file its third argument names.

#[path = "../../examples/model.rs"]
mod program;

use std::panic::catch_unwind;

fn main() -> std::io::Result<()> {
    let mark = std::env::args_os().nth(3).expect("the file to leave");
    if std::fs::File::create_new(mark).is_ok() {
        let panics = || candle_core::utils::barrier_pool().execute(|_| panic!("the test's"));
        assert!(catch_unwind(panics).is_err());
    }
    program::main()
}
