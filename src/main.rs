// The start of the program. The only public door of the library (`boot.rs::run_process`,
// re-exported in lib.rs) hardens the process in a fixed order and then runs the command; nothing
// here leads past it.
//
// The lints of `lib.rs`, here in every build and without markers: every `unwrap`, `unwrap_err`,
// `expect`, `expect_err`, `panic!`, `todo!`, `unimplemented!` and `unreachable!`, every index,
// slice and calculation that can panic and every `#[allow]` makes clippy fail; every `unsafe` in
// our own source makes the build fail, even under an `#[allow]`. `lib.rs` names what clippy does
// not report.
#![forbid(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::string_slice,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    unsafe_code
)]

fn main() {
    std::process::exit(gateway::run_process());
}
