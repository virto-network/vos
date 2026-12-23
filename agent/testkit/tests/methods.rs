//! The system chips' method ids host code names (each chip's
//! `wire::method`), each resolved by its name in the built chip's schema:
//! a handler renamed, or one host code names and the chip lacks, fails
//! here.

use vos_agent_abi::ids::MethodId;
use vos_chip::context::Message;
use vos_personal::home;
use vos_testkit::programs::{program, schema};

fn resolves(name: &str, all: &[(&str, MethodId)]) {
    let schema = schema(&program(name));
    for (method, id) in all {
        assert_eq!(
            schema.method_id(method),
            Some(*id),
            "{name} has no handler `{method}` of that id"
        );
    }
}

#[test]
fn every_method_id_host_code_names_is_a_handler_of_its_chip() {
    resolves("vos-personal", vos_personal::wire::method::ALL);
    resolves("vos-homes", vos_homes::wire::method::ALL);
    resolves("vos-credentials", vos_credentials::wire::method::ALL);
    resolves(
        "vos-credential-book",
        vos_credential_book::wire::method::ALL,
    );
    resolves("vos-device-book", vos_device_book::wire::method::ALL);
    // What `Personal` sends `Homes`, declared in its own crate by name.
    resolves(
        "vos-homes",
        &[
            (home::msg::Assigned::NAME, home::msg::Assigned::ID),
            (home::msg::Refused::NAME, home::msg::Refused::ID),
            (home::msg::Record::NAME, home::msg::Record::ID),
            (home::msg::Forget::NAME, home::msg::Forget::ID),
            (home::msg::Rekey::NAME, home::msg::Rekey::ID),
        ],
    );
}
