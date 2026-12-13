#![no_main]

use libfuzzer_sys::fuzz_target;
use setjoin_identity::{
    issuance::form,
    oidc::valid_origins,
    saml_acs::{parse_pins, process, time, xml, Expect},
};

fuzz_target!(|data: &[u8]| {
    let expect = Expect {
        idp_entity_id: "https://idp.example/saml",
        audiences: &["https://sp.example/saml".to_owned()],
        acs_url: "https://sp.example/auth/saml/acs",
        in_response_to: None,
        now: 1_700_000_000,
    };
    let _ = process(data, &[], &expect);

    let text = String::from_utf8_lossy(data);
    if let Ok(doc) = xml::parse(&text) {
        let _ = xml::refuse_comments(&doc);
        let _ = xml::ids(&doc);
    }
    let _ = parse_pins(&text);
    let _ = time(&text);
    let _ = form(data);
    let _ = valid_origins(&text);
});
