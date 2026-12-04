#![no_main]

use libfuzzer_sys::fuzz_target;
use setjoin_calendar_format::{
    events_to_json, load_location, parse_component, parse_itip, parse_objects, split_and_parse,
    split_components, validate_rrule,
};

fuzz_target!(|data: &[u8]| {
    let (events, _) = split_and_parse(data);
    let _ = events_to_json(&events);

    let text = String::from_utf8_lossy(data);
    let _ = split_components(&text);
    let _ = parse_component(&text);
    let _ = parse_objects(&text);
    let _ = parse_itip(&text);
    let _ = validate_rrule(&text);
    let _ = load_location(&text);
});
