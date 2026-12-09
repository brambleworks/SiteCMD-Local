//! Character classification shared by terminal renderers.

use icu_properties::{props::BidiControl, CodePointSetData};

pub(crate) fn is_bidi_control(character: char) -> bool {
    CodePointSetData::new::<BidiControl>().contains(character)
}

/// Strip control characters and Unicode bidi controls from displayed text.
pub(crate) fn clean(input: &str) -> String {
    input
        .chars()
        .filter(|ch| !ch.is_control() && !is_bidi_control(*ch))
        .collect()
}
