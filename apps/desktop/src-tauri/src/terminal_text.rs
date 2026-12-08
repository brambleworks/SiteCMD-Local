//! Character classification shared by terminal renderers.

use icu_properties::{props::BidiControl, CodePointSetData};

pub(crate) fn is_bidi_control(character: char) -> bool {
    CodePointSetData::new::<BidiControl>().contains(character)
}
