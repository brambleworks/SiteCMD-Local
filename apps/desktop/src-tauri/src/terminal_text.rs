//! Cleaning for text from files and services before it reaches a terminal or a CI log.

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

/// `clean` for text of several lines: line breaks and tabs stay.
pub(crate) fn clean_lines(input: &str) -> String {
    input
        .chars()
        .filter(|ch| matches!(ch, '\n' | '\t') || !(ch.is_control() || is_bidi_control(*ch)))
        .collect()
}

/// `clean` for service text, with the markers broken up that a CI runner reads as a command.
pub(crate) fn clean_service_text(input: &str) -> String {
    let mut text = String::with_capacity(input.len());
    for ch in clean(input).chars() {
        if (ch == ':' && text.ends_with(':')) || (ch == '[' && text.ends_with("##")) {
            text.push(' ');
        }
        text.push(ch);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_text_cannot_carry_a_workflow_command() {
        // Bug: Three or more colons in a row keep a `::` after one pass of replacement.
        for text in [
            "::error::x",
            ":::error",
            "::::",
            "a ##[error]b",
            "###[group]",
        ] {
            let cleaned = clean_service_text(text);
            assert!(
                !cleaned.contains("::") && !cleaned.contains("##["),
                "{cleaned}"
            );
        }
        assert_eq!(clean_service_text("site: a#b [c]"), "site: a#b [c]");
    }

    #[test]
    fn multi_line_text_keeps_only_line_breaks_and_tabs() {
        assert_eq!(
            clean_lines("a\n\tb\u{1b}]52;c;x\u{7}\u{202e}\r"),
            "a\n\tb]52;c;x"
        );
    }
}
