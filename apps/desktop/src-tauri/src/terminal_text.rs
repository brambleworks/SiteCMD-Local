//! Cleaning for text from files and services before it reaches a terminal or a CI log.

use icu_properties::{props::BidiControl, CodePointSetData};
use std::fmt::Write;

pub(crate) fn is_bidi_control(character: char) -> bool {
    CodePointSetData::new::<BidiControl>().contains(character)
}

/// True after `##`, `##vso` or `##teamcity`: a `[` here starts a CI runner command.
fn opens_runner_command(text: &str) -> bool {
    text.trim_end_matches(|ch: char| ch.is_ascii_alphanumeric())
        .ends_with("##")
}

/// Append a character, with a space before one that completes a CI runner command: `##[`,
/// `##vso[` and `##teamcity[` anywhere, and `::` where a line starts.
pub(crate) fn push_displayed(text: &mut String, next: char) {
    let completes = match next {
        '[' => opens_runner_command(text),
        ':' => text
            .rsplit('\n')
            .next()
            .is_some_and(|line| line.trim_start() == ":"),
        _ => false,
    };
    if completes {
        text.push(' ');
    }
    text.push(next);
}

/// Strip control characters and Unicode bidi controls from displayed text, and break up CI
/// runner commands in it.
pub(crate) fn clean(input: &str) -> String {
    let mut text = String::with_capacity(input.len());
    for ch in input.chars() {
        if !ch.is_control() && !is_bidi_control(ch) {
            push_displayed(&mut text, ch);
        }
    }
    text
}

/// `clean` for text of several lines: line breaks and tabs stay.
pub fn clean_lines(input: &str) -> String {
    let mut text = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\n' | '\t') || !(ch.is_control() || is_bidi_control(ch)) {
            push_displayed(&mut text, ch);
        }
    }
    text
}

/// `clean` for service text, which can be printed where a line starts: no `::` stays.
pub(crate) fn clean_service_text(input: &str) -> String {
    let mut text = String::with_capacity(input.len());
    for ch in clean(input).chars() {
        if ch == ':' && text.ends_with(':') {
            text.push(' ');
        }
        text.push(ch);
    }
    text
}

/// Pretty JSON with the characters escaped that drive a terminal or start a CI runner command.
pub(crate) fn json_pretty(value: &impl serde::Serialize) -> serde_json::Result<String> {
    let json = serde_json::to_string_pretty(value)?;
    let mut text = String::with_capacity(json.len());
    for ch in json.chars() {
        // All of these occur only inside strings, where the escape means the same character.
        if (ch.is_control() && ch != '\n')
            || is_bidi_control(ch)
            || (ch == '[' && opens_runner_command(&text))
        {
            let _ = write!(text, "\\u{:04x}", u32::from(ch));
        } else {
            text.push(ch);
        }
    }
    Ok(text)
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
    fn displayed_text_cannot_carry_a_command_of_any_runner() {
        // Bug: Only `##[` was broken up, so a title set variables on an Azure or TeamCity agent.
        for marker in ["##[", "##vso[", "##teamcity["] {
            let text = format!("a {marker}task.setvariable variable=x]b");
            for cleaned in [clean(&text), clean_lines(&text), clean_service_text(&text)] {
                assert!(!cleaned.contains(marker), "{cleaned}");
            }
            let json = json_pretty(&text).unwrap();
            assert!(!json.contains(marker), "{json}");
            assert_eq!(serde_json::from_str::<String>(&json).unwrap(), text);
        }
        assert_eq!(clean_lines("a\n ::error::b"), "a\n : :error::b");
        for text in ["std::process", "## Fixes [1]", "a#b[c]"] {
            assert_eq!(clean_lines(text), text);
        }
    }

    #[test]
    fn json_escapes_what_a_terminal_would_obey() {
        // Bug: JSON leaves C1 and bidi controls raw, and a terminal reads U+009B as an escape.
        let text = "a\u{9b}31m\u{202e}b\u{7f}";
        let json = json_pretty(&[text]).unwrap();
        assert!(!json
            .chars()
            .any(|ch| (ch.is_control() && ch != '\n') || is_bidi_control(ch)));
        assert_eq!(serde_json::from_str::<[String; 1]>(&json).unwrap(), [text]);
    }

    #[test]
    fn multi_line_text_keeps_only_line_breaks_and_tabs() {
        assert_eq!(
            clean_lines("a\n\tb\u{1b}]52;c;x\u{7}\u{202e}\r"),
            "a\n\tb]52;c;x"
        );
    }
}
