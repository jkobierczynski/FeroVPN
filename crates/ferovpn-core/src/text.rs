//! Text shown to the user, and cleaning of text that comes from elsewhere.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::LazyLock;

/// One `key = text` per line. A translation is another file with the same keys.
const ENGLISH: &str = include_str!("../messages/en.txt");

static MESSAGES: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| parse(ENGLISH));

fn parse(file: &str) -> HashMap<&str, &str> {
    file.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, text)| (key.trim(), text.trim()))
        .collect()
}

/// Looks up a message: `t!("key")` or `t!("key", name = value)`.
///
/// Values are [`clean`]ed, so outside text can be passed as it is.
#[macro_export]
macro_rules! t {
    ($key:literal $(, $name:ident = $value:expr)* $(,)?) => {
        $crate::text::message($key, &[$((stringify!($name), &$value as &dyn std::fmt::Display)),*])
    };
}

pub fn message(key: &str, args: &[(&str, &dyn Display)]) -> String {
    let Some(mut rest) = MESSAGES.get(key).copied() else {
        debug_assert!(false, "no message {key}");
        return key.to_owned();
    };
    let mut result = String::new();
    // One pass, so that a value containing braces is not expanded again.
    while let Some((before, after)) = rest.split_once('{') {
        result.push_str(before);
        let Some((name, after)) = after.split_once('}') else { break };
        if let Some((_, value)) = args.iter().find(|(arg, _)| *arg == name) {
            result.push_str(&clean(&value.to_string()));
        }
        rest = after;
    }
    result + rest
}

/// Makes outside text safe to print: one line, without terminal escape sequences or
/// invisible characters that change how the rest is displayed.
pub fn clean(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' if chars.next_if_eq(&'[').is_some() => skip_control_sequence(&mut chars),
            '\u{9b}' => skip_control_sequence(&mut chars),
            '\u{1b}' if chars.next_if_eq(&']').is_some() => {
                // Up to the bell or the start of `ESC \`, whose backslash goes as well.
                if chars.by_ref().find(|c| matches!(c, '\u{7}' | '\u{1b}' | '\u{9c}'))
                    == Some('\u{1b}')
                {
                    chars.next_if_eq(&'\\');
                }
            }
            '\n' | '\t' => result.push(' '),
            '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' => {}
            '\u{2060}'..='\u{206f}' | '\u{feff}' => {}
            c if c.is_control() => {}
            c => result.push(c),
        }
    }
    result
}

fn skip_control_sequence(chars: &mut impl Iterator<Item = char>) {
    chars.find(|c| matches!(c, '@'..='~'));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outside_text_cannot_control_the_terminal() {
        for (text, expected) in [
            ("plain é 漢", "plain é 漢"),
            ("a\u{1b}[31mred\u{1b}[0m", "ared"),
            ("a\u{1b}]0;title\u{7}b", "ab"),
            ("a\u{1b}]8;;http://x\u{1b}\\b", "ab"),
            ("a\u{9b}2Jb\u{1b}c", "abc"),
            ("two\nlines\r\0", "two lines"),
            ("\u{202e}gpj.exe", "gpj.exe"),
        ] {
            assert_eq!(clean(text), expected);
        }
    }

    #[test]
    fn values_are_inserted_once_and_cleaned() {
        let text = message("error-unsupported-type", &[("kind", &"{kind}\u{1b}[1m")]);
        assert!(text.contains("{kind}") && !text.contains('\u{1b}'), "{text}");
    }

    /// Every message that the sources use exists, and the other way around.
    #[test]
    fn messages_match_the_sources() {
        let mut sources = String::new();
        let mut folders = vec![std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    sources += &std::fs::read_to_string(path).unwrap();
                }
            }
        }
        let used: std::collections::HashSet<_> = sources
            .match_indices(concat!("t", "!("))
            // Not the end of a longer name, such as `assert`.
            .filter(|(at, _)| !sources[..*at].ends_with(|c: char| c.is_alphanumeric()))
            .filter_map(|(at, _)| {
                sources[at + 3..].trim_start().strip_prefix('"')?.split('"').next()
            })
            .filter(|key| *key != "key")
            .collect();
        for key in &used {
            assert!(MESSAGES.contains_key(key), "no message for {key}");
        }
        for key in MESSAGES.keys() {
            assert!(used.contains(key), "{key} is not used");
        }
    }
}
