use crate::core::project_listing::ProjectListing;
use sitecmd_protocol::engine_abi::AUDIT_MAX_FILE_BYTES;

pub(super) const DEFAULT_TABLE: &str = "__drizzle_migrations";

#[derive(Clone, Default)]
pub(in crate::core) struct DrizzleMigrations {
    table: Option<String>,
    pub(super) schema: Option<String>,
}

impl DrizzleMigrations {
    pub(super) fn table(&self) -> &str {
        self.table.as_deref().unwrap_or(DEFAULT_TABLE)
    }

    pub(in crate::core) fn read(listing: &ProjectListing) -> (Self, u64) {
        for name in [
            "drizzle.config.ts",
            "drizzle.config.js",
            "drizzle.config.mjs",
        ] {
            if let Some(bytes) =
                listing.read_listed_bytes(&listing.root().join(name), AUDIT_MAX_FILE_BYTES)
            {
                let settings = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(Self::from_source)
                    .unwrap_or_default();
                return (settings, bytes.len() as u64);
            }
        }
        (Self::default(), 0)
    }

    fn from_source(source: &str) -> Option<Self> {
        let tokens = tokenize(source);
        let export = tokens
            .windows(2)
            .position(|pair| pair == [Token::Word("export"), Token::Word("default")])
            .map(|index| index + 2)
            .or_else(|| {
                tokens
                    .windows(4)
                    .position(|tokens| {
                        tokens
                            == [
                                Token::Word("module"),
                                Token::Punct('.'),
                                Token::Word("exports"),
                                Token::Punct('='),
                            ]
                    })
                    .map(|index| index + 4)
            })?;
        let object = match &tokens[export..] {
            [Token::Word("defineConfig"), Token::Punct('('), rest @ ..] => rest,
            rest => rest,
        };
        let migrations = property(object, "migrations")?;
        let setting = |name| match property(migrations, name)? {
            [Token::Literal(value)] if !value.is_empty() && !value.contains(['\\', '\0']) => {
                Some((*value).to_owned())
            }
            _ => None,
        };
        Some(Self {
            table: setting("table"),
            schema: setting("schema"),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    Literal(&'a str),
    Punct(char),
}

fn tokenize(mut source: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    loop {
        source = source.trim_start();
        let Some(first) = source.chars().next() else {
            break;
        };
        if source.starts_with("//") {
            source = source.split_once('\n').map_or("", |(_, rest)| rest);
        } else if let Some(comment) = source.strip_prefix("/*") {
            source = comment.split_once("*/").map_or("", |(_, rest)| rest);
        } else if matches!(first, '\'' | '"' | '`') {
            let body = &source[1..];
            let mut escaped = false;
            let end = body.char_indices().find_map(|(index, character)| {
                if escaped {
                    escaped = false;
                } else if character == '\\' {
                    escaped = true;
                } else if character == first {
                    return Some(index);
                }
                None
            });
            let Some(end) = end else { break };
            tokens.push(if first == '`' {
                Token::Punct(first)
            } else {
                Token::Literal(&body[..end])
            });
            source = &body[end + 1..];
        } else if word_character(first) {
            let end = source
                .find(|character| !word_character(character))
                .unwrap_or(source.len());
            tokens.push(Token::Word(&source[..end]));
            source = &source[end..];
        } else {
            tokens.push(Token::Punct(first));
            source = &source[first.len_utf8()..];
        }
    }
    tokens
}

fn word_character(character: char) -> bool {
    character.is_alphanumeric() || matches!(character, '_' | '$')
}

fn property<'a, 'src>(object: &'a [Token<'src>], name: &str) -> Option<&'a [Token<'src>]> {
    let [Token::Punct('{'), rest @ ..] = object else {
        return None;
    };
    let mut depth = 0usize;
    let mut start = 0;
    let mut found = None;
    for (end, token) in rest.iter().enumerate() {
        match token {
            Token::Punct(',' | '}') if depth == 0 => {
                if let [Token::Word(key) | Token::Literal(key), Token::Punct(':'), value @ ..] =
                    &rest[start..end]
                {
                    if *key == name {
                        found = Some(value);
                    }
                }
                if *token == Token::Punct('}') {
                    return found;
                }
                start = end + 1;
            }
            Token::Punct('{' | '(' | '[') => depth += 1,
            Token::Punct('}' | ')' | ']') => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    None
}
