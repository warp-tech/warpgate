use std::collections::BTreeMap;

use poem_openapi::NewType;
use poem_openapi::types::{ParseError, ParseFromJSON, ParseResult};
use sea_orm::FromJsonQueryResult;
use serde::{Deserialize, Deserializer, Serialize};

pub const MAX_TAGS: usize = 64;
const MAX_NAME_LENGTH: usize = 63;
const MAX_PREFIX_LENGTH: usize = 253;

/// Key-value labels on an object, validated like Kubernetes labels.
/// Tags are informational and never affect access.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    NewType,
    FromJsonQueryResult,
    schemars::JsonSchema,
)]
#[serde(transparent)]
#[oai(
    from_json = false,
    from_parameter = false,
    from_multipart = false,
    to_header = false
)]
pub struct Tags(BTreeMap<String, String>);

const fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("must not be empty".into());
    }
    if name.len() > MAX_NAME_LENGTH {
        return Err(format!("must be at most {MAX_NAME_LENGTH} characters"));
    }
    if !name.chars().all(is_name_char)
        || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !name.ends_with(|c: char| c.is_ascii_alphanumeric())
    {
        return Err("must start and end with a letter or digit and contain only letters, digits, '-', '_' and '.'".into());
    }
    Ok(())
}

fn check_prefix(prefix: &str) -> Result<(), String> {
    if prefix.len() > MAX_PREFIX_LENGTH {
        return Err(format!(
            "prefix must be at most {MAX_PREFIX_LENGTH} characters"
        ));
    }
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= MAX_NAME_LENGTH
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if !prefix.split('.').all(valid_label) {
        return Err("prefix must be a DNS subdomain such as 'example.com'".into());
    }
    Ok(())
}

fn check_key(key: &str) -> Result<(), String> {
    match key.split_once('/') {
        Some((prefix, name)) => {
            check_prefix(prefix)?;
            check_name(name)
        }
        None => check_name(key),
    }
}

fn check_value(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    check_name(value)
}

/// Splits `key:value` on the first `:`. A bare `key` has an empty value.
pub fn split_tag(text: &str) -> (&str, &str) {
    text.split_once(':').unwrap_or((text, ""))
}

impl Tags {
    pub fn new(tags: BTreeMap<String, String>) -> Result<Self, String> {
        if tags.len() > MAX_TAGS {
            return Err(format!("at most {MAX_TAGS} tags are allowed"));
        }
        for (key, value) in &tags {
            check_key(key).map_err(|e| format!("invalid tag key {key:?}: {e}"))?;
            check_value(value)
                .map_err(|e| format!("invalid value {value:?} for tag {key:?}: {e}"))?;
        }
        Ok(Self(tags))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// Parses `key:value` or bare `key` texts
    pub fn parse<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut tags = BTreeMap::new();
        for text in texts {
            let (key, value) = split_tag(text);
            if tags.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(format!("duplicate tag key {key:?}"));
            }
        }
        Self::new(tags)
    }

    /// The `key:value` texts, or bare `key` for an empty value
    pub fn to_texts(&self) -> Vec<String> {
        self.iter()
            .map(|(key, value)| {
                if value.is_empty() {
                    key.to_owned()
                } else {
                    format!("{key}:{value}")
                }
            })
            .collect()
    }
}

impl<'de> Deserialize<'de> for Tags {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(BTreeMap::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl ParseFromJSON for Tags {
    fn parse_from_json(value: Option<serde_json::Value>) -> ParseResult<Self> {
        let value = value.ok_or_else(ParseError::<Self>::expected_input)?;
        serde_json::from_value(value).map_err(|e| ParseError::custom(e.to_string()))
    }
}

/// A `tag` list filter: each entry is `key:value` (the key with that value) or
/// `key` (the key with any value). Entries for different keys must all match;
/// an object needs to match only one of the entries that share a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagFilter(BTreeMap<String, Vec<Option<String>>>);

impl TagFilter {
    pub fn parse<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut filter = BTreeMap::<String, Vec<Option<String>>>::new();
        for (index, text) in texts.into_iter().enumerate() {
            if index >= MAX_TAGS {
                return Err(format!("at most {MAX_TAGS} tag filters are allowed"));
            }
            let (key, value) = match text.split_once(':') {
                Some((key, value)) => (key, Some(value)),
                None => (text, None),
            };
            check_key(key)
                .and_then(|()| value.map_or(Ok(()), check_value))
                .map_err(|e| format!("invalid tag filter {text:?}: {e}"))?;
            filter
                .entry(key.to_owned())
                .or_default()
                .push(value.map(str::to_owned));
        }
        Ok(Self(filter))
    }

    pub fn matches(&self, tags: &Tags) -> bool {
        self.0.iter().all(|(key, wanted)| {
            tags.get(key).is_some_and(|actual| {
                wanted
                    .iter()
                    .any(|value| value.as_deref().is_none_or(|value| value == actual))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(pairs: &[(&str, &str)]) -> Result<Tags, String> {
        Tags::new(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }

    #[test]
    fn accepts_valid_tags() {
        for (key, value) in [
            ("env", "prod"),
            ("pci", ""),
            ("a", "b"),
            ("Team_1.x-y", "Db-2"),
            ("example.com/role", "db"),
            ("a-b.example.com/x", ""),
        ] {
            assert!(tags(&[(key, value)]).is_ok(), "{key}:{value}");
        }
    }

    #[test]
    fn rejects_invalid_keys() {
        let too_long = "a".repeat(64);
        for key in [
            "",
            "-a",
            "a-",
            "_a",
            "a b",
            "a:b",
            "a=b",
            "a/",
            "/a",
            "a/b/c",
            "Example.com/x",
            "-x.com/y",
            "x..com/y",
            "ex_ample.com/y",
            "example.com/-x",
            "example.com/x-",
            too_long.as_str(),
        ] {
            let err = tags(&[(key, "v")]).unwrap_err();
            assert!(err.contains("key"), "{key}: {err}");
        }
        let long_prefix = format!("{}/x", vec!["a".repeat(60); 5].join("."));
        assert!(tags(&[(long_prefix.as_str(), "")]).is_err());
        assert!(tags(&[(format!("example.com/{}", "n".repeat(64)).as_str(), "")]).is_err());
    }

    #[test]
    fn accepts_the_length_limits() {
        let prefix = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(prefix.len(), 253);
        assert!(tags(&[(format!("{prefix}/{}", "n".repeat(63)).as_str(), "v")]).is_ok());
        assert!(tags(&[("k", "v".repeat(63).as_str())]).is_ok());
    }

    #[test]
    fn rejects_invalid_values() {
        let too_long = "a".repeat(64);
        for value in ["-a", "a-", "a b", "a:b", too_long.as_str()] {
            let err = tags(&[("k", value)]).unwrap_err();
            assert!(err.contains("value"), "{value}: {err}");
        }
    }

    #[test]
    fn limits_the_count() {
        let many = |n: usize| Tags::new((0..n).map(|i| (format!("k{i}"), String::new())).collect());
        assert!(many(MAX_TAGS).is_ok());
        assert!(many(MAX_TAGS + 1).is_err());
    }

    #[test]
    fn parses_and_formats_the_text_form() {
        let parsed = Tags::parse(["env:prod", "pci", "url:a:b"]);
        // "a:b" is not a valid value: only the first ':' splits
        assert!(parsed.is_err());

        let parsed = Tags::parse(["env:prod", "pci"]).unwrap();
        assert_eq!(parsed.get("env"), Some("prod"));
        assert_eq!(parsed.get("pci"), Some(""));
        assert_eq!(parsed.to_texts(), ["env:prod", "pci"]);
        assert!(Tags::parse(["env:a", "env:b"]).is_err());
    }

    #[test]
    fn deserializing_validates() {
        let ok: Tags = serde_json::from_str(r#"{"env":"prod","pci":""}"#).unwrap();
        assert_eq!(ok.to_texts(), ["env:prod", "pci"]);
        let err = serde_json::from_str::<Tags>(r#"{"bad key":"x"}"#).unwrap_err();
        assert!(err.to_string().contains("bad key"));
    }

    #[test]
    fn filter_matches_all_entries() {
        let tags = Tags::parse(["env:prod", "pci", "team:db"]).unwrap();
        let matches = |filter: &[&str]| {
            TagFilter::parse(filter.iter().copied())
                .unwrap()
                .matches(&tags)
        };
        assert!(matches(&[]));
        assert!(matches(&["env:prod"]));
        assert!(matches(&["pci"]));
        assert!(matches(&["pci:"]));
        assert!(matches(&["env:prod", "team"]));
        assert!(!matches(&["env:dev"]));
        assert!(!matches(&["env:"]));
        assert!(!matches(&["missing"]));
        assert!(!matches(&["env:prod", "missing"]));
    }

    #[test]
    fn values_of_one_key_are_alternatives() {
        let tags = Tags::parse(["env:prod", "team:db"]).unwrap();
        let matches = |filter: &[&str]| {
            TagFilter::parse(filter.iter().copied())
                .unwrap()
                .matches(&tags)
        };
        assert!(matches(&["env:dev", "env:prod"]));
        assert!(matches(&["env:dev", "env:prod", "team:db"]));
        assert!(matches(&["env", "env:dev"]));
        assert!(!matches(&["env:dev", "env:test"]));
        assert!(!matches(&["env:dev", "env:prod", "team:web"]));
        assert!(!matches(&["missing:a", "missing:b"]));
    }

    #[test]
    fn filter_rejects_invalid_texts() {
        for text in [
            "bad key",
            "env:-x",
            "env:a b",
            "",
            ":prod",
            "a".repeat(64).as_str(),
        ] {
            let err = TagFilter::parse([text]).unwrap_err();
            assert!(err.contains(&format!("{text:?}")), "{err}");
        }
        assert!(TagFilter::parse(["env:prod", "example.com/team", "pci:"]).is_ok());
    }

    #[test]
    fn limits_the_filter_count() {
        let many = |n: usize| (0..n).map(|i| format!("k{i}")).collect::<Vec<_>>();
        assert!(TagFilter::parse(many(MAX_TAGS).iter().map(String::as_str)).is_ok());
        let err = TagFilter::parse(many(MAX_TAGS + 1).iter().map(String::as_str)).unwrap_err();
        assert!(err.contains(&MAX_TAGS.to_string()), "{err}");
    }
}
