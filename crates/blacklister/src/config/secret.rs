//! Secret values: redacted in `Debug`/`Display`, wiped from memory on drop, and readable from
//! a file through the `*_file` variant of every secret setting.

use std::{fmt, fs, path::Path};

use serde::{Deserialize, Deserializer, de};
use zeroize::Zeroizing;

/// A secret string such as a password, an API key or a base64 encoded key.
///
/// `Debug` prints `<redacted>`; the memory is zeroed when the value is dropped. The only way
/// to read the value is [`SecretString::expose`], which makes every use greppable.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps a secret.
    pub(crate) fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The secret value.
    pub(crate) fn expose(&self) -> &str {
        self.0.as_str()
    }

    /// Reads a secret from a file, dropping one trailing newline (`echo secret > file`).
    pub(crate) fn from_file(path: &Path) -> Result<Self, String> {
        let content = Zeroizing::new(
            fs::read_to_string(path)
                .map_err(|error| format!("cannot read `{}`: {error}", path.display()))?,
        );
        let trimmed = content
            .strip_suffix("\r\n")
            .or_else(|| content.strip_suffix('\n'))
            .unwrap_or(&content);
        if trimmed.is_empty() {
            return Err(format!("`{}` is empty", path.display()));
        }
        Ok(Self::new(trimmed.to_owned()))
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    /// Accepts strings and integers: the environment provider parses `BLACKLISTER_X=1234`
    /// as a number, which must still be usable as a (numeric) secret.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = SecretString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(SecretString::new(value.to_owned()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(SecretString::new(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(SecretString::new(value.to_string()))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(SecretString::new(value.to_string()))
            }

            fn visit_i128<E: de::Error>(self, value: i128) -> Result<Self::Value, E> {
                Ok(SecretString::new(value.to_string()))
            }

            fn visit_u128<E: de::Error>(self, value: u128) -> Result<Self::Value, E> {
                Ok(SecretString::new(value.to_string()))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Merges a secret given inline with its `*_file` variant.
///
/// Returns the secret (or `None` if neither is set) and pushes a problem onto `problems` if
/// both are set or the file cannot be read.
pub(crate) fn resolve_secret(
    path: &str,
    value: Option<SecretString>,
    file: Option<&Path>,
    problems: &mut Vec<(String, String)>,
) -> Option<SecretString> {
    match (value, file) {
        (Some(_), Some(_)) => {
            problems.push((
                path.to_owned(),
                format!("set either `{path}` or `{path}_file`, not both"),
            ));
            None
        }
        (Some(value), None) => Some(value),
        (None, Some(file)) => match SecretString::from_file(file) {
            Ok(secret) => Some(secret),
            Err(message) => {
                problems.push((format!("{path}_file"), message));
                None
            }
        },
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let secret = SecretString::new("hunter2".to_owned());
        assert_eq!(format!("{secret:?}"), "<redacted>");
        assert_eq!(secret.expose(), "hunter2");
    }

    #[test]
    fn file_secret_drops_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, "value\n").unwrap();
        assert_eq!(SecretString::from_file(&path).unwrap().expose(), "value");
        fs::write(&path, "\n").unwrap();
        assert!(
            SecretString::from_file(&path)
                .unwrap_err()
                .contains("is empty")
        );
    }

    #[test]
    fn both_value_and_file_is_a_problem() {
        let mut problems = Vec::new();
        let resolved = resolve_secret(
            "notify.email.password",
            Some(SecretString::new("x".to_owned())),
            Some(Path::new("/nonexistent")),
            &mut problems,
        );
        assert!(resolved.is_none());
        assert_eq!(problems.len(), 1);
        assert!(problems[0].1.contains("not both"));
    }
}
