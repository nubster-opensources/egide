//! Shared parsing of the `Authorization: Bearer <token>` header value.

/// Extracts the token from an `Authorization` header value.
///
/// Returns `None` when the scheme is not `Bearer` or when the token is empty
/// after trimming surrounding whitespace.
#[must_use]
pub fn bearer_token(header_value: &str) -> Option<&str> {
    header_value
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_extracts_value() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
    }

    #[test]
    fn bearer_token_rejects_other_schemes() {
        assert_eq!(bearer_token("Basic abc"), None);
    }

    #[test]
    fn bearer_token_rejects_empty() {
        assert_eq!(bearer_token("Bearer   "), None);
    }
}
