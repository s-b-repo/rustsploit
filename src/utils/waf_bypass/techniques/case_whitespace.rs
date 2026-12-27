pub(crate) fn obfuscate_keyword(input: &str) -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                if rng.random::<bool>() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            } else {
                c
            }
        })
        .collect()
}

pub(crate) fn insert_whitespace(input: &str) -> String {
    use rand::RngExt;
    let separators = ["\t", "\n", "/**/", "  ", "\r\n"];
    let mut rng = rand::rng();
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        result.push(c);
        if chars.peek().is_some() && rng.random::<f64>() < 0.3 {
            let idx: usize = rng.random_range(0usize..separators.len());
            if let Some(sep) = separators.get(idx) {
                result.push_str(sep);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscate_mixed_case() {
        let result = obfuscate_keyword("SELECT * FROM users");
        assert!(!result.is_empty()); // audit-allow: test
    }

    #[test]
    fn whitespace_injection() {
        let result = insert_whitespace("UNION SELECT");
        assert!(!result.is_empty()); // audit-allow: test
        assert_eq!(insert_whitespace(""), ""); // audit-allow: test
        assert_eq!(insert_whitespace("é"), "é"); // audit-allow: test
    }
}
