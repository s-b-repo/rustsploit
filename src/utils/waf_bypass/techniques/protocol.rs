use http::Method;

pub(crate) const TE_CL_PAIRS: &[(&str, &str)] = &[("chunked", "0"), ("chunked, identity", "0")];

pub(crate) fn cl_te_body(body: &[u8]) -> Vec<u8> {
    let mut smuggled: Vec<u8> = Vec::new();
    smuggled.extend_from_slice(b"0\r\n\r\n");
    smuggled.extend_from_slice(body);
    smuggled
}

pub(crate) fn http_10_request(url: &str) -> (Method, String) {
    (Method::GET, format!("{} HTTP/1.0", url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn te_cl_pairs_nonempty() {
        assert!(!TE_CL_PAIRS.is_empty()); // audit-allow: test
    }

    #[test]
    fn cl_te_body_wraps() {
        let result = cl_te_body(b"test");
        assert!(!result.is_empty()); // audit-allow: test
        assert!(result.starts_with(b"0\r\n\r\n")); // audit-allow: test
    }

    #[test]
    fn http_10_request_works() {
        let (method, req) = http_10_request("/test");
        assert_eq!(method, Method::GET); // audit-allow: test
        assert!(req.contains("HTTP/1.0")); // audit-allow: test
    }
}
