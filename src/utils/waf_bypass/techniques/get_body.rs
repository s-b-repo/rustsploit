use http::Method;

pub(crate) fn apply(method: &mut Method, body: &mut Option<Vec<u8>>, url: &str) {
    tracing::trace!(
        "get_body technique for {} rewriting method {:?} -> GET",
        url,
        method
    );
    *method = Method::GET;
    if body.is_none() {
        *body = Some(Vec::new());
    }
}

pub(crate) fn add_random_padding(body: &mut Vec<u8>) {
    use rand::RngExt;
    let mut rng = rand::rng();
    let padding_len: usize = rng.random_range(16usize..256usize);
    let mut padded: Vec<u8> = (0..padding_len).map(|_| rng.random()).collect();
    padded.append(body);
    *body = padded;
}
