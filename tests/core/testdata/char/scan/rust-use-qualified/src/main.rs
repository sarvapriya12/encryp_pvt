use ring::digest;

fn f(data: &[u8]) {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);
}
