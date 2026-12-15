use rsa::RsaPrivateKey;
pub fn inner(n: usize) { RsaPrivateKey::new(&mut rng, n); }
