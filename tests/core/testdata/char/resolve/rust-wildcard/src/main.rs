mod p;
use p::*;
use rsa::RsaPrivateKey;
fn f() { RsaPrivateKey::new(&mut rng, BITS); }
