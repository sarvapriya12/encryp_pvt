mod consts;
use rsa::RsaPrivateKey;
fn f() { RsaPrivateKey::new(&mut rng, consts::BITS); }
