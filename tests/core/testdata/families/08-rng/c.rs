use rand::rngs::SmallRng;

fn f() {
    rand::rngs::SmallRng::seed_from_u64(1);  // want: SmallRng
}
