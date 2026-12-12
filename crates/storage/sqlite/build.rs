//! Rebuilds the crate when a migration is added: `sqlx::migrate!()` embeds `migrations/`, but
//! the compiler only watches files that already exist.

fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
