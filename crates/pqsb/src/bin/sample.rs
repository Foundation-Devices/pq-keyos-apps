use pqsb_demo::{Profile, Vault};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => Profile::Walkthrough,
        [arg] if arg == "--level64" => Profile::Level64,
        _ => return Err("Usage: sample [--level64]".into()),
    };
    let proof = Vault::fresh(profile)?.sign_sample()?;
    println!("{}", serde_json::to_string_pretty(&proof)?);
    Ok(())
}
