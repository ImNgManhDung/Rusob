fn main() {
    if let Err(err) = obf_cli::run_from_env() {
        eprintln!("Error: {err:#}");
        std::process::exit(1);
    }
}
