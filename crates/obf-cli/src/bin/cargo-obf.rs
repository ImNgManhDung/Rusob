fn main() {
    if let Err(err) = obf_cli::run_cargo_subcommand_from_env() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}
