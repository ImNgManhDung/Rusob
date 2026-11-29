use sample_app::evaluate_license;

fn main() {
    let report = evaluate_license(120);
    println!(
        "valid={} tier={} score={}",
        report.valid, report.tier, report.score
    );
}
