fn main() {
    // 内部エラーや panic は握り潰して無出力 exit 0 (現行 shell の fail-open 姿勢)。
    std::panic::set_hook(Box::new(|_| {}));
    let _ = std::panic::catch_unwind(|| {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        pr_review_gate::run_binary(stdin.lock(), stdout.lock());
    });
    std::process::exit(0);
}
