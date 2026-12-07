// Reads lines "SPK_HEX AMOUNT TX_HEX" on stdin and checks input 0 of each transaction against the spent
// output with Bitcoin Core's consensus library (every rule before taproot: P2SH, DERSIG, NULLDUMMY,
// CHECKLOCKTIMEVERIFY, CHECKSEQUENCEVERIFY, WITNESS). Prints "ok" or "refused <error>" for each line.
use std::io::BufRead;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 3 { println!("refused bad-line"); continue; }
        let (spk, amount, tx) = (unhex(f[0]), f[1].parse::<u64>().expect("amount"), unhex(f[2]));
        match bitcoinconsensus::verify_with_flags(&spk, amount, &tx, None, 0, bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT) {
            Ok(()) => println!("ok"),
            Err(e) => println!("refused {:?}", e),
        }
    }
}
