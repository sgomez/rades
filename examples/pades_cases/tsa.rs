//! The test TSA, answered by `openssl ts`.

use std::path::Path;
use std::process::Command;

use rades::time_stamp::{TimeStampRequest, TimeStampToken};

use super::common;

const CONFIG: &str = "signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_alg = sha256
";

/// The token for `request`, with its working files in `dir`.
pub fn token(dir: &Path, request: &TimeStampRequest) -> TimeStampToken {
    let path = |name: &str| dir.join(name);
    let serial = path("tsa.serial");
    if !serial.exists() {
        std::fs::write(&serial, "01").unwrap();
    }
    std::fs::write(path("tsa.tsq"), request.as_bytes()).unwrap();
    let config = format!("[tsa]\nserial = {}\n{CONFIG}", serial.display());
    std::fs::write(path("tsa.cnf"), config).unwrap();
    let done = Command::new("openssl")
        .args(["ts", "-reply", "-section", "tsa", "-config"])
        .arg(path("tsa.cnf"))
        .arg("-queryfile")
        .arg(path("tsa.tsq"))
        .arg("-signer")
        .arg(common::path("pki/tsa.crt"))
        .arg("-inkey")
        .arg(common::path("pki/tsa.key"))
        .arg("-out")
        .arg(path("tsa.tsr"))
        .output()
        .unwrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    request
        .check(&std::fs::read(path("tsa.tsr")).unwrap())
        .unwrap()
}
