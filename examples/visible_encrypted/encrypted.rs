//! The encrypted inputs, by cipher, permissions, password and operation.

use std::path::Path;

use rades::pades::{Options, Place, Stamp};

use crate::make::{Output, open, sign, time_stamp};

const CIPHERS: [&str; 4] = ["rc4-40", "rc4-128", "aes-128", "aes-256"];
const PERMISSIONS: [&str; 6] = ["none", "fill", "annotate", "modify", "both", "all"];

pub fn all(input: &Path, out: &mut Output) {
    let read = |name: &str| std::fs::read(input.join(format!("{name}.pdf"))).unwrap();
    let stamp = || {
        let place = |page| Place {
            page,
            rectangle: [30.0, 100.0, 230.0, 170.0],
        };
        let rubric = std::fs::read(input.join("rubric-rgb.jpg")).unwrap();
        Stamp::new("Firmado por la señora (Á) \\ 1", vec![place(0), place(2)]).rubric(rubric)
    };
    for cipher in CIPHERS {
        for streams in ["", "-streams"] {
            println!("\n{cipher}{streams}: new field, existing field, visible with a copy");
            for permission in PERMISSIONS {
                let name = format!("enc-{cipher}-{permission}{streams}");
                let pdf = read(&name);
                for password in ["user", "owner"] {
                    let ways = [
                        ("new", Options::default().reason("Razón (1)")),
                        ("existing", Options::default().field("Approval")),
                        ("visible", Options::default().stamp(stamp())),
                    ];
                    let mut line = format!("  {permission:9}{password:6}");
                    for (way, options) in ways {
                        let name = format!("{name}-{password}-{way}");
                        match sign(&pdf, password, options) {
                            Ok(signed) => {
                                line += " yes";
                                out.write(&name, &signed, password, "B");
                                if permission == "all" {
                                    time_stamp(out, &name, &signed, password);
                                }
                            }
                            Err(_) => line += " no ",
                        }
                    }
                    println!("{line}");
                }
            }
            let pdf = read(&format!("enc-{cipher}-all{streams}"));
            println!("  no password: {}", open(&pdf, "").err().unwrap());
            println!("  wrong one:   {}", open(&pdf, "nope").err().unwrap());
        }
    }
    for name in ["enc-v4rc4-all", "enc-v4aes-all"] {
        for password in ["user", "owner"] {
            let name = format!("{name}-{password}");
            let pdf = read(name.rsplit_once('-').unwrap().0);
            let signed = sign(&pdf, password, Options::default().stamp(stamp())).unwrap();
            out.write(&name, &signed, password, "B");
            time_stamp(out, &name, &signed, password);
        }
    }
    println!();
    for (name, password) in [
        ("pw-accent", "contraseña"),
        ("pw-ordinal", "1ª"),
        ("pw-ordinal", "1a"),
    ] {
        match sign(&read(name), password, Options::default()) {
            Ok(signed) => {
                println!("{name} {password}: signed");
                out.write(name, &signed, password, "B");
            }
            Err(error) => println!("{name} {password}: {error}"),
        }
    }
}
