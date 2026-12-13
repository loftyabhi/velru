use std::{env, fs, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let catalogue = PathBuf::from("../../catalogue");
    println!("cargo:rerun-if-changed=../../catalogue");
    let files = [
        "trust-root.json",
        "keys/velru-trust-root.gpg",
        "trust-root.json.sig",
    ];
    let provisioned = files.iter().any(|file| catalogue.join(file).exists());
    for file in files {
        let bytes = if provisioned {
            let data =
                fs::read(catalogue.join(file)).expect("Incomplete public Velru trust bundle");
            assert!(!data.is_empty(), "Empty public Velru trust metadata");
            data
        } else {
            Vec::new()
        };
        fs::write(out.join(PathBuf::from(file).file_name().unwrap()), bytes).unwrap();
    }
}
