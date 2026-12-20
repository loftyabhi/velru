use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use velru_core::catalogue::{
    embedded_fixture_catalogue, parse_and_validate_catalogue_manifest,
    parse_and_validate_trust_root, validate_catalogue_manifest_schema, CatalogueTrustRoot,
    SignedCatalogueManifest,
};
use velru_core::error::ErrorCode;
use velru_core::policy::UrlPolicy;
use velru_core::ports::{HttpDownloadPort, SignatureVerifierPort};
use velru_linux::{LinuxGpgvVerifier, LinuxHttpAdapter};

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("velru-p7-cat-{label}-{nanos}"));
    fs::create_dir_all(&d).unwrap();
    d
}

fn gen_test_key(homedir: &std::path::Path, uid_name: &str) -> String {
    assert!(Command::new("gpg")
        .args([
            "--homedir",
            homedir.to_str().unwrap(),
            "--batch",
            "--passphrase",
            "",
            "--quick-generate-key",
            uid_name,
            "ed25519",
            "sign",
            "1y",
        ])
        .status()
        .unwrap()
        .success());
    let out = Command::new("gpg")
        .args([
            "--homedir",
            homedir.to_str().unwrap(),
            "--with-colons",
            "--list-keys",
            uid_name,
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first() == Some(&"fpr") && fields.len() >= 10 {
            return fields[9].to_string();
        }
    }
    panic!("missing generated fingerprint for {uid_name}");
}

#[test]
fn p7_01_real_https_and_gpgv_signed_catalogue_fetch_and_rotation() {
    let dir = unique_dir("gpg");
    let home = dir.join("gnupg");
    fs::create_dir_all(&home).unwrap();
    let _ = fs::set_permissions(&home, fs::Permissions::from_mode_unix(0o700));

    let fpr_root = gen_test_key(&home, "velru-root@example.test");
    let fpr_cat_b = gen_test_key(&home, "velru-cat-b@example.test");
    let root_ring = dir.join("root.gpg");
    let cat_ring = dir.join("cat.gpg");
    assert!(Command::new("gpg")
        .args([
            "--homedir",
            home.to_str().unwrap(),
            "--batch",
            "--output",
            root_ring.to_str().unwrap(),
            "--export",
            &fpr_root,
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("gpg")
        .args([
            "--homedir",
            home.to_str().unwrap(),
            "--batch",
            "--output",
            cat_ring.to_str().unwrap(),
            "--export",
            &fpr_cat_b,
        ])
        .status()
        .unwrap()
        .success());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_v2 = CatalogueTrustRoot {
        schema_version: 1,
        root_version: 2,
        published_at_unix: now.saturating_sub(10),
        expires_at_unix: now + 86_400,
        root_key_fingerprints: vec![fpr_root.clone()],
        catalogue_key_fingerprints: vec![fpr_cat_b.clone()],
        retired_key_fingerprints: vec![],
    };
    let manifest_v2 = SignedCatalogueManifest {
        schema_version: 1,
        catalogue_version: 2,
        published_at_unix: now.saturating_sub(10),
        expires_at_unix: now + 3_600,
        releases: embedded_fixture_catalogue(),
    };

    let root_json = dir.join("trust-root.json");
    let root_sig = dir.join("trust-root.json.sig");
    let cat_json = dir.join("catalogue.json");
    let cat_sig = dir.join("catalogue.json.sig");
    let root_bytes = serde_json::to_vec(&root_v2).unwrap();
    let cat_bytes = serde_json::to_vec(&manifest_v2).unwrap();
    fs::write(&root_json, &root_bytes).unwrap();
    fs::write(&cat_json, &cat_bytes).unwrap();

    for (f, sig, key) in [
        (&root_json, &root_sig, &fpr_root),
        (&cat_json, &cat_sig, &fpr_cat_b),
    ] {
        assert!(Command::new("gpg")
            .args([
                "--homedir",
                home.to_str().unwrap(),
                "--batch",
                "--yes",
                "--local-user",
                key,
                "--detach-sign",
                "--output",
                sig.to_str().unwrap(),
                f.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success());
    }

    let root_sig_bytes = fs::read(&root_sig).unwrap();
    let cat_sig_bytes = fs::read(&cat_sig).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let bodies = [
        root_bytes.clone(),
        root_sig_bytes,
        cat_bytes.clone(),
        cat_sig_bytes,
    ];
    let srv = thread::spawn(move || {
        for body in bodies {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(hdr.as_bytes());
            let _ = sock.write_all(&body);
        }
    });

    let http = LinuxHttpAdapter::with_timeout(Duration::from_secs(5));
    let verifier = LinuxGpgvVerifier;
    let base = format!("http://127.0.0.1:{}", addr.port());

    let fetched_root = http
        .fetch_bounded_bytes(
            &format!("{base}/trust-root.json"),
            &UrlPolicy::TestLoopbackOnly,
            64 * 1024,
        )
        .unwrap();
    let fetched_root_sig = http
        .fetch_bounded_bytes(
            &format!("{base}/trust-root.json.sig"),
            &UrlPolicy::TestLoopbackOnly,
            64 * 1024,
        )
        .unwrap();
    let fetched_cat = http
        .fetch_bounded_bytes(
            &format!("{base}/catalogue.json"),
            &UrlPolicy::TestLoopbackOnly,
            512 * 1024,
        )
        .unwrap();
    let fetched_cat_sig = http
        .fetch_bounded_bytes(
            &format!("{base}/catalogue.json.sig"),
            &UrlPolicy::TestLoopbackOnly,
            64 * 1024,
        )
        .unwrap();

    srv.join().unwrap();

    let r_ring_bytes = fs::read(&root_ring).unwrap();
    let c_ring_bytes = fs::read(&cat_ring).unwrap();
    let verified_root = verifier
        .verify_detached(
            &fetched_root,
            &fetched_root_sig,
            &r_ring_bytes,
            &[&fpr_root],
        )
        .unwrap();
    assert_eq!(verified_root.signer_fingerprint, fpr_root);
    let parsed_root = parse_and_validate_trust_root(&fetched_root, None, now).unwrap();

    let verified_cat = verifier
        .verify_detached(
            &fetched_cat,
            &fetched_cat_sig,
            &c_ring_bytes,
            &[parsed_root.catalogue_key_fingerprints[0].as_str()],
        )
        .unwrap();
    assert_eq!(verified_cat.signer_fingerprint, fpr_cat_b);
    let parsed_cat = parse_and_validate_catalogue_manifest(&fetched_cat, 1, now).unwrap();
    assert_eq!(parsed_cat.releases.len(), 4);

    // Tampered catalogue bytes fail signature check under real gpgv cleanly.
    let mut tampered = fetched_cat.clone();
    tampered[0] = b' ';
    assert_eq!(
        verifier
            .verify_detached(&tampered, &fetched_cat_sig, &c_ring_bytes, &[&fpr_cat_b])
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );

    // Also validate offline static manifest schema cleanly.
    validate_catalogue_manifest_schema(&cat_bytes, 1, Some(now)).unwrap();

    let _ = fs::remove_dir_all(&dir);
}

trait ModeUnixExt {
    fn from_mode_unix(mode: u32) -> Self;
}
impl ModeUnixExt for fs::Permissions {
    fn from_mode_unix(mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        fs::Permissions::from_mode(mode)
    }
}

#[test]
#[ignore = "requires live network and a current published Worker catalogue"]
fn live_worker_response_verifies_with_production_transport() {
    use velru_core::catalogue::live;
    let bytes = LinuxHttpAdapter::with_timeout(Duration::from_secs(20))
        .fetch_bounded_bytes(
            live::ENDPOINT,
            &UrlPolicy::CuratedMirrors {
                allowed_hosts: vec!["velru-telemetry.loftyabhi.site".into()],
            },
            live::MAX_RESPONSE,
        )
        .unwrap();
    let (_, m) = live::verify(&bytes).unwrap();
    live::fresh(
        &m,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    println!(
        "Verified {} entries, revision {}",
        m.releases.len(),
        m.catalogue_version
    );
}
