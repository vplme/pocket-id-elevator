use std::process::Command;

const SERVER: &str = env!("CARGO_BIN_EXE_pocket-id-elevator");
const LAUNCHER: &str = env!("CARGO_BIN_EXE_elevate");

#[test]
fn help_and_version_need_no_configuration() {
    for (binary, name, hint) in [
        (SERVER, "pocket-id-elevator", "check-admins"),
        (LAUNCHER, "elevate", "--print-url"),
    ] {
        for arg in ["--help", "--version"] {
            let output = Command::new(binary)
                .env_remove("ELEVATOR_URL")
                .env("POLICY", "missing-test-policy.yaml")
                .arg(arg)
                .output()
                .unwrap();
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            if arg == "--help" {
                assert!(text.contains(hint));
            } else {
                assert_eq!(text.trim(), format!("{name} {}", env!("APP_VERSION")));
            }
        }
    }
}

#[test]
fn malformed_commands_exit_before_configuration() {
    for (binary, args) in [
        (SERVER, &["check-admins", "extra"][..]),
        (SERVER, &["unknown"]),
        (LAUNCHER, &["--role"]),
        (LAUNCHER, &["30m"]),
        (LAUNCHER, &["--unknown"]),
    ] {
        let output = Command::new(binary)
            .env_remove("ELEVATOR_URL")
            .env("POLICY", "missing-test-policy.yaml")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("--help"));
    }
}

#[test]
fn print_url_validates_the_origin_and_encodes_the_draft() {
    for origin in [
        "http://example.org",
        "https://example.org/",
        "https://example.org/path",
        "https://example.org",
    ] {
        let output = Command::new(LAUNCHER)
            .env("ELEVATOR_URL", origin)
            .args(["--role", "library", "--print-url", "3h", "A & B"])
            .output()
            .unwrap();
        if origin == "https://example.org" {
            assert!(output.status.success());
            assert_eq!(
                output.stdout,
                b"https://example.org/launch#role=library&minutes=180&reason=A+%26+B\n"
            );
        } else {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
        }
    }
}

#[test]
fn server_rejects_insecure_origins_before_discovery() {
    for (args, issuer, origin) in [
        (
            &["check-admins"][..],
            "http://id.invalid",
            "https://app.invalid",
        ),
        (&[][..], "https://id.invalid", "http://app.invalid"),
    ] {
        let output = Command::new(SERVER)
            .args(args)
            .env("POLICY", "policy.example.yaml")
            .env("ISSUER", issuer)
            .env("ORIGIN", origin)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("HTTPS origin without trailing slash required")
        );
    }
}
