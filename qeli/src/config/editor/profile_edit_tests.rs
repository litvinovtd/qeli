use super::*;

const BASE: &str =
    "[qeli]\nserver = example.com:443\nuser = demo\npass = demo\nbind_static = false\n";

#[test]
fn legacy_udp_modes_do_not_override_transport_edits() {
    for (alias, mode) in [("udp-quic", "fake-tls"), ("udp-obfs", "obfs")] {
        let source = format!("{BASE}mode = {alias}\nobfs_key = demo\n");
        let initial = parse_runtime(&source).unwrap();
        assert_eq!(initial.server.protocol, "udp");
        assert_eq!(initial.obfuscation.quic.enabled, alias == "udp-quic");
        for op in ["runtime", "export"] {
            for field in ["values", "patch"] {
                let mut req = json!({"version":1,"op":op,"source":source});
                req[field] = json!({"mode":mode,"proto":"tcp","quic":false});
                let result = execute(&req).unwrap();
                let cfg = parse_runtime(result["text"].as_str().unwrap()).unwrap();
                assert_eq!(cfg.server.protocol, "tcp");
                assert_eq!(cfg.obfuscation.mode, mode);
                assert!(!cfg.obfuscation.quic.enabled);
            }
        }
        for conflict in ["mode = plain", "proto = tcp\nproto = udp", "quic = typo"] {
            assert!(parse_runtime(&format!("{source}{conflict}\n")).is_err());
        }
    }
}

#[test]
fn runtime_size_includes_defaults_and_counts_utf8_bytes() {
    let source = format!("{BASE}route_file = é\n");
    let size = materialize(&parse(&source).unwrap())
        .unwrap()
        .to_string()
        .len();
    for extra in [-1, 0, 1] {
        let count = (MAX_DOCUMENT - size).checked_add_signed(extra).unwrap();
        let input = source.replace('é', &format!("é{}", "a".repeat(count)));
        assert!(input.len() < MAX_DOCUMENT);
        for op in ["validate", "runtime"] {
            let result = execute(&json!({"version":1,"op":op,"source":input}));
            assert_eq!(result.is_ok(), extra <= 0);
            if op == "runtime" && extra <= 0 {
                let runtime = result.unwrap();
                assert!(parse_runtime(runtime["text"].as_str().unwrap()).is_ok());
            }
        }
    }
}
