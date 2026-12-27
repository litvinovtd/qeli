//! Status-file contract between the Linux outbound client and its supervisor.
pub(crate) const MAX_BYTES: usize = 64 * 1024;

#[cfg(feature = "client")]
pub(crate) fn encode(status: serde_json::Value) -> serde_json::Result<Option<Vec<u8>>> {
    // The supervisor sets this from the same immutable startup config as the
    // attempt ID. Keep it in the snapshot so failed sessions remain diagnosable.
    static PROTO: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    let proto = *PROTO.get_or_init(
        || match std::env::var("QELI_CLIENT_STATUS_PROTO").as_deref() {
            Ok("tcp") => Some("tcp"),
            Ok("udp") => Some("udp"),
            _ => None,
        },
    );
    encode_snapshot(status, proto)
}

#[cfg(feature = "client")]
fn encode_snapshot(
    mut status: serde_json::Value,
    protocol: Option<&str>,
) -> serde_json::Result<Option<Vec<u8>>> {
    if let Some(proto @ ("tcp" | "udp")) = protocol {
        status["wire_proto"] = proto.into();
    }
    let count = status
        .pointer("/stats/peer_direct_peer_count")
        .and_then(serde_json::Value::as_u64);
    let shown = status
        .pointer("/stats/peer_direct_peers")
        .and_then(serde_json::Value::as_array);
    if let (Some(count), Some(shown)) = (count, shown) {
        if count > shown.len() as u64 {
            status["details_truncated"] = true.into();
        }
    }
    let raw = serde_json::to_vec(&status)?;
    if raw.len() <= MAX_BYTES {
        return Ok(Some(raw));
    }
    status["details_truncated"] = true.into();
    // Keep readiness, identity, network summary, totals and error even if the
    // detailed lists no longer fit. The reader always gets a complete JSON record.
    for (parent, key) in [
        ("stats", "peer_direct_peers"),
        ("stats", "tcp_carriers"),
        ("plan", "connection_log"),
        ("plan", "pushed_routes"),
        ("plan", "routes"),
    ] {
        if let Some(object) = status
            .get_mut(parent)
            .and_then(serde_json::Value::as_object_mut)
        {
            object.remove(key);
        }
        let raw = serde_json::to_vec(&status)?;
        if raw.len() <= MAX_BYTES {
            return Ok(Some(raw));
        }
    }
    if let Some(object) = status.as_object_mut() {
        object.remove("stats");
        object.remove("plan");
    }
    let raw = serde_json::to_vec(&status)?;
    Ok((raw.len() <= MAX_BYTES).then_some(raw))
}

#[cfg(feature = "server")]
pub(crate) fn read(path: &str, profile: &str) -> Option<serde_json::Value> {
    let raw = crate::config_source::load_bounded(path, MAX_BYTES as u64)
        .ok()?
        .into_parts()
        .0;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    (value["schema"] == 1
        && value["profile"].as_str() == Some(profile)
        && value["state"].is_string())
    .then_some(value)
}

#[cfg(all(feature = "client", test))]
mod tests {
    use super::*;
    #[test]
    fn large_diagnostics_keep_ready_status_and_totals_within_the_reader_budget() {
        let input = serde_json::json!({
            "schema": 1, "profile": "office", "attempt": "current", "state": "running",
            "plan": {"tunnel_address": "192.0.2.2/24", "routes": vec!["x".repeat(300); 256]},
            "stats": {"peer_direct_peer_count": 400, "peer_direct_peers": vec!["x".repeat(180); 64],
                "rx_bytes": 123}
        });
        let result = encode_snapshot(input, Some("udp")).unwrap().unwrap();
        assert!(result.len() <= MAX_BYTES);
        let value: serde_json::Value = serde_json::from_slice(&result).unwrap();
        assert_eq!(value["state"], "running");
        assert_eq!(value["attempt"], "current");
        assert_eq!(value["wire_proto"], "udp");
        assert_eq!(value["plan"]["tunnel_address"], "192.0.2.2/24");
        assert_eq!(value["stats"]["peer_direct_peer_count"], 400);
        assert_eq!(value["stats"]["rx_bytes"], 123);
        assert_eq!(value["details_truncated"], true);
    }

    #[test]
    fn older_or_invalid_snapshot_transports_are_not_invented() {
        for protocol in [None, Some("other")] {
            let input = serde_json::json!({"state": "running"});
            let value: serde_json::Value =
                serde_json::from_slice(&encode_snapshot(input, protocol).unwrap().unwrap())
                    .unwrap();
            assert!(value.get("wire_proto").is_none());
        }
    }
}
