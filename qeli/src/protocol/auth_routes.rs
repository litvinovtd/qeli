//! Bounded route encoding inside an authenticated AuthOK record.

#[cfg(any(feature = "server", test))]
use anyhow::Context;
use anyhow::{bail, ensure, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use ipnet::IpNet;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const ACK: &[u8] = b"AUTH_OK_ACK";
pub(crate) const COMMIT: &[u8] = b"AUTH_OK_COMMITTED";
const V6: u8 = 1;
const GATEWAY: u8 = 2;
const METRIC: u8 = 4;
const MAX_BINARY: usize = crate::transport_core::MAX_ROUTES * (2 + 16 + 16 + 4);

#[cfg(any(feature = "server", test))]
pub(crate) fn encode(routes: &[Value]) -> Result<String> {
    ensure!(
        routes.len() <= crate::transport_core::MAX_ROUTES,
        "too many pushed routes"
    );
    let mut bytes = Vec::new();
    for route in routes {
        let net = route["cidr"]
            .as_str()
            .context("missing route prefix")?
            .parse::<IpNet>()?
            .trunc();
        let addr = net.network();
        let gateway = route
            .get("gateway")
            .map(|gateway| -> Result<IpAddr> {
                gateway
                    .as_str()
                    .context("invalid route gateway")?
                    .parse::<IpAddr>()
                    .map_err(Into::into)
            })
            .transpose()?;
        ensure!(
            gateway.is_none_or(|gateway| gateway.is_ipv4() == addr.is_ipv4()),
            "route gateway uses a different family"
        );
        let metric = route
            .get("metric")
            .map(|metric| {
                u32::try_from(metric.as_u64().context("invalid route metric")?)
                    .context("invalid route metric")
            })
            .transpose()?;
        let flags = (u8::from(addr.is_ipv6()) * V6)
            | (u8::from(gateway.is_some()) * GATEWAY)
            | (u8::from(metric.is_some()) * METRIC);
        bytes.extend([flags, net.prefix_len()]);
        for ip in std::iter::once(addr).chain(gateway) {
            match ip {
                IpAddr::V4(ip) => bytes.extend(ip.octets()),
                IpAddr::V6(ip) => bytes.extend(ip.octets()),
            }
        }
        if let Some(metric) = metric {
            bytes.extend(metric.to_be_bytes());
        }
    }
    Ok(STANDARD_NO_PAD.encode(bytes))
}

pub(crate) fn decode(encoded: &str) -> Result<Value> {
    ensure!(
        encoded.len() <= (MAX_BINARY * 4).div_ceil(3),
        "pushed route batch is too large"
    );
    let bytes = STANDARD_NO_PAD.decode(encoded)?;
    let mut input = bytes.as_slice();
    let mut routes = Vec::new();
    while !input.is_empty() {
        ensure!(
            routes.len() < crate::transport_core::MAX_ROUTES,
            "too many pushed routes"
        );
        let [flags, prefix]: [u8; 2] = read(&mut input)?;
        ensure!(flags & !(V6 | GATEWAY | METRIC) == 0, "invalid route flags");
        let ipv6 = flags & V6 != 0;
        let addr = read_address(&mut input, ipv6)?;
        let mut route = json!({"cidr": IpNet::new(addr, prefix)?.trunc().to_string()});
        if flags & GATEWAY != 0 {
            route["gateway"] = json!(read_address(&mut input, ipv6)?);
        }
        if flags & METRIC != 0 {
            route["metric"] = json!(u32::from_be_bytes(read(&mut input)?));
        }
        routes.push(route);
    }
    Ok(Value::Array(routes))
}

fn read<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let Some((bytes, tail)) = input.split_at_checked(N) else {
        bail!("truncated route batch")
    };
    *input = tail;
    Ok(bytes.try_into().expect("checked route field length"))
}

fn read_address(input: &mut &[u8], ipv6: bool) -> Result<IpAddr> {
    if ipv6 {
        Ok(Ipv6Addr::from(read::<16>(input)?).into())
    } else {
        Ok(Ipv4Addr::from(read::<4>(input)?).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximal_auth_route_batch_round_trips() {
        let routes: Vec<_> = (0..256)
            .map(|i| {
                json!({
                    "cidr": format!("fd80:1234:2345:3456:4567:5678:6789:{:04x}/128", 0x8000 + i),
                    "gateway": "fd81:1234:2345:3456:4567:5678:6789:aaaa",
                    "metric": 4294967295u32,
                })
            })
            .collect();
        let encoded = encode(&routes).unwrap();
        assert_eq!(decode(&encoded).unwrap(), json!(routes));
        assert!(decode(&encoded[..encoded.len() - 3]).is_err());
        assert!(decode(&STANDARD_NO_PAD.encode([0x08, 24, 10, 0, 0, 0])).is_err());
        let dual = vec![
            json!({"cidr": "10.8.0.0/24", "metric": 25}),
            json!({"cidr":"fd00::/64"}),
        ];
        assert_eq!(decode(&encode(&dual).unwrap()).unwrap(), json!(dual));
    }
}
