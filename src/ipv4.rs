use anyhow::{Context, Result};
use roxmltree::Document;
use std::process::Command;

/// Convert a dotted‑decimal netmask (e.g. "255.255.255.0") to a CIDR prefix length.
fn mask_to_prefix(mask: &str) -> Result<u8> {
    let octets: Vec<u8> = mask
        .split('.')
        .map(|s| s.parse::<u8>())
        .collect::<Result<Vec<_>, _>>()
        .context("Invalid netmask format")?;

    if octets.len() != 4 {
        anyhow::bail!("Netmask must have four octets");
    }

    // Combine octets into a u32 (big-endian/network order)
    let mask_u32 = ((octets[0] as u32) << 24)
        | ((octets[1] as u32) << 16)
        | ((octets[2] as u32) << 8)
        | (octets[3] as u32);

    // Check if the 32-bit mask has contiguous 1s from the MSB
    // Valid masks satisfy: mask == 0 || (mask | (mask - 1)) == 0xFFFFFFFF
    if mask_u32 != 0 && (mask_u32 | (mask_u32 - 1)) != 0xFFFF_FFFF {
        anyhow::bail!("Non-contiguous netmask: {}", mask);
    }

    // Count the number of 1 bits for the CIDR prefix length
    Ok(mask_u32.count_ones() as u8)
}

/// Parsed representation of the `<ipv4>` section.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedIpv4 {
    pub dns: Vec<String>,
    pub assigned_addr: Option<String>,
    pub routes: Vec<(String, u8)>, // (ip, prefix)
}

fn add_route(route_addr: &str, gateway_ip: &str, iface: &str) {
    let out = Command::new("/usr/bin/ip")
        .args(&["route", "add", route_addr, "via", gateway_ip, "dev", iface])
        .status();

    match out {
        Ok(s) if s.success() => {
            tracing::info!("Added route for {} via {}", route_addr, iface);
        }
        Ok(s) if s.code() == Some(2) => {
            // "RTNETLINK answers: File exists" – route already present, still ok
            tracing::warn!("Route for {} already exists", route_addr);
        }
        Ok(s) => {
            tracing::error!(
                "Failed to add route for {}: exit {:?}",
                route_addr,
                s.code()
            );
        }
        Err(e) => {
            tracing::error!("Error adding route for {}: {}", route_addr, e);
        }
    }
}

/// Apply the parsed configuration to the system using `ip` commands.
pub fn apply_xml_routes(xml: &str, iface: &str) -> Result<()> {
    let parsed = parse_ipv4(xml)?;

    // Apply DNS servers
    tracing::info!("Assigning DNS servers on {}", iface);

    let out = Command::new("/usr/bin/resolvectl")
        .arg("dns")
        .arg(iface)
        .args(&parsed.dns)
        .output()
        .context(format!("Failed to set DNS on {}.", iface))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        tracing::warn!("Failed to set DNS on {}.", err);
    }

    // Assigned address
    if let Some(ref gateway_ip) = parsed.assigned_addr {
        let gateway_addr = format!("{}/32", gateway_ip);
        tracing::info!("Assigning address {} to interface {}", gateway_addr, iface);

        let out = Command::new("/usr/bin/ip")
            .args(&["addr", "add", &gateway_addr, "dev", iface])
            .output()
            .context("Failed to execute ip addr add")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            tracing::warn!("Failed to add address {}: {}", gateway_ip, err);
        }

        // DNS routes
        for addr in &parsed.dns {
            tracing::info!("Adding DNS server {} for interface {}", addr, iface);
            add_route(&addr, gateway_ip, iface);
        }

        // Split‑tunnel routes
        for (ip, prefix) in &parsed.routes {
            let addr = format!("{}/{}", ip, prefix);
            tracing::info!("Adding split route {} for interface {}", addr, iface);
            add_route(&addr, gateway_ip, iface);
        }
    }

    Ok(())
}

/// Parse the `<ipv4>` XML fragment and return a `ParsedIpv4`.
pub fn parse_ipv4(xml: &str) -> Result<ParsedIpv4> {
    let doc = Document::parse(xml).context("Failed to parse VPN XML")?;
    let mut dns = Vec::new();
    let mut assigned_addr = None;
    let mut routes = Vec::new();

    // DNS entries
    for dns_node in doc.descendants().filter(|n| n.has_tag_name("dns")) {
        if let Some(ip) = dns_node.attribute("ip") {
            dns.push(ip.to_string());
        }
    }

    // Assigned address
    if let Some(assign_node) = doc.descendants().find(|n| n.has_tag_name("assigned-addr")) {
        if let Some(ip) = assign_node.attribute("ipv4") {
            assigned_addr = Some(ip.to_string());
        }
    }

    // Split‑tunnel routes
    if let Some(split_node) = doc
        .descendants()
        .find(|n| n.has_tag_name("split-tunnel-info"))
    {
        for addr_node in split_node.children().filter(|c| c.has_tag_name("addr")) {
            if let (Some(ip), Some(mask)) = (addr_node.attribute("ip"), addr_node.attribute("mask"))
            {
                let prefix = mask_to_prefix(mask)?;
                routes.push((ip.to_string(), prefix));
            }
        }
    }

    Ok(ParsedIpv4 {
        dns,
        assigned_addr,
        routes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_XML: &str = "<?xml version='1.0' encoding='utf-8'?><sslvpn-tunnel ver='1' patch='1'><ipv4><dns ip='2.2.2.2' /><dns ip='8.8.8.8' /><assigned-addr ipv4='123.123.123.123' /><split-tunnel-info><addr ip='172.16.0.0' mask='255.240.0.0' /><addr ip='10.0.0.0' mask='255.0.0.0' /><addr ip='172.31.11.0' mask='255.255.255.0' /></split-tunnel-info></ipv4></sslvpn-tunnel>";

    #[test]
    fn test_parse_ipv4() {
        let parsed = parse_ipv4(SAMPLE_XML).expect("Parsing failed");
        assert_eq!(parsed.dns, vec!["2.2.2.2", "8.8.8.8"]);
        assert_eq!(parsed.assigned_addr, Some("123.123.123.123".to_string()));
        let expected_routes = vec![
            ("172.16.0.0".to_string(), 12),  // 255.240.0.0 -> /12
            ("10.0.0.0".to_string(), 8),     // 255.0.0.0 -> /8
            ("172.31.11.0".to_string(), 24), // 255.255.255.0 -> /24
        ];
        assert_eq!(parsed.routes, expected_routes);
    }
}
