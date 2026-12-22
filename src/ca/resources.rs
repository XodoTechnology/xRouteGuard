//! Conversion between the textual [`Resources`] model and rpki-rs
//! certificate resource blocks, plus coverage validation.

use crate::error::{Error, Result};
use crate::model::{parse_as_range, parse_prefix, Resources, RoaPrefix};
use rpki::repository::cert::Cert;
use rpki::repository::resources::{self, AsBlock, AsBlocks, Asn, IpBlock, IpBlocks, Prefix};
use rpki::repository::roa::RoaIpAddress;
use std::net::IpAddr;
use std::str::FromStr;

/// Parse one IPv4 resource string into an [`IpBlock`].
/// Accepts CIDR (`10.0.0.0/8`) and address ranges (`10.0.0.1-10.0.0.9`).
pub fn parse_v4_block(s: &str) -> Result<IpBlock> {
    IpBlock::from_v4_str(s)
        .map_err(|e| Error::BadRequest(format!("invalid IPv4 resource {s:?}: {e}")))
}

/// Parse one IPv6 resource string into an [`IpBlock`].
pub fn parse_v6_block(s: &str) -> Result<IpBlock> {
    IpBlock::from_v6_str(s)
        .map_err(|e| Error::BadRequest(format!("invalid IPv6 resource {s:?}: {e}")))
}

/// Parse one AS resource string (`"64500"` or `"64500-64510"`) into an [`AsBlock`].
pub fn parse_as_block(s: &str) -> Result<AsBlock> {
    // Validate with our own parser first for consistent error messages.
    parse_as_range(s).map_err(Error::BadRequest)?;
    AsBlock::from_str(s).map_err(|e| Error::BadRequest(format!("invalid AS resource {s:?}: {e}")))
}

/// Build the IPv4 resource blocks for a certificate from [`Resources`].
pub fn v4_blocks(res: &Resources) -> Result<IpBlocks> {
    let mut b = resources::IpBlocksBuilder::new();
    for s in &res.ipv4 {
        b.push(parse_v4_block(s)?);
    }
    Ok(b.finalize())
}

/// Build the IPv6 resource blocks.
pub fn v6_blocks(res: &Resources) -> Result<IpBlocks> {
    let mut b = resources::IpBlocksBuilder::new();
    for s in &res.ipv6 {
        b.push(parse_v6_block(s)?);
    }
    Ok(b.finalize())
}

/// Build the AS resource blocks.
pub fn as_blocks(res: &Resources) -> Result<AsBlocks> {
    let mut b = resources::AsBlocksBuilder::new();
    for s in &res.asn {
        b.push(parse_as_block(s)?);
    }
    Ok(b.finalize())
}

/// Resources of a parsed certificate, in display form.
pub fn cert_resources(cert: &Cert) -> Resources {
    let mut res = Resources::default();
    // TbsCert accessors via Deref.
    if let Ok(blocks) = cert.v4_resources().clone().to_blocks() {
        for b in blocks.iter() {
            res.ipv4.push(block_to_v4_string(&b));
        }
    }
    if let Ok(blocks) = cert.v6_resources().clone().to_blocks() {
        for b in blocks.iter() {
            res.ipv6.push(block_to_v6_string(&b));
        }
    }
    if let Ok(blocks) = cert.as_resources().clone().to_blocks() {
        for b in blocks.iter() {
            res.asn.push(as_block_to_string(&b));
        }
    }
    res
}

pub(crate) fn block_to_v4_string(b: &IpBlock) -> String {
    match b {
        IpBlock::Prefix(p) => format!("{}/{}", p.to_v4(), p.addr_len()),
        IpBlock::Range(r) => format!("{}-{}", r.min().to_v4(), r.max().to_v4()),
    }
}

pub(crate) fn block_to_v6_string(b: &IpBlock) -> String {
    match b {
        IpBlock::Prefix(p) => format!("{}/{}", p.to_v6(), p.addr_len()),
        IpBlock::Range(r) => format!("{}-{}", r.min().to_v6(), r.max().to_v6()),
    }
}

pub(crate) fn as_block_to_string(b: &AsBlock) -> String {
    match b {
        AsBlock::Id(a) => a.into_u32().to_string(),
        AsBlock::Range(r) => format!("{}-{}", r.min().into_u32(), r.max().into_u32()),
    }
}

/// Convert an rpki [`ResourceSet`] into our textual [`Resources`].
pub fn resource_set_to_resources(set: &rpki::repository::resources::ResourceSet) -> Resources {
    let mut res = Resources::default();
    for b in set.asn().iter() {
        res.asn.push(as_block_to_string(&b));
    }
    for b in set.ipv4().iter() {
        res.ipv4.push(block_to_v4_string(&b));
    }
    for b in set.ipv6().iter() {
        res.ipv6.push(block_to_v6_string(&b));
    }
    res
}

/// Build an rpki [`ResourceSet`] from our textual [`Resources`].
pub fn resources_to_set(res: &Resources) -> Result<rpki::repository::resources::ResourceSet> {
    Ok(rpki::repository::resources::ResourceSet::new(
        as_blocks(res)?,
        rpki::repository::resources::Ipv4Blocks::from(v4_blocks(res)?),
        rpki::repository::resources::Ipv6Blocks::from(v6_blocks(res)?),
    ))
}

/// Check that a ROA (asn + prefixes) is fully covered by the given cert's
/// resources. Returns Err with a human-readable reason.
pub fn check_roa_covered(cert: &Cert, asn: u32, prefixes: &[RoaPrefix]) -> Result<()> {
    let v4 = cert
        .v4_resources()
        .clone()
        .to_blocks()
        .map_err(|_| Error::BadRequest("certificate has inherited IPv4 resources".into()))?;
    let v6 = cert
        .v6_resources()
        .clone()
        .to_blocks()
        .map_err(|_| Error::BadRequest("certificate has inherited IPv6 resources".into()))?;
    let asres = cert
        .as_resources()
        .clone()
        .to_blocks()
        .map_err(|_| Error::BadRequest("certificate has inherited AS resources".into()))?;

    if !asres.contains_asn(Asn::from_u32(asn)) {
        return Err(Error::BadRequest(format!(
            "AS{asn} is not covered by the CA certificate"
        )));
    }

    for p in prefixes {
        let (addr, len) = parse_prefix(&p.prefix).map_err(Error::BadRequest)?;
        // maxLength sanity: must be >= prefix len and within family bounds.
        if let Some(ml) = p.max_length {
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if ml < len || ml > max {
                return Err(Error::BadRequest(format!(
                    "invalid maxLength {ml} for {}",
                    p.prefix
                )));
            }
        }
        let roa_addr = RoaIpAddress::new(prefix_from_ip(addr, len)?, p.max_length);
        let covered = if addr.is_ipv4() { &v4 } else { &v6 };
        if !covered.contains_roa(&roa_addr) {
            return Err(Error::BadRequest(format!(
                "prefix {} is not covered by the CA certificate",
                p.prefix
            )));
        }
    }
    Ok(())
}

/// Check that requested [`Resources`] are covered by a cert's resources.
/// Used before issuing a child certificate.
pub fn check_resources_covered(cert: &Cert, res: &Resources) -> Result<()> {
    let v4 = cert
        .v4_resources()
        .clone()
        .to_blocks()
        .map_err(|_| Error::BadRequest("inherited IPv4 resources".into()))?;
    let v6 = cert
        .v6_resources()
        .clone()
        .to_blocks()
        .map_err(|_| Error::BadRequest("inherited IPv6 resources".into()))?;
    let asres = cert
        .as_resources()
        .clone()
        .to_blocks()
        .map_err(|_| Error::BadRequest("inherited AS resources".into()))?;

    for s in &res.asn {
        // Build AsBlocks for the request and test containment.
        let req = parse_as_block(s)?;
        let req_blocks = AsBlocks::from_iter([req]);
        if !asres.contains(&req_blocks) {
            return Err(Error::BadRequest(format!(
                "AS resource {s} not covered by parent certificate"
            )));
        }
    }

    for (list, blocks, v4flag) in [(&res.ipv4, &v4, true), (&res.ipv6, &v6, false)] {
        for s in list.iter() {
            let blk = if v4flag {
                parse_v4_block(s)?
            } else {
                parse_v6_block(s)?
            };
            if !blocks.contains_block(blk) {
                return Err(Error::BadRequest(format!(
                    "resource {s} not covered by parent certificate"
                )));
            }
        }
    }
    Ok(())
}

/// Build an rpki [`Prefix`] (repository resources) from ip+len.
pub fn prefix_from_ip(addr: IpAddr, len: u8) -> Result<Prefix> {
    // `len` is already validated per-family by `parse_prefix`.
    Ok(Prefix::new(addr, len))
}

/// Whether two resource sets intersect (used for sibling overlap checks).
pub fn resources_intersect(a: &Resources, b: &Resources) -> bool {
    // Conservative syntactic check on prefixes.
    for (la, lb) in [(&a.ipv4, &b.ipv4), (&a.ipv6, &b.ipv6)] {
        for sa in la {
            for sb in lb {
                if let (Ok(pa), Ok(pb)) = (parse_prefix(sa), parse_prefix(sb)) {
                    if prefixes_intersect(pa, pb) {
                        return true;
                    }
                }
            }
        }
    }
    // AS overlap
    for sa in &a.asn {
        let (amin, amax) = match parse_as_range(sa) {
            Ok(v) => v,
            Err(_) => continue,
        };
        for sb in &b.asn {
            let (bmin, bmax) = match parse_as_range(sb) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if amin <= bmax && bmin <= amax {
                return true;
            }
        }
    }
    false
}

fn prefixes_intersect(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    if a.0.is_ipv4() != b.0.is_ipv4() {
        return false;
    }
    let (a_min, a_max) = prefix_range(a);
    let (b_min, b_max) = prefix_range(b);
    a_min <= b_max && b_min <= a_max
}

fn prefix_range((addr, len): (IpAddr, u8)) -> (u128, u128) {
    let bits = match addr {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    };
    let host_bits = if addr.is_ipv4() { 32 - len } else { 128 - len };
    let size = 1u128 << host_bits;
    let mask = !(size - 1);
    let min = bits & mask;
    (min, min + size - 1)
}
