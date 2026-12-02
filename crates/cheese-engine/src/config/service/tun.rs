use std::{net::IpAddr, time::Duration};

use cheese_transport::inbound::{NatBehavior, UdpNat};
use ipnet::IpNet;
use serde::Deserialize;

use super::{DecodeResult, OneOrMany, invalid, present};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    interface_name: Option<String>,
    address: Option<OneOrMany<IpNet>>,
    mtu: Option<u16>,
    udp_nat_max: Option<usize>,
    udp_mapping: Option<NatBehavior>,
    udp_filtering: Option<NatBehavior>,
    auto_route: Option<bool>,
    auto_redirect: Option<bool>,
    exclude_mptcp: Option<bool>,
    strict_route: Option<bool>,
    iproute2_table_index: Option<u32>,
    iproute2_rule_index: Option<u32>,
    auto_redirect_input_mark: Option<super::socket::Mark>,
    auto_redirect_output_mark: Option<super::socket::Mark>,
    auto_redirect_reset_mark: Option<super::socket::Mark>,
    auto_redirect_nfqueue: Option<u16>,
    auto_redirect_iproute2_fallback_rule_index: Option<u32>,
    include_interface: Option<OneOrMany<String>>,
    exclude_interface: Option<OneOrMany<String>>,
    include_uid: Option<OneOrMany<u32>>,
    exclude_uid: Option<OneOrMany<u32>>,
    include_uid_range: Option<OneOrMany<String>>,
    exclude_uid_range: Option<OneOrMany<String>>,
    include_mac_address: Option<OneOrMany<String>>,
    exclude_mac_address: Option<OneOrMany<String>>,
    dns_mode: Option<DnsMode>,
    dns_address: Option<OneOrMany<IpAddr>>,
    loopback_address: Option<OneOrMany<IpAddr>>,
    route_address: Option<OneOrMany<IpNet>>,
    route_address_set: Option<OneOrMany<String>>,
    route_exclude_address_set: Option<OneOrMany<String>>,
    route_exclude_address: Option<OneOrMany<IpNet>>,
    #[serde(rename = "stack")]
    _stack: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum DnsMode {
    Disabled,
    Native,
    Hijack,
}

impl Input {
    pub(super) fn build(
        mut self,
        path: &str,
        udp_timeout: Option<Duration>,
    ) -> DecodeResult<cheese_tun::Options> {
        let addresses = OneOrMany::into_vec(self.address.take());
        if addresses.is_empty() {
            return Err(invalid(format!(
                "{path}.address: at least one interface prefix is required"
            )));
        }
        if self.mtu == Some(0) {
            return Err(invalid(format!("{path}.mtu: expected a positive link MTU")));
        }
        let auto_route = self.auto_route.unwrap_or(false);
        let mode = match self.dns_mode {
            Some(DnsMode::Native) => cheese_tun::DnsMode::Native,
            Some(DnsMode::Hijack) => cheese_tun::DnsMode::Hijack,
            Some(DnsMode::Disabled) => cheese_tun::DnsMode::Disabled,
            None if auto_route => cheese_tun::DnsMode::Hijack,
            None => cheese_tun::DnsMode::Disabled,
        };
        let redirect = self.redirect(path, auto_route)?;
        Ok(cheese_tun::Options {
            name: present(self.interface_name),
            addresses,
            mtu: self.mtu,
            auto_route,
            redirect,
            dns: cheese_tun::Dns {
                mode,
                addresses: OneOrMany::into_vec(self.dns_address),
            },
            loopback: OneOrMany::into_vec(self.loopback_address),
            include: OneOrMany::into_vec(self.route_address),
            include_sets: OneOrMany::into_vec(self.route_address_set),
            exclude_sets: OneOrMany::into_vec(self.route_exclude_address_set),
            exclude: OneOrMany::into_vec(self.route_exclude_address),
            udp_timeout,
            udp_nat_max: nat_limit(self.udp_nat_max),
            udp_nat: UdpNat {
                mapping: self.udp_mapping.unwrap_or_default(),
                filtering: self.udp_filtering.unwrap_or_default(),
            },
        })
    }

    fn redirect(
        &mut self,
        path: &str,
        auto_route: bool,
    ) -> DecodeResult<cheese_tun::RedirectOptions> {
        let mut redirect = self.redirect_filters(path)?;
        let custom_marks = self.auto_redirect_input_mark.is_some()
            || self.auto_redirect_output_mark.is_some()
            || self.auto_redirect_reset_mark.is_some();
        for (input, target, field) in [
            (
                self.auto_redirect_input_mark.take(),
                &mut redirect.input_mark,
                "auto_redirect_input_mark",
            ),
            (
                self.auto_redirect_output_mark.take(),
                &mut redirect.output_mark,
                "auto_redirect_output_mark",
            ),
            (
                self.auto_redirect_reset_mark.take(),
                &mut redirect.reset_mark,
                "auto_redirect_reset_mark",
            ),
        ] {
            if let Some(value) = input
                .map(|input| input.build(&format!("{path}.{field}")))
                .transpose()?
                .flatten()
            {
                *target = value;
            }
        }
        redirect.queue = self
            .auto_redirect_nfqueue
            .or_else(|| self.auto_redirect.unwrap_or(false).then_some(100));
        redirect.exclude_mptcp = self.exclude_mptcp.unwrap_or(false);
        let linux_policy = self.auto_redirect.unwrap_or_default()
            || redirect.exclude_mptcp
            || custom_marks
            || self.iproute2_table_index.is_some()
            || self.iproute2_rule_index.is_some()
            || self.auto_redirect_iproute2_fallback_rule_index.is_some()
            || redirect.queue.is_some()
            || !redirect.include_interface.is_empty()
            || !redirect.exclude_interface.is_empty()
            || !redirect.include_uid.is_empty()
            || !redirect.exclude_uid.is_empty()
            || !redirect.include_mac.is_empty()
            || !redirect.exclude_mac.is_empty();
        redirect.enabled = linux_policy || (cfg!(target_os = "linux") && redirect.strict);
        if redirect.enabled && !(auto_route && cfg!(target_os = "linux")) {
            return Err(invalid(format!(
                "{path}: policy routing requires Linux with auto_route enabled"
            )));
        }
        if redirect.strict && !(auto_route && (cfg!(windows) || cfg!(target_os = "linux"))) {
            return Err(invalid(format!(
                "{path}.strict_route: requires Linux or Windows with auto_route enabled"
            )));
        }
        if redirect.enabled
            && (matches!(redirect.table_index, 0 | 253..=255)
                || !(1..32765).contains(&redirect.rule_index)
                || redirect.input_mark == redirect.output_mark
                || redirect.input_mark == redirect.reset_mark
                || redirect.output_mark == redirect.reset_mark)
        {
            return Err(invalid(format!(
                "{path}: invalid policy table, priority or overlapping packet marks"
            )));
        }
        Ok(redirect)
    }
    fn redirect_filters(&mut self, path: &str) -> DecodeResult<cheese_tun::RedirectOptions> {
        let defaults = cheese_tun::RedirectOptions::default();
        Ok(cheese_tun::RedirectOptions {
            strict: self.strict_route.unwrap_or_default(),
            include_interface: OneOrMany::into_vec(self.include_interface.take()),
            exclude_interface: OneOrMany::into_vec(self.exclude_interface.take()),
            include_uid: uid_ranges(
                self.include_uid.take(),
                self.include_uid_range.take(),
                path,
                "include_uid_range",
            )?,
            exclude_uid: uid_ranges(
                self.exclude_uid.take(),
                self.exclude_uid_range.take(),
                path,
                "exclude_uid_range",
            )?,
            include_mac: macs(self.include_mac_address.take(), path, "include_mac_address")?,
            exclude_mac: macs(self.exclude_mac_address.take(), path, "exclude_mac_address")?,
            table_index: self.iproute2_table_index.unwrap_or(defaults.table_index),
            rule_index: self.iproute2_rule_index.unwrap_or(defaults.rule_index),
            fallback_index: self
                .auto_redirect_iproute2_fallback_rule_index
                .unwrap_or(defaults.fallback_index),
            ..defaults
        })
    }
}

fn uid_ranges(
    singles: Option<OneOrMany<u32>>,
    ranges: Option<OneOrMany<String>>,
    path: &str,
    field: &str,
) -> DecodeResult<Vec<(u32, u32)>> {
    let mut parsed: Vec<_> = OneOrMany::into_vec(singles)
        .into_iter()
        .map(|uid| (uid, uid))
        .collect();
    for range in OneOrMany::into_vec(ranges) {
        let bounds = range
            .split_once(':')
            .or_else(|| range.split_once('-'))
            .and_then(|(lo, hi)| Some((lo.parse().ok()?, hi.parse().ok()?)));
        let (lo, hi) = bounds
            .filter(|(lo, hi)| lo <= hi)
            .ok_or_else(|| invalid(format!("{path}.{field}: invalid range {range:?}")))?;
        parsed.push((lo, hi));
    }
    Ok(parsed)
}

fn macs(values: Option<OneOrMany<String>>, path: &str, field: &str) -> DecodeResult<Vec<[u8; 6]>> {
    OneOrMany::into_vec(values)
        .into_iter()
        .map(|mac| {
            mac.split(':')
                .map(|byte| u8::from_str_radix(byte, 16))
                .collect::<Result<Vec<_>, _>>()
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| invalid(format!("{path}.{field}: invalid EUI-48 address {mac:?}")))
        })
        .collect()
}

pub(super) fn nat_limit(limit: Option<usize>) -> std::num::NonZeroUsize {
    limit
        .and_then(std::num::NonZeroUsize::new)
        .unwrap_or_else(|| std::num::NonZeroUsize::new(4096).unwrap())
}
