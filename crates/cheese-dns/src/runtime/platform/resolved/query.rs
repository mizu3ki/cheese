use std::{net::IpAddr, sync::Arc};

use crate::{ExchangeOptions, RData, Record, RecordType, ResponseCode, Strategy};
use cheese_rules::MatchContext;
use hickory_proto::{
    rr::DNSClass,
    serialize::binary::{BinEncodable, BinEncoder},
};
use zbus::fdo;

use super::{DnsRuntime, NetworkContext};

type Address = (i32, i32, Vec<u8>);
type ResourceRecord = (i32, u16, u16, Vec<u8>);
type ServiceRecord = (u16, u16, u16, String, Vec<Address>, String);
pub(super) type HostnameReply = (Vec<Address>, String, u64);
pub(super) type RecordReply = (Vec<ResourceRecord>, u64);
pub(super) type ServiceReply = (
    Vec<ServiceRecord>,
    Vec<Vec<u8>>,
    String,
    String,
    String,
    u64,
);

pub(super) struct Resolver {
    runtime: Arc<DnsRuntime>,
    outbounds: Arc<dyn NetworkContext>,
    tag: String,
}

impl Resolver {
    pub fn new(runtime: Arc<DnsRuntime>, outbounds: Arc<dyn NetworkContext>, tag: String) -> Self {
        Self {
            runtime,
            outbounds,
            tag,
        }
    }

    fn context(&self) -> MatchContext<'_> {
        MatchContext {
            inbound: Some(&self.tag),
            protocol: Some("dns"),
            ..Default::default()
        }
    }

    async fn exchange(
        &self,
        name: &str,
        kind: RecordType,
        class: DNSClass,
    ) -> fdo::Result<Vec<Record>> {
        let mut query = crate::named_query(name, kind).map_err(failed)?;
        query.queries[0].set_query_class(class);
        let answer = self
            .runtime
            .exchange(self.outbounds.as_ref(), &query, &self.context())
            .await
            .map_err(failed)?;
        if answer.metadata.response_code != ResponseCode::NoError {
            return Err(fdo::Error::Failed(
                answer.metadata.response_code.to_string(),
            ));
        }
        Ok(answer.answers)
    }

    pub async fn addresses(
        &self,
        index: i32,
        name: &str,
        family: i32,
    ) -> fdo::Result<Vec<Address>> {
        let strategy = match family {
            0 => None,
            2 => Some(Strategy::Ipv4Only),
            10 => Some(Strategy::Ipv6Only),
            _ => {
                return Err(fdo::Error::InvalidArgs(
                    "address family must be AF_UNSPEC, AF_INET, or AF_INET6".into(),
                ));
            }
        };
        let addresses = self
            .runtime
            .lookup(
                self.outbounds.as_ref(),
                name,
                None,
                strategy,
                &self.context(),
                ExchangeOptions::default(),
            )
            .await
            .map_err(failed)?;
        Ok(addresses
            .into_iter()
            .map(|ip| match ip {
                IpAddr::V4(ip) => (index, 2, ip.octets().to_vec()),
                IpAddr::V6(ip) => (index, 10, ip.octets().to_vec()),
            })
            .collect())
    }

    pub async fn reverse(&self, index: i32, ip: IpAddr) -> fdo::Result<(Vec<(i32, String)>, u64)> {
        let name = match ip {
            IpAddr::V4(ip) => {
                let [a, b, c, d] = ip.octets();
                format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
            }
            IpAddr::V6(ip) => {
                let digits = format!("{:032x}", ip.to_bits());
                let labels: String = digits
                    .chars()
                    .rev()
                    .flat_map(|digit| [digit, '.'])
                    .collect();
                format!("{labels}ip6.arpa.")
            }
        };
        let records = self.exchange(&name, RecordType::PTR, DNSClass::IN).await?;
        let names = records
            .into_iter()
            .filter_map(|record| match record.data {
                RData::PTR(target) => Some((index, target.to_ascii())),
                _ => None,
            })
            .collect();
        Ok((names, 0))
    }

    pub async fn records(
        &self,
        index: i32,
        name: &str,
        class: u16,
        kind: u16,
    ) -> fdo::Result<RecordReply> {
        let records = self.exchange(name, kind.into(), class.into()).await?;
        let records = records
            .iter()
            .map(|record| {
                Ok((
                    index,
                    u16::from(record.dns_class),
                    u16::from(record.record_type()),
                    encode(record)?,
                ))
            })
            .collect::<fdo::Result<_>>()?;
        Ok((records, 0))
    }

    pub async fn service(
        &self,
        index: i32,
        name: &str,
        kind: &str,
        domain: &str,
        family: i32,
    ) -> fdo::Result<ServiceReply> {
        let owner = [name, kind, domain]
            .into_iter()
            .map(|part| part.trim_end_matches('.'))
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(".");
        let (srv, txt) = tokio::join!(
            self.exchange(&owner, RecordType::SRV, DNSClass::IN),
            self.exchange(&owner, RecordType::TXT, DNSClass::IN),
        );
        let srv = srv?;
        let mut services = Vec::new();
        for record in &srv {
            let RData::SRV(service) = &record.data else {
                continue;
            };
            let target = service.target.to_ascii();
            let addresses = self
                .addresses(index, &target, family)
                .await
                .unwrap_or_default();
            let cname = srv
                .iter()
                .find_map(|record| {
                    if record.name == service.target
                        && let RData::CNAME(alias) = &record.data
                    {
                        return Some(alias.to_ascii());
                    }
                    None
                })
                .unwrap_or_default();
            services.push((
                service.priority,
                service.weight,
                service.port,
                target,
                addresses,
                cname,
            ));
        }
        let txt = txt
            .unwrap_or_default()
            .iter()
            .filter(|record| record.record_type() == RecordType::TXT)
            .map(encode)
            .collect::<fdo::Result<_>>()?;
        Ok((
            services,
            txt,
            canonical(name),
            canonical(kind),
            canonical(domain),
            0,
        ))
    }

    pub async fn flush(&self) {
        self.runtime.clear_cache().await;
    }
}

pub(super) fn canonical(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.').to_ascii_lowercase())
}

fn encode(record: &Record) -> fdo::Result<Vec<u8>> {
    let mut data = Vec::new();
    record
        .emit(&mut BinEncoder::new(&mut data))
        .map_err(failed)?;
    Ok(data)
}

fn failed(error: impl std::fmt::Display) -> fdo::Error {
    fdo::Error::Failed(error.to_string())
}
