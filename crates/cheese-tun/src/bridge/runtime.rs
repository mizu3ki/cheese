use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
};

use tokio::sync::mpsc;

use super::{Options, flow::Flows, frame, icmp::ErrorPacket, rewrite};

/// Native bridge forwarding IP packets through an owned TUN device and kernel NAT.
pub struct Bridge {
    settings: super::kernel::Kernel,
    device: tun_rs::AsyncDevice,
    guest: [IpAddr; 2],
    flows: Mutex<Flows>,
}

impl Bridge {
    /// Creates a native egress adapter and installs scoped forwarding and NAT rules.
    pub fn bind(config: &Options, instance: u32) -> io::Result<Self> {
        if instance >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at most 64 bridge adapters are supported",
            ));
        }
        let suffix = u8::try_from(instance).unwrap() * 4;
        let ipv4 = Ipv4Addr::new(198, 19, 255, suffix + 1);
        let ipv6 =
            Ipv6Addr::from(0xfd90_6368_6565_7365_0000_0000_0000_0001_u128 + u128::from(suffix));
        let guest = [
            Ipv4Addr::from(ipv4.to_bits() + 1).into(),
            Ipv6Addr::from(ipv6.to_bits() + 1).into(),
        ];
        let mut builder = tun_rs::DeviceBuilder::new()
            .ipv4(ipv4, 30, None)
            .ipv6(ipv6, 126);
        #[cfg(target_os = "linux")]
        {
            let name = format!("{}{instance}", config.name.as_deref().unwrap_or("bridge"));
            builder = builder.name(&name);
        }
        #[cfg(target_os = "macos")]
        {
            builder = builder.mtu(1400);
        }
        let device = builder.build_async()?;
        let name = device.name()?;
        let settings = super::kernel::Kernel::install(config, instance, &name, guest)?;
        Ok(Self {
            device,
            guest,
            flows: Mutex::default(),
            settings,
        })
    }

    /// Reads forwarded replies and sends them back to the originating capture interface.
    pub async fn serve(&self, stop: impl Future<Output = ()>) -> io::Result<()> {
        let _settings = &self.settings;
        tokio::pin!(stop);
        let mut bytes = vec![0; 65_575];
        loop {
            tokio::select! {
                () = &mut stop => return Ok(()),
                size = self.device.recv(&mut bytes) => {
                    let bytes = &mut bytes[..size?];
                    if let Some(sink) = self.flows.lock().unwrap().translate_reply(bytes)? {
                        let _ = sink.try_send(bytes.to_vec());
                    }
                }
            }
        }
    }

    /// Injects an IP packet into the kernel forwarding path.
    pub async fn forward(
        &self,
        bytes: &[u8],
        target: SocketAddr,
        reply: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        if let Some(error) = ErrorPacket::parse(bytes) {
            if target.is_ipv4() != error.quote().endpoints.source.is_ipv4() {
                return Ok(());
            }
            let guest = self.guest[usize::from(target.is_ipv6())];
            let transferred = self
                .flows
                .lock()
                .unwrap()
                .forward_error(&error, bytes, guest, target);
            if let Some(packet) = transferred {
                return crate::send_packet(&self.device, &packet).await;
            }
            return Ok(());
        }
        let Some(frame) = frame(bytes) else {
            return Ok(());
        };
        if frame.reply || target.is_ipv4() != frame.endpoints.destination.is_ipv4() {
            return Ok(());
        }
        let guest = self.guest[usize::from(target.is_ipv6())];
        let local =
            self.flows
                .lock()
                .unwrap()
                .remember(&frame, guest, target, reply, 32768..=u16::MAX)?;
        let mut bytes = bytes.to_vec();
        if target != frame.endpoints.destination {
            rewrite(&mut bytes, &frame, target, false)?;
        }
        rewrite(&mut bytes, &frame, local, true)?;
        crate::send_packet(&self.device, &bytes).await
    }
}

#[cfg(target_os = "linux")]
pub(super) fn command(tool: &str, arguments: &[&str]) -> io::Result<()> {
    let output = std::process::Command::new(tool).args(arguments).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    }
}
