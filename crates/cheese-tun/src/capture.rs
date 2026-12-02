use std::io;

use cheese_platform::InstalledRoutes;
use tokio::sync::watch;

use crate::{Inbound, Options, RoutePrefixes};

pub(super) struct Capture {
    routes: Option<InstalledRoutes>,
    #[cfg(target_os = "linux")]
    pub(super) queue: Option<tokio::io::unix::AsyncFd<nfq::Queue>>,
    #[cfg(target_os = "linux")]
    policy: Option<crate::redirect::Rules>,
    #[cfg(windows)]
    _strict: Option<crate::strict::Strict>,
}

impl Capture {
    pub(super) fn install(
        inbound: &Inbound,
        updates: Option<&watch::Receiver<RoutePrefixes>>,
    ) -> io::Result<Self> {
        let current = updates
            .map(|routes| routes.borrow().clone())
            .unwrap_or_default();
        let prefixes = inbound.options.routes_with(&current);
        let name = &inbound.name;
        let namespace = inbound.namespace.as_deref();
        let options = &inbound.options;
        #[cfg(target_os = "linux")]
        let queue = options
            .redirect
            .queue
            .map(|number| crate::queue::bind(number, namespace))
            .transpose()?;
        #[cfg(target_os = "linux")]
        let policy = (options.auto_route && options.redirect.enabled)
            .then(|| crate::redirect::Rules::install(name, options, &prefixes, namespace))
            .transpose()?;
        let routes = if !options.auto_route
            || (prefixes.is_empty() && updates.is_none())
            || cfg!(target_os = "linux") && options.redirect.enabled
        {
            None
        } else if let Some(namespace) = namespace {
            Some(cheese_platform::namespace::enter(namespace, || {
                InstalledRoutes::install(name, prefixes)
            })?)
        } else {
            Some(InstalledRoutes::install(name, prefixes)?)
        };
        Ok(Self {
            routes,
            #[cfg(target_os = "linux")]
            queue,
            #[cfg(target_os = "linux")]
            policy,
            #[cfg(windows)]
            _strict: crate::strict::Strict::install(name, options)?,
        })
    }

    pub(super) async fn update_routes(
        &mut self,
        name: &str,
        options: &Options,
        updates: Option<watch::Receiver<RoutePrefixes>>,
    ) -> io::Result<()> {
        #[cfg(not(target_os = "linux"))]
        let _ = name;
        if let Some(mut updates) = updates {
            while updates.changed().await.is_ok() {
                let prefixes = options.routes_with(&updates.borrow_and_update());
                #[cfg(target_os = "linux")]
                if let Some(policy) = &mut self.policy
                    && let Err(error) = policy.replace(name, options, &prefixes)
                {
                    tracing::warn!(%error, "refresh TUN policy routes");
                }
                if let Some(routes) = &mut self.routes
                    && let Err(error) = routes.replace(prefixes)
                {
                    tracing::warn!(%error, "refresh TUN capture routes");
                }
            }
        }
        std::future::pending().await
    }
}
