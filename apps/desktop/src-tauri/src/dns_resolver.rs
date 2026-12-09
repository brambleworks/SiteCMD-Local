//! Resolve direct HTTP connections through the system and enforce URL policy.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::network_policy::UrlPolicy;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

#[cfg(test)]
type TestLookup = Box<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>>>;

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_LOOKUP: std::cell::RefCell<Option<TestLookup>> = const {
        std::cell::RefCell::new(None)
    };
}

pub(crate) async fn lookup_host(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    #[cfg(test)]
    if let Some(answer) = TEST_LOOKUP.with_borrow(|lookup| lookup.as_ref().map(|f| f(host, port))) {
        return answer;
    }
    tokio::net::lookup_host((host, port))
        .await
        .map(|addresses| addresses.collect())
}

struct PolicyResolver(UrlPolicy);

impl Resolve for PolicyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let policy = self.0;
        Box::pin(async move {
            // Reqwest supplies the request port after resolution.
            let addrs = lookup_host(&host, 0).await?;
            validate_resolved_addrs(&host, &addrs, policy)?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

fn validate_resolved_addrs(
    host: &str,
    addrs: &[SocketAddr],
    policy: UrlPolicy,
) -> Result<(), io::Error> {
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("No address records for '{host}'."),
        ));
    }

    for addr in addrs {
        crate::network_policy::validate_resolved_domain_ip_target(host, addr.ip(), policy)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    }
    Ok(())
}

pub(crate) fn policy_resolver(policy: UrlPolicy) -> Arc<impl Resolve> {
    Arc::new(PolicyResolver(policy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[tokio::test]
    async fn scan_resolver_refuses_a_non_localhost_name_rebinding_to_loopback() {
        let loopback = std::cell::Cell::new(false);
        TEST_LOOKUP.with_borrow_mut(|lookup| {
            *lookup = Some(Box::new(move |_, port| {
                let ip = if loopback.replace(true) {
                    [127, 0, 0, 1]
                } else {
                    [93, 184, 215, 14]
                };
                Ok(vec![(ip, port).into()])
            }));
        });
        let resolver = policy_resolver(UrlPolicy::Scan);
        let hostname = || Name::from_str("changes.example").unwrap();
        let first = resolver.resolve(hostname()).await;
        let rebound = resolver.resolve(hostname()).await;
        let localhost = resolver.resolve(Name::from_str("localhost").unwrap()).await;
        TEST_LOOKUP.with_borrow_mut(|lookup| *lookup = None);
        assert!(first.is_ok());
        let Err(error) = rebound else {
            panic!("a loopback answer for a public hostname was accepted");
        };
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(localhost.is_ok());
    }

    #[tokio::test]
    async fn resolver_refuses_a_private_answer_without_a_cache() {
        let lookups = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = lookups.clone();
        TEST_LOOKUP.with_borrow_mut(|lookup| {
            *lookup = Some(Box::new(move |_, port| {
                let count = counted.get();
                counted.set(count + 1);
                let ip = if count == 0 {
                    [93, 184, 215, 14]
                } else {
                    [10, 0, 0, 1]
                };
                Ok(vec![(ip, port).into()])
            }));
        });
        let resolver = policy_resolver(UrlPolicy::ExternalCallback);
        let name = || Name::from_str("changes.example").unwrap();
        assert!(resolver.resolve(name()).await.is_ok());
        let result = resolver.resolve(name()).await;
        TEST_LOOKUP.with_borrow_mut(|lookup| *lookup = None);
        assert_eq!(
            lookups.get(),
            2,
            "a new connection must get a fresh DNS answer"
        );
        let Err(error) = result else {
            panic!("a private answer was accepted")
        };
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
