//! Match credentialed HTTPS routes using reqwest's system proxy rules.

use hyper_util::client::proxy::matcher::{Intercept, Matcher};

pub(super) struct SystemProxy {
    matcher: Matcher,
    variables: [Option<ProxyVariable>; 2],
    diagnostic_scope: Matcher,
}

struct ProxyVariable {
    name: &'static str,
    matcher: Matcher,
}

impl SystemProxy {
    pub(super) fn new() -> Self {
        let variables = if std::env::var_os("REQUEST_METHOD").is_some() {
            [None, None]
        } else {
            [
                ProxyVariable::read(["HTTPS_PROXY", "https_proxy"]),
                ProxyVariable::read(["ALL_PROXY", "all_proxy"]),
            ]
        };
        let no_proxy = proxy_env(["NO_PROXY", "no_proxy"]).map(|(_, value)| value);
        // A valid placeholder lets the matcher apply NO_PROXY to malformed settings.
        let diagnostic_scope = Matcher::builder()
            .https("http://localhost")
            .no(no_proxy.unwrap_or_default())
            .build();
        Self {
            matcher: Matcher::from_system(),
            variables,
            diagnostic_scope,
        }
    }

    pub(super) fn intercept(&self, url: &url::Url) -> Result<Option<Intercept>, &'static str> {
        let Ok(uri) = url.as_str().parse() else {
            return Ok(None);
        };
        let proxy = self.matcher.intercept(&uri);
        if proxy.is_some() || self.diagnostic_scope.intercept(&uri).is_none() {
            return Ok(proxy);
        }
        let mut variables = self.variables.iter().flatten();
        match variables.next() {
            Some(first)
                if first.matcher.intercept(&uri).is_none()
                    && variables.all(|var| var.matcher.intercept(&uri).is_none()) =>
            {
                Err(first.name)
            }
            _ => Ok(None),
        }
    }

    pub(super) fn source(&self, url: &url::Url, proxy: &Intercept) -> &'static str {
        let Ok(uri) = url.as_str().parse() else {
            return "system proxy settings";
        };
        self.variables
            .iter()
            .flatten()
            .find(|var| {
                var.matcher.intercept(&uri).is_some_and(|candidate| {
                    candidate.uri() == proxy.uri()
                        && candidate.basic_auth() == proxy.basic_auth()
                        && candidate.raw_auth() == proxy.raw_auth()
                })
            })
            .map_or("system proxy settings", |var| var.name)
    }
}

impl ProxyVariable {
    fn read(names: [&'static str; 2]) -> Option<Self> {
        let (name, value) = proxy_env(names)?;
        if value.is_empty() {
            return None;
        }
        Some(Self {
            name,
            matcher: Matcher::builder().https(value).build(),
        })
    }
}

fn proxy_env(names: [&'static str; 2]) -> Option<(&'static str, String)> {
    names
        .into_iter()
        .find_map(|name| std::env::var(name).ok().map(|value| (name, value)))
}
