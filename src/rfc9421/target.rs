//! The URI that a request was sent to, and the components taken from it
//! (sage-spec `03-rfc9421.md` §2).

use crate::error::{Error, Result};
use crate::rejection::{Reason, Rejection};
use http::Uri;
use std::net::Ipv6Addr;

/// An absolute `http` or `https` URI.
#[derive(Debug)]
pub(super) struct Target {
    pub uri: String,
    /// Length of the scheme.
    scheme: usize,
    /// End of the authority.
    authority: usize,
}

impl Target {
    /// Read a URI as it was sent. It has only the characters of RFC 3986 and
    /// neither user information nor a fragment.
    pub fn parse(uri: String) -> std::result::Result<Self, Rejection> {
        let refuse = |detail| Rejection::new(Reason::Canonicalize, detail);
        if !has_uri_characters(&uri) {
            return Err(refuse("the target URI has a character that no URI has"));
        }
        let (scheme, rest) = uri
            .split_once("://")
            .filter(|(scheme, _)| matches!(*scheme, "http" | "https"))
            .ok_or_else(|| refuse("the target URI is not an absolute http or https URI"))?;
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        if authority.contains(['@', '%', '#']) || path.contains(['#', '[', ']']) {
            return Err(refuse(
                "the target URI has user information, a fragment or a stray character",
            ));
        }
        if !split_port(authority).is_some_and(|(host, _)| is_host(host)) {
            return Err(refuse("the target URI has no host"));
        }
        Ok(Target {
            scheme: scheme.len(),
            authority: scheme.len() + "://".len() + end,
            uri,
        })
    }

    pub fn scheme(&self) -> &str {
        &self.uri[..self.scheme]
    }

    pub fn authority(&self) -> &str {
        &self.uri[self.scheme + "://".len()..self.authority]
    }

    /// `?` and the query, or `?` without one.
    pub fn query(&self) -> &str {
        let path = &self.uri[self.authority..];
        path.find('?').map_or("?", |start| &path[start..])
    }

    /// Whether the authority is the lower-case host, followed by a port only
    /// when it is not the default one of the scheme. A host that ends with a
    /// dot is another spelling of the host without it.
    pub fn has_normal_authority(&self) -> bool {
        let authority = self.authority();
        let Some((host, port)) = split_port(authority) else {
            return false;
        };
        let default = if self.scheme() == "http" { "80" } else { "443" };
        !authority.bytes().any(|b| b.is_ascii_uppercase())
            && !host.ends_with('.')
            && port.is_none_or(|port| {
                port != default
                    && port
                        .parse::<u16>()
                        .is_ok_and(|n| n != 0 && n.to_string() == port)
            })
    }
}

/// Whether `text` is an authority in its normal form, for `https` or `http`.
pub(super) fn is_normal_authority(text: &str) -> bool {
    ["https", "http"].iter().any(|scheme| {
        Target::parse(format!("{scheme}://{text}/"))
            .is_ok_and(|target| target.authority() == text && target.has_normal_authority())
    })
}

/// The host and, when there is a colon after it, the port.
fn split_port(authority: &str) -> Option<(&str, Option<&str>)> {
    let end = match authority.strip_prefix('[') {
        Some(_) => authority.find(']')? + 1,
        None => authority.find(':').unwrap_or(authority.len()),
    };
    let (host, rest) = authority.split_at(end);
    if rest.is_empty() {
        return Some((host, None));
    }
    let port = rest.strip_prefix(':')?;
    port.bytes()
        .all(|b| b.is_ascii_digit())
        .then_some((host, Some(port)))
}

/// A name, or an IPv6 address in brackets.
fn is_host(host: &str) -> bool {
    match host.strip_prefix('[') {
        Some(rest) => rest
            .strip_suffix(']')
            .is_some_and(|address| address.parse::<Ipv6Addr>().is_ok()),
        None => !host.is_empty() && !host.contains(['[', ']']),
    }
}

/// Whether `uri` has only the characters of RFC 3986, and two hexadecimal
/// digits after every `%`.
fn has_uri_characters(uri: &str) -> bool {
    let bytes = uri.as_bytes();
    bytes.iter().enumerate().all(|(i, b)| match b {
        b'%' => bytes
            .get(i + 1..i + 3)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit)),
        b => b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(b),
    })
}

/// The URI that the signer of a received request used: the external origin of
/// this service, such as `https://agent-b.example`, and the path and query as
/// received.
///
/// A server receives only the path and the query. Its external origin is part
/// of its configuration: do not take it from `Host` or from the connection,
/// which a proxy or the sender can change.
///
/// ```
/// use sage_crypto_core::rfc9421::external_uri;
/// let received = "/mcp?id=7".parse().unwrap();
/// let uri = external_uri("https://agent-b.example", &received).unwrap();
/// assert_eq!(uri, "https://agent-b.example/mcp?id=7");
/// ```
pub fn external_uri(origin: &str, received: &Uri) -> Result<Uri> {
    let invalid = || Error::InvalidInput("the origin must be a scheme and a host".into());
    let target = Target::parse(format!("{origin}/")).map_err(|_| invalid())?;
    if target.authority != origin.len() || !target.has_normal_authority() {
        return Err(invalid());
    }
    let path = received
        .path_and_query()
        .filter(|path| path.as_str().starts_with('/'))
        .ok_or_else(|| Error::InvalidInput("the request has no path".into()))?;
    format!("{origin}{path}")
        .parse()
        .map_err(|_| Error::InvalidInput("the request path is not a URI path".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(uri: &str) -> std::result::Result<Target, Rejection> {
        Target::parse(uri.to_owned())
    }

    #[test]
    fn the_parts_of_a_target_are_as_sent() {
        for (uri, scheme, authority, query) in [
            (
                "https://a.example/x?y=1&y=2",
                "https",
                "a.example",
                "?y=1&y=2",
            ),
            ("http://a.example:8080/", "http", "a.example:8080", "?"),
            ("https://a.example", "https", "a.example", "?"),
            ("https://a.example?", "https", "a.example", "?"),
            (
                "https://a.example/a%2Fb?c?d/e",
                "https",
                "a.example",
                "?c?d/e",
            ),
            ("https://[::1]:8443/", "https", "[::1]:8443", "?"),
            (
                "https://[2001:db8::ffff:192.0.2.1]/",
                "https",
                "[2001:db8::ffff:192.0.2.1]",
                "?",
            ),
        ] {
            let target = parse(uri).unwrap();
            assert_eq!(target.uri, uri);
            assert_eq!(
                (target.scheme(), target.authority(), target.query()),
                (scheme, authority, query)
            );
        }
    }

    #[test]
    fn other_text_is_not_a_target() {
        for uri in [
            "",
            "/mcp",
            "a.example/mcp",
            "HTTPS://a.example/",
            "ftp://a.example/",
            "https:/a.example/",
            "https:///mcp",
            "https://:443/",
            "https://user@a.example/",
            "https://a%2eexample/",
            "https://a.example#x",
            "https://a.example/#x",
            "https://a.example/[",
            "https://a.example/?]",
            "https://a[b/",
            "https://[::1/",
            "https://[]/",
            "https://[[::1]/",
            "https://[::1]8/",
            "https://[a.example]/",
            "https://[192.0.2.1]/",
            "https://[v1.a]/",
            "https://[1:2:3]/",
            "https://[::1::]/",
            "https://[::12345]/",
            "https://a.example:80a/",
            "https://a:1:2/",
            "https://a.example/%",
            "https://a.example/%2",
            "https://a.example/%2g",
            "https://a.example/a b",
            "https://a.example/é",
            "https://a.example/\"",
            "https://a.example/a\nb",
        ] {
            assert_eq!(
                parse(uri).map_err(|e| e.reason()).unwrap_err(),
                Reason::Canonicalize,
                "{uri:?}"
            );
        }
    }

    #[test]
    fn an_authority_has_one_normal_form() {
        for (uri, normal) in [
            ("https://a.example/", true),
            ("https://a.example:80/", true),
            ("https://a.example:65535/", true),
            ("http://a.example:443/", true),
            ("https://[::1]/", true),
            ("https://[::1]:8443/", true),
            ("https://a.example:443/", false),
            ("http://a.example:80/", false),
            ("https://[::1]:443/", false),
            ("https://A.example/", false),
            ("https://[::A]/", false),
            ("https://a.example./", false),
            ("https://a.example.:8443/", false),
            ("https://a.example:/", false),
            ("https://a.example:0/", false),
            ("https://a.example:08443/", false),
            ("https://a.example:0443/", false),
            ("https://a.example:65536/", false),
        ] {
            assert_eq!(parse(uri).unwrap().has_normal_authority(), normal, "{uri}");
        }
    }

    #[test]
    fn the_external_uri_is_the_origin_and_the_received_path() {
        let external = |origin: &str, received: &str| {
            external_uri(origin, &received.parse().unwrap()).map(|uri| uri.to_string())
        };
        for received in ["/a%2Fb?c=1", "https://10.0.0.1:8080/a%2Fb?c=1"] {
            assert_eq!(
                external("https://a.example:8443", received).unwrap(),
                "https://a.example:8443/a%2Fb?c=1"
            );
        }
        for origin in [
            "",
            "a.example",
            "https://",
            "https://a.example/",
            "https://a.example/base",
            "https://a.example?x",
            "https://A.example",
            "https://a.example:443",
            "https://u@a.example",
        ] {
            assert!(external(origin, "/").is_err(), "{origin}");
        }
        assert!(external("https://a.example", "*").is_err());
        assert!(external("https://a.example", "a.example:443").is_err());
    }
}
