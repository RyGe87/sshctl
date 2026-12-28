//! The jump chain of `ProxyJump`.
//!
//! `ProxyJump bastion,jump2` means: connect to `bastion` first, from there to
//! `jump2`, and only then to the host itself. Every hop may be
//! `user@host:port`, and it may just as well be an alias from your own config
//! — in which case *those* settings apply to that hop.
//!
//! Why this lives on its own: without the chain the doctor can only say "no
//! answer". With the chain it can say *which* hop gives out, and that is
//! usually the only thing you want to know.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl Hop {
    /// The way you would type it.
    pub fn label(&self) -> String {
        let mut s = String::new();
        if let Some(u) = &self.user {
            s.push_str(u);
            s.push('@');
        }
        match self.port {
            // Without brackets the port reads as the tail of the address.
            Some(p) if self.host.contains(':') => s.push_str(&format!("[{}]:{p}", self.host)),
            Some(p) => s.push_str(&format!("{}:{p}", self.host)),
            None => s.push_str(&self.host),
        }
        s
    }
}

/// Reads the value of `ProxyJump`. `none` explicitly means: no jump, not even
/// if a more general block does set one. An error names the port that ssh
/// would refuse.
pub fn parse_chain(value: &str) -> Result<Vec<Hop>, String> {
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_hop)
        .collect()
}

fn parse_hop(s: &str) -> Result<Hop, String> {
    // ssh takes the same thing as a URI too; its colon is not the port's.
    let typed = s.strip_prefix("ssh://").unwrap_or(s);
    let (user, rest) = match typed.rsplit_once('@') {
        Some((u, r)) => (Some(u.to_string()), r),
        None => (None, typed),
    };
    // IPv6 in square brackets: [::1]:2222
    let (host, port) =
        if let Some((host, after)) = rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
            (host, after.strip_prefix(':'))
        } else if rest.matches(':').count() == 1 {
            // Only split on exactly one colon: more of them means an IPv6 address
            // without brackets, and by definition that cannot carry a port.
            rest.split_once(':')
                .map_or((rest, None), |(h, p)| (h, Some(p)))
        } else {
            (rest, None)
        };
    // An empty port is no port, to ssh as well; any other that is not a
    // number from 1 to 65535 makes ssh refuse the value.
    let port = match port {
        None | Some("") => None,
        Some(p) => match p.parse() {
            Ok(n) if n > 0 => Some(n),
            _ => return Err(format!("'{p}' in '{s}' is not a port (1-65535)")),
        },
    };
    Ok(Hop {
        user,
        host: host.to_string(),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_hop() {
        let c = parse_chain("bastion").unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].host, "bastion");
        assert_eq!(c[0].user, None);
        assert_eq!(c[0].port, None);
    }

    #[test]
    fn several_hops_in_order() {
        let c = parse_chain("first, second ,third").unwrap();
        assert_eq!(
            c.iter().map(|h| h.host.as_str()).collect::<Vec<_>>(),
            vec!["first", "second", "third"]
        );
    }

    #[test]
    fn user_and_port() {
        let c = parse_chain("admin@bastion.example:2222").unwrap();
        assert_eq!(c[0].user.as_deref(), Some("admin"));
        assert_eq!(c[0].host, "bastion.example");
        assert_eq!(c[0].port, Some(2222));
        assert_eq!(c[0].label(), "admin@bastion.example:2222");
    }

    #[test]
    fn none_explicitly_means_no_jump() {
        assert!(parse_chain("none").unwrap().is_empty());
        assert!(parse_chain("NONE").unwrap().is_empty());
        assert!(parse_chain("").unwrap().is_empty());
    }

    #[test]
    fn ipv6_in_square_brackets() {
        let c = parse_chain("[2001:db8::1]:2222").unwrap();
        assert_eq!(c[0].host, "2001:db8::1");
        assert_eq!(c[0].port, Some(2222));
    }

    #[test]
    fn a_colon_without_digits_is_not_a_port() {
        // An IPv6 address without brackets has no port.
        let c = parse_chain("2001:db8::1").unwrap();
        assert_eq!(c[0].port, None);
        assert!(c[0].host.contains("db8"));
    }

    #[test]
    fn a_label_puts_the_brackets_back_around_ipv6() {
        // Without them `::1:2222` reads as one longer address.
        for typed in ["[2001:db8::1]:2222", "root@[::1]:22", "2001:db8::1"] {
            assert_eq!(parse_chain(typed).unwrap()[0].label(), typed);
        }
    }

    #[test]
    fn a_uri_is_a_hop_like_any_other() {
        let c = parse_chain("ssh://bastion,ssh://root@jump2:2222").unwrap();
        assert_eq!(c[0].label(), "bastion");
        assert_eq!(c[1].label(), "root@jump2:2222");
    }

    #[test]
    fn a_port_ssh_refuses_is_an_error_and_not_port_22() {
        for (typed, part) in [
            ("127.0.0.1:99999", "'99999'"),
            ("ok,bastion:0", "'0'"),
            ("bastion:ssh", "'ssh'"),
            ("[::1]:70000", "'70000'"),
        ] {
            let e = parse_chain(typed).expect_err(typed);
            assert!(e.contains(part), "got {e}");
        }
        // An empty port is no port, to ssh as well.
        assert_eq!(parse_chain("bastion:").unwrap()[0].port, None);
        assert_eq!(parse_chain("bastion:").unwrap()[0].host, "bastion");
    }
}
