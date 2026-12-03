use std::net::{Ipv4Addr, Ipv6Addr};

/// Every DNS record type the Porkbun API accepts for `/dns/create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Alias,
    Txt,
    Mx,
    Ns,
    Srv,
    Caa,
    Tlsa,
    Sshfp,
    Https,
    Svcb,
    Ds,
    Smimea,
    Openpgpkey,
}

impl RecordType {
    pub const ALL: [RecordType; 16] = [
        Self::A,
        Self::Aaaa,
        Self::Cname,
        Self::Alias,
        Self::Txt,
        Self::Mx,
        Self::Ns,
        Self::Srv,
        Self::Caa,
        Self::Tlsa,
        Self::Sshfp,
        Self::Https,
        Self::Svcb,
        Self::Ds,
        Self::Smimea,
        Self::Openpgpkey,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Alias => "ALIAS",
            Self::Txt => "TXT",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
            Self::Tlsa => "TLSA",
            Self::Sshfp => "SSHFP",
            Self::Https => "HTTPS",
            Self::Svcb => "SVCB",
            Self::Ds => "DS",
            Self::Smimea => "SMIMEA",
            Self::Openpgpkey => "OPENPGPKEY",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::A => "Address (IPv4)",
            Self::Aaaa => "Address (IPv6)",
            Self::Cname => "Canonical name",
            Self::Alias => "Alias (apex-friendly)",
            Self::Txt => "Text",
            Self::Mx => "Mail exchange",
            Self::Ns => "Nameserver",
            Self::Srv => "Service",
            Self::Caa => "Certificate authority authorization",
            Self::Tlsa => "TLS certificate association",
            Self::Sshfp => "SSH fingerprint",
            Self::Https => "HTTPS service binding",
            Self::Svcb => "Service binding",
            Self::Ds => "Delegation signer",
            Self::Smimea => "S/MIME certificate association",
            Self::Openpgpkey => "OpenPGP public key",
        }
    }

    pub fn content_hint(self) -> &'static str {
        match self {
            Self::A => "203.0.113.10",
            Self::Aaaa => "2001:db8::1",
            Self::Cname => "target.example.com",
            Self::Alias => "target.example.com",
            Self::Txt => "v=spf1 include:example.com ~all",
            Self::Mx => "mail.example.com",
            Self::Ns => "ns1.example.com",
            Self::Srv => "5 443 server.example.com",
            Self::Caa => "0 issue letsencrypt.org",
            Self::Tlsa => "3 1 1 <hex certificate data>",
            Self::Sshfp => "4 2 <hex fingerprint>",
            Self::Https => "1 . alpn=h2,h3",
            Self::Svcb => "1 . alpn=h2,h3",
            Self::Ds => "12345 13 2 <hex digest>",
            Self::Smimea => "3 1 1 <hex certificate data>",
            Self::Openpgpkey => "<base64 public key>",
        }
    }

    pub fn needs_priority(self) -> bool {
        matches!(self, Self::Mx | Self::Srv)
    }

    pub fn from_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "A" => Some(Self::A),
            "AAAA" => Some(Self::Aaaa),
            "CNAME" => Some(Self::Cname),
            "ALIAS" => Some(Self::Alias),
            "TXT" => Some(Self::Txt),
            "MX" => Some(Self::Mx),
            "NS" => Some(Self::Ns),
            "SRV" => Some(Self::Srv),
            "CAA" => Some(Self::Caa),
            "TLSA" => Some(Self::Tlsa),
            "SSHFP" => Some(Self::Sshfp),
            "HTTPS" => Some(Self::Https),
            "SVCB" => Some(Self::Svcb),
            "DS" => Some(Self::Ds),
            "SMIMEA" => Some(Self::Smimea),
            "OPENPGPKEY" => Some(Self::Openpgpkey),
            _ => None,
        }
    }

    pub fn validate_content(self, value: &str) -> Result<(), String> {
        let value = value.trim();
        if value.is_empty() {
            return Err("Answer cannot be empty".to_string());
        }

        match self {
            Self::A => value
                .parse::<Ipv4Addr>()
                .map(|_| ())
                .map_err(|_| "A records need an IPv4 address, e.g. 203.0.113.10".to_string()),
            Self::Aaaa => value
                .parse::<Ipv6Addr>()
                .map(|_| ())
                .map_err(|_| "AAAA records need an IPv6 address, e.g. 2001:db8::1".to_string()),
            Self::Cname | Self::Alias | Self::Ns | Self::Mx => {
                if value.split_whitespace().count() != 1 {
                    return Err("This record needs a single hostname".to_string());
                }
                if !value.contains('.') {
                    return Err(
                        "Use a fully-qualified hostname, e.g. target.example.com".to_string()
                    );
                }
                Ok(())
            }
            Self::Txt => Ok(()),
            Self::Srv => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 3 {
                    return Err(
                        "SRV answer must be `weight port target`, e.g. `5 443 server.example.com`"
                            .to_string(),
                    );
                }
                parts[0]
                    .parse::<u16>()
                    .map_err(|_| "SRV weight must be a number from 0 to 65535".to_string())?;
                parts[1]
                    .parse::<u16>()
                    .map_err(|_| "SRV port must be a number from 0 to 65535".to_string())?;
                Ok(())
            }
            Self::Caa => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() < 3 {
                    return Err(
                        "CAA answer must be `flags tag value`, e.g. `0 issue letsencrypt.org`"
                            .to_string(),
                    );
                }
                parts[0]
                    .parse::<u8>()
                    .map_err(|_| "CAA flags must be a number from 0 to 255".to_string())?;
                let tag = parts[1].to_ascii_lowercase();
                if !matches!(tag.as_str(), "issue" | "issuewild" | "iodef") {
                    return Err("CAA tag must be issue, issuewild, or iodef".to_string());
                }
                Ok(())
            }
            Self::Tlsa | Self::Smimea => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 4 {
                    return Err(
                        "Answer must be `usage selector matching-type certificate-data`"
                            .to_string(),
                    );
                }
                for (index, label) in ["usage", "selector", "matching type"].iter().enumerate() {
                    parts[index]
                        .parse::<u8>()
                        .map_err(|_| format!("{label} must be a number from 0 to 255"))?;
                }
                if !parts[3].chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("Certificate data must be hexadecimal".to_string());
                }
                Ok(())
            }
            Self::Sshfp => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 3 {
                    return Err(
                        "SSHFP answer must be `algorithm fingerprint-type fingerprint`".to_string(),
                    );
                }
                parts[0]
                    .parse::<u8>()
                    .map_err(|_| "SSHFP algorithm must be a number from 0 to 255".to_string())?;
                parts[1].parse::<u8>().map_err(|_| {
                    "SSHFP fingerprint type must be a number from 0 to 255".to_string()
                })?;
                if !parts[2].chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("SSHFP fingerprint must be hexadecimal".to_string());
                }
                Ok(())
            }
            Self::Https | Self::Svcb => {
                let mut parts = value.split_whitespace();
                let Some(priority) = parts.next() else {
                    return Err("Answer must start with a priority".to_string());
                };
                priority
                    .parse::<u16>()
                    .map_err(|_| "Priority must be a number from 0 to 65535".to_string())?;
                if parts.next().is_none() {
                    return Err("Answer must be `priority target [params]`".to_string());
                }
                Ok(())
            }
            Self::Ds => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 4 {
                    return Err(
                        "DS answer must be `keytag algorithm digest-type digest`".to_string()
                    );
                }
                parts[0]
                    .parse::<u16>()
                    .map_err(|_| "DS key tag must be a number from 0 to 65535".to_string())?;
                parts[1]
                    .parse::<u8>()
                    .map_err(|_| "DS algorithm must be a number from 0 to 255".to_string())?;
                parts[2]
                    .parse::<u8>()
                    .map_err(|_| "DS digest type must be a number from 0 to 255".to_string())?;
                if !parts[3].chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("DS digest must be hexadecimal".to_string());
                }
                Ok(())
            }
            Self::Openpgpkey => {
                if !value.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '+' | '/' | '=' | '-' | '_')
                        || c.is_whitespace()
                }) {
                    return Err("OPENPGPKEY answer must be base64".to_string());
                }
                Ok(())
            }
        }
    }
}

/// Convert a host field to the subdomain-only form Porkbun expects.
///
/// `@`, the bare domain, and a fully-qualified name are all accepted; the
/// domain suffix is stripped so `www.example.com` becomes `www`.
pub fn normalize_host(input: &str, domain: &str) -> String {
    let host = input.trim().trim_end_matches('.');
    if host == "@" {
        return String::new();
    }

    let domain = domain.trim().trim_end_matches('.');
    if host.eq_ignore_ascii_case(domain) {
        return String::new();
    }

    let suffix = format!(".{domain}");
    if host.len() > suffix.len()
        && let Some(tail) = host.get(host.len() - suffix.len()..)
        && tail.eq_ignore_ascii_case(&suffix)
    {
        return host[..host.len() - suffix.len()].to_string();
    }

    host.to_string()
}

pub fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Ok(());
    }
    if host.len() > 253 {
        return Err("Host is too long (max 253 characters)".to_string());
    }
    if host.chars().any(char::is_whitespace) {
        return Err("Host cannot contain spaces".to_string());
    }
    if host.contains('/') || host.contains(':') {
        return Err("Host cannot contain `/` or `:`".to_string());
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err("Host cannot start or end with a dot".to_string());
    }
    if host.split('.').any(|label| label.is_empty()) {
        return Err("Host contains an empty label".to_string());
    }
    if host
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '*' | '.')))
    {
        return Err(
            "Host contains an invalid character (use letters, digits, `-`, `_`, `*`, or `.`)"
                .to_string(),
        );
    }
    Ok(())
}

/// Display a fully-qualified record name relative to its zone.
pub fn relative_name(name: &str, domain: &str) -> String {
    let name = name.trim_end_matches('.');
    let domain = domain.trim_end_matches('.');
    if name.eq_ignore_ascii_case(domain) {
        return "@".to_string();
    }

    let suffix = format!(".{domain}");
    if name.len() > suffix.len()
        && let Some(tail) = name.get(name.len() - suffix.len()..)
        && tail.eq_ignore_ascii_case(&suffix)
    {
        return name[..name.len() - suffix.len()].to_string();
    }

    name.to_string()
}

pub fn parse_ttl(input: &str, default: u32) -> Result<u32, String> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(default);
    }
    input
        .parse::<u32>()
        .map_err(|_| "TTL must be a whole number of seconds".to_string())
}

pub fn parse_prio(input: &str, default: u16) -> Result<u16, String> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(default);
    }
    input
        .parse::<u16>()
        .map_err(|_| "Priority must be a number from 0 to 65535".to_string())
}

/// A single-line text input with a character-based cursor.
#[derive(Debug, Clone, Default)]
pub struct TextField {
    pub value: String,
    pub cursor: usize,
}

impl TextField {
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        let cursor = value.chars().count();
        Self { value, cursor }
    }

    pub fn insert(&mut self, c: char) {
        let index = self.byte_index();
        self.value.insert(index, c);
        self.cursor += 1;
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let start = self.byte_index_at(self.cursor - 1);
        let end = self.byte_index();
        self.value.replace_range(start..end, "");
        self.cursor -= 1;
    }

    pub fn delete(&mut self) {
        if self.cursor >= self.len() {
            return;
        }
        let start = self.byte_index();
        let end = self.byte_index_at(self.cursor + 1);
        self.value.replace_range(start..end, "");
    }

    pub fn left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn right(&mut self) {
        if self.cursor < self.len() {
            self.cursor += 1;
        }
    }

    pub fn home(&mut self) {
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.cursor = self.len();
    }

    pub fn len(&self) -> usize {
        self.value.chars().count()
    }

    fn byte_index(&self) -> usize {
        self.byte_index_at(self.cursor)
    }

    fn byte_index_at(&self, char_index: usize) -> usize {
        self.value
            .char_indices()
            .nth(char_index)
            .map(|(index, _)| index)
            .unwrap_or(self.value.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_requires_ipv4() {
        assert!(RecordType::A.validate_content("203.0.113.10").is_ok());
        assert!(RecordType::A.validate_content("2001:db8::1").is_err());
        assert!(RecordType::A.validate_content("example.com").is_err());
    }

    #[test]
    fn aaaa_requires_ipv6() {
        assert!(RecordType::Aaaa.validate_content("2001:db8::1").is_ok());
        assert!(RecordType::Aaaa.validate_content("203.0.113.10").is_err());
    }

    #[test]
    fn hostname_records_need_a_dot() {
        assert!(
            RecordType::Cname
                .validate_content("target.example.com")
                .is_ok()
        );
        assert!(RecordType::Cname.validate_content("localhost").is_err());
        assert!(RecordType::Mx.validate_content("mail.example.com").is_ok());
    }

    #[test]
    fn srv_needs_weight_port_target() {
        assert!(
            RecordType::Srv
                .validate_content("5 443 server.example.com")
                .is_ok()
        );
        assert!(
            RecordType::Srv
                .validate_content("443 server.example.com")
                .is_err()
        );
        assert!(
            RecordType::Srv
                .validate_content("x 443 server.example.com")
                .is_err()
        );
    }

    #[test]
    fn caa_needs_known_tag() {
        assert!(
            RecordType::Caa
                .validate_content("0 issue letsencrypt.org")
                .is_ok()
        );
        assert!(
            RecordType::Caa
                .validate_content("0 issue \"letsencrypt.org; accounturi=https://example.com\"")
                .is_ok()
        );
        assert!(
            RecordType::Caa
                .validate_content("0 nope letsencrypt.org")
                .is_err()
        );
        assert!(RecordType::Caa.validate_content("0 issue").is_err());
    }

    #[test]
    fn tlsa_and_ds_need_hex() {
        assert!(RecordType::Tlsa.validate_content("3 1 1 abcdef").is_ok());
        assert!(RecordType::Tlsa.validate_content("3 1 1 nothex").is_err());
        assert!(RecordType::Ds.validate_content("12345 13 2 abcdef").is_ok());
        assert!(
            RecordType::Ds
                .validate_content("12345 13 2 nothex")
                .is_err()
        );
    }

    #[test]
    fn https_needs_priority_and_target() {
        assert!(RecordType::Https.validate_content("1 . alpn=h2").is_ok());
        assert!(RecordType::Https.validate_content(". alpn=h2").is_err());
        assert!(RecordType::Https.validate_content("1").is_err());
    }

    #[test]
    fn normalizes_hosts() {
        assert_eq!(normalize_host("", "example.com"), "");
        assert_eq!(normalize_host("@", "example.com"), "");
        assert_eq!(normalize_host("example.com", "example.com"), "");
        assert_eq!(normalize_host("www", "example.com"), "www");
        assert_eq!(normalize_host("www.example.com", "example.com"), "www");
        assert_eq!(normalize_host("WWW.EXAMPLE.COM.", "example.com"), "WWW");
        assert_eq!(normalize_host("_dmarc", "example.com"), "_dmarc");
    }

    #[test]
    fn validates_hosts() {
        assert!(validate_host("").is_ok());
        assert!(validate_host("www").is_ok());
        assert!(validate_host("*").is_ok());
        assert!(validate_host("_dmarc").is_ok());
        assert!(validate_host("a.b-c").is_ok());
        assert!(validate_host("bad host").is_err());
        assert!(validate_host(".bad").is_err());
        assert!(validate_host("bad..host").is_err());
        assert!(validate_host("bad/host").is_err());
    }

    #[test]
    fn relative_names() {
        assert_eq!(relative_name("example.com", "example.com"), "@");
        assert_eq!(relative_name("www.example.com", "example.com"), "www");
        assert_eq!(
            relative_name("other.example.net", "example.com"),
            "other.example.net"
        );
    }

    #[test]
    fn ttl_and_priority_defaults() {
        assert_eq!(parse_ttl("", 600).unwrap(), 600);
        assert_eq!(parse_ttl("300", 600).unwrap(), 300);
        assert!(parse_ttl("soon", 600).is_err());
        assert_eq!(parse_prio("", 10).unwrap(), 10);
        assert_eq!(parse_prio("20", 10).unwrap(), 20);
        assert!(parse_prio("70000", 10).is_err());
    }

    #[test]
    fn text_field_edits() {
        let mut field = TextField::new("abc");
        field.left();
        field.insert('X');
        assert_eq!(field.value, "abXc");
        field.backspace();
        assert_eq!(field.value, "abc");
        field.home();
        field.delete();
        assert_eq!(field.value, "bc");
        field.end();
        field.insert('!');
        assert_eq!(field.value, "bc!");
    }

    #[test]
    fn text_field_handles_multibyte_characters() {
        let mut field = TextField::new("héllo");
        field.left();
        field.left();
        field.backspace();
        assert_eq!(field.value, "hélo");
        assert_eq!(field.cursor, 2);
    }
}
