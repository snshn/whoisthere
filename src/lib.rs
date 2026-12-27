#![doc = include_str!("../README.md")]

mod parsers;

use crate::parsers::dotgov::parse_dotgov_domain_whois_info;
use crate::parsers::educause::parse_educause_domain_whois_info;
use crate::parsers::icann::parse_icann_domain_whois_info;
use crate::parsers::isnic::parse_isnic_domain_whois_info;
use crate::parsers::isocil::parse_isocil_domain_whois_info;
use crate::parsers::jprs::parse_jprs_domain_whois_info;
use crate::parsers::krnic::parse_krnic_domain_whois_info;
use crate::parsers::nicit::parse_nicit_domain_whois_info;
use crate::parsers::nominet::parse_nominet_domain_whois_info;
use crate::parsers::rnids::parse_rnids_domain_whois_info;
use crate::parsers::tcinet::parse_tcinet_domain_whois_info;

/// The registry (WHOIS service) whose response format was used for parsing
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WhoisService {
    Dotgov,
    Educause,
    Icann,
    Isnic,
    IsocIl,
    Jprs,
    Krnic,
    NicIt,
    Nominet,
    Rnids,
    Tcinet,
}

impl WhoisService {
    /// Parses a raw WHOIS response using this registry's format
    pub fn parse(self, whois_info: &str) -> DomainProps<'_> {
        match self {
            WhoisService::Dotgov => parse_dotgov_domain_whois_info(whois_info),
            WhoisService::Educause => parse_educause_domain_whois_info(whois_info),
            WhoisService::Icann => parse_icann_domain_whois_info(whois_info),
            WhoisService::Isnic => parse_isnic_domain_whois_info(whois_info),
            WhoisService::IsocIl => parse_isocil_domain_whois_info(whois_info),
            WhoisService::Jprs => parse_jprs_domain_whois_info(whois_info),
            WhoisService::Krnic => parse_krnic_domain_whois_info(whois_info),
            WhoisService::NicIt => parse_nicit_domain_whois_info(whois_info),
            WhoisService::Nominet => parse_nominet_domain_whois_info(whois_info),
            WhoisService::Rnids => parse_rnids_domain_whois_info(whois_info),
            WhoisService::Tcinet => parse_tcinet_domain_whois_info(whois_info),
        }
    }
}

/// Lifecycle stage of a registered domain
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DomainStatus {
    Active,                  // Bought and paid for (unexpired)
    ExpiredGracePeriod,      // Expired (typically day 1–30, sometimes 1–45)
    ExpiredRedemptionPeriod, // Expired (30 more days after grace period)
    ExpiredPendingDelete,    // Expired (5 more days on top of grace and redemption periods)
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WhoIsThereError {
    /// No parser is available for the domain name's top-level domain
    UnsupportedTld,
}

impl std::fmt::Display for WhoIsThereError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WhoIsThereError::UnsupportedTld => f.write_str("unsupported top-level domain"),
        }
    }
}

impl std::error::Error for WhoIsThereError {}

/// Domain information extracted from a WHOIS response
///
/// String slices borrow from the WHOIS response that was parsed.
/// Fields are `None` when the response didn't contain that information.
#[non_exhaustive]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DomainProps<'t> {
    /// Domain name as spelled in the response (registries differ in letter case);
    /// empty if the response doesn't include it
    pub name: &'t str,
    pub whois_service: Option<WhoisService>,
    pub is_registered: Option<bool>,
    /// RFC 3339 timestamp in UTC, e.g. `2024-04-21T23:59:59+00:00`
    pub expiry_date: Option<String>,
    pub registrar: Option<&'t str>,
    pub status: Option<DomainStatus>,
}

/// Parses a raw WHOIS response for `domain_name`
///
/// The response format is picked from the domain name's top-level domain,
/// matched case-insensitively (a trailing dot is allowed).
///
/// # Errors
///
/// Returns [`WhoIsThereError::UnsupportedTld`] if the TLD isn't supported.
pub fn parse_domain_whois_info<'t>(
    domain_name: &str,
    whois_info: &'t str,
) -> Result<DomainProps<'t>, WhoIsThereError> {
    // Accept fully-qualified names ("example.com.") and any letter case
    let domain = domain_name.strip_suffix('.').unwrap_or(domain_name);
    let (prefix, tld) = domain
        .rsplit_once('.')
        .ok_or(WhoIsThereError::UnsupportedTld)?;
    if prefix.is_empty() || prefix.ends_with('.') {
        return Err(WhoIsThereError::UnsupportedTld);
    }
    let tld = tld.to_ascii_lowercase();

    let service = match tld.as_str() {
        // ccTLDs whose registries use the ICANN format
        "ai" | "ca" | "cc" | "co" | "fm" | "io" | "me" | "sh" | "tv" | "us" => WhoisService::Icann,
        "edu" => WhoisService::Educause,
        "gov" => WhoisService::Dotgov,
        "il" => WhoisService::IsocIl,
        "is" => WhoisService::Isnic,
        "it" => WhoisService::NicIt,
        "jp" => WhoisService::Jprs,
        "kr" => WhoisService::Krnic,
        "rs" => WhoisService::Rnids,
        "ru" => WhoisService::Tcinet,
        "uk" => WhoisService::Nominet,
        // Not under contract with ICANN, and no ICANN-format WHOIS
        "arpa" | "int" | "mil" => return Err(WhoIsThereError::UnsupportedTld),
        // Every other gTLD: registries under contract with ICANN must use its format.
        // Two-letter TLDs are country codes, and internationalized ("xn--") TLDs
        // include country codes too, so those stay unsupported unless listed above.
        gtld if gtld.len() > 2 && gtld.bytes().all(|b| b.is_ascii_lowercase()) => {
            WhoisService::Icann
        }
        _ => return Err(WhoIsThereError::UnsupportedTld),
    };

    Ok(service.parse(whois_info))
}
