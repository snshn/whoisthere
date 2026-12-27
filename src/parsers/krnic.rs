// KRNIC: .kr

use super::util::{date_to_rfc3339, padded_value};
use crate::{DomainProps, WhoisService};

pub fn parse_krnic_domain_whois_info(whois_info: &str) -> DomainProps<'_> {
    let mut domain_props = DomainProps {
        whois_service: Some(WhoisService::Krnic),
        ..Default::default()
    };

    for line in whois_info.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        if domain_props.is_registered != Some(true)
            && (line.starts_with("The requested domain was not found in the Registry")
                || line == "상기 도메인이름은 등록되어 있지 않습니다.")
        {
            domain_props.is_registered = Some(false);
            break;
        }

        if let Some(name) = padded_value(line, "Domain Name") {
            if domain_props.name.is_empty() {
                domain_props.name = name;
            }
            domain_props.is_registered = Some(true);
        } else if let Some(agency) = padded_value(line, "Authorized Agency") {
            // "Gabia, Inc.(http://www.gabia.co.kr)"
            let name = agency
                .split_once("(http")
                .map_or(agency, |(name, _)| name)
                .trim_end();
            if !name.is_empty() {
                domain_props.registrar.get_or_insert(name);
            }
        } else if let Some(expires) = padded_value(line, "Expiration Date") {
            if domain_props.expiry_date.is_none() {
                domain_props.expiry_date = date_to_rfc3339(expires, "%Y. %m. %d.");
            }
            domain_props.is_registered = Some(true);
        }
    }

    domain_props
}
