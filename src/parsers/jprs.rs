// JPRS: .jp

use super::util::{date_to_rfc3339, value_after};
use crate::{DomainProps, DomainStatus, WhoisService};

pub fn parse_jprs_domain_whois_info(whois_info: &str) -> DomainProps<'_> {
    let mut domain_props = DomainProps {
        whois_service: Some(WhoisService::Jprs),
        ..Default::default()
    };

    for line in whois_info.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        if domain_props.is_registered != Some(true) && line == "No match!!" {
            domain_props.is_registered = Some(false);
            break;
        }

        if let Some(name) = domain_name(line) {
            if domain_props.name.is_empty() {
                domain_props.name = name;
            }
            domain_props.is_registered = Some(true);
        } else if let Some(expires) = value_after(line, "[Expires on]") {
            if domain_props.expiry_date.is_none() {
                domain_props.expiry_date = date_to_rfc3339(expires, "%Y/%m/%d");
            }
            domain_props.is_registered = Some(true);
        } else if let Some(status) = value_after(line, "[Status]") {
            domain_props.is_registered = Some(true);
            domain_props.status = match status {
                "Active" => Some(DomainStatus::Active),
                "To be deleted" => Some(DomainStatus::ExpiredPendingDelete),
                _ => None,
            };
        } else if let Some(state) = value_after(line, "[State]") {
            domain_props.is_registered = Some(true);
            // Organizational .jp domains format state as e.g. "Connected (2025/05/31)"
            let (label, rest) = match state.split_once('(') {
                Some((label, rest)) => (label.trim_end(), Some(rest)),
                None => (state, None),
            };
            if domain_props.expiry_date.is_none() {
                domain_props.expiry_date = rest
                    .and_then(|r| r.strip_suffix(')'))
                    .and_then(|date| date_to_rfc3339(date.trim(), "%Y/%m/%d"));
            }
            domain_props.status = match label {
                "Connected" => Some(DomainStatus::Active),
                "To be deleted" => Some(DomainStatus::ExpiredPendingDelete),
                _ => None,
            };
        }
    }

    domain_props
}

fn domain_name(line: &str) -> Option<&str> {
    value_after(line, "[Domain Name]").or_else(|| value_after(line, "a. [Domain Name]"))
}
