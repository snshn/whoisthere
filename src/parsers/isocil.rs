// ISOC-IL: .il

use super::util::{date_to_rfc3339, value_after};
use crate::{DomainProps, DomainStatus, WhoisService};

pub fn parse_isocil_domain_whois_info(whois_info: &str) -> DomainProps<'_> {
    let mut domain_props = DomainProps {
        whois_service: Some(WhoisService::IsocIl),
        ..Default::default()
    };
    let mut saw_isoc_banner = false;
    let mut saw_non_comment = false;

    for line in whois_info.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if trimmed.starts_with('%') {
            if trimmed.starts_with("% No data was found")
                && domain_props.is_registered != Some(true)
            {
                domain_props.is_registered = Some(false);
            } else if trimmed.starts_with("% The data in the WHOIS database of the .il registry") {
                saw_isoc_banner = true;
            }
            continue;
        }

        saw_non_comment = true;

        // Contact and registrar objects follow the domain object and have their own
        // "changed:" etc. fields, so only take the first occurrence of each field
        if let Some(name) = value_after(trimmed, "domain:") {
            if domain_props.name.is_empty() {
                domain_props.name = name;
            }
            domain_props.is_registered = Some(true);
        } else if let Some(validity) = value_after(trimmed, "validity:") {
            if domain_props.expiry_date.is_none() {
                domain_props.expiry_date = date_to_rfc3339(validity, "%d-%m-%Y");
            }
            domain_props.is_registered = Some(true);
        } else if let Some(registrar) = value_after(trimmed, "registrar name:") {
            domain_props.registrar.get_or_insert(registrar);
        } else if domain_props.status.is_none()
            && value_after(trimmed, "status:")
                .is_some_and(|s| s == "Transfer Locked" || s == "Transfer Allowed")
        {
            domain_props.status = Some(DomainStatus::Active);
        }
    }

    if domain_props.is_registered.is_none() && saw_isoc_banner && !saw_non_comment {
        // Older ISOC-IL responses for unregistered domains return only the "%" banner
        domain_props.is_registered = Some(false);
    }

    domain_props
}
