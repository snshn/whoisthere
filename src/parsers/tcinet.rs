// TCINET: .ru

use super::util::{rfc3339_to_rfc3339, value_after};
use crate::{DomainProps, DomainStatus, WhoisService};

pub fn parse_tcinet_domain_whois_info(whois_info: &str) -> DomainProps<'_> {
    let mut domain_props = DomainProps {
        whois_service: Some(WhoisService::Tcinet),
        ..Default::default()
    };

    for line in whois_info.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        if domain_props.is_registered != Some(true)
            && line == "No entries found for the selected source(s)."
        {
            domain_props.is_registered = Some(false);
            break;
        }

        if let Some(expires) = value_after(line, "paid-till:") {
            if domain_props.expiry_date.is_none() {
                domain_props.expiry_date = rfc3339_to_rfc3339(expires);
            }
            domain_props.is_registered = Some(true);
        } else if let Some(registrar) = value_after(line, "registrar:") {
            // TODO: scan following lines, use struct { name, url }
            domain_props.registrar.get_or_insert(registrar);
        } else if let Some(name) = value_after(line, "domain:") {
            if domain_props.name.is_empty() {
                domain_props.name = name;
            }
            domain_props.is_registered = Some(true);
        } else if let Some(state) = value_after(line, "state:") {
            let mut registered = false;
            let mut delegated = false;
            for token in state.split(',').map(str::trim) {
                if token == "REGISTERED" {
                    registered = true;
                } else if token == "DELEGATED" {
                    delegated = true;
                }
            }
            if registered {
                domain_props.is_registered = Some(true);
                if delegated {
                    domain_props.status = Some(DomainStatus::Active);
                }
            }
        }
    }

    domain_props
}
