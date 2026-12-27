// DOTGOV: .gov (legacy DOTGOV format and modern CISA whois.nic.gov ICANN format)

use super::icann::update_icann_status;
use super::util::{between, rfc3339_to_rfc3339, value_after};
use crate::{DomainProps, DomainStatus, WhoisService};

pub fn parse_dotgov_domain_whois_info(whois_info: &str) -> DomainProps<'_> {
    let mut domain_props = DomainProps {
        whois_service: Some(WhoisService::Dotgov),
        ..Default::default()
    };
    let mut saw_icann_status = false;

    for line in whois_info.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        if domain_props.is_registered != Some(true) {
            if let Some(name) = between(line, "No match for \"", "\".") {
                domain_props.is_registered = Some(false);
                domain_props.name = name;
                break;
            }
            if line.eq_ignore_ascii_case("Domain not found.") {
                domain_props.is_registered = Some(false);
                break;
            }
        }

        if let Some(name) = value_after(line, "Domain Name:") {
            if domain_props.name.is_empty() {
                domain_props.name = name;
            }
            domain_props.is_registered = Some(true);
        } else if let Some(expires) = value_after(line, "Registry Expiry Date:") {
            if domain_props.expiry_date.is_none() {
                domain_props.expiry_date = rfc3339_to_rfc3339(expires);
            }
            domain_props.is_registered = Some(true);
        } else if let Some(registrar) = value_after(line, "Registrar:") {
            domain_props.registrar.get_or_insert(registrar);
        } else if value_after(line, "Status:").is_some_and(|s| s.starts_with("ACTIVE")) {
            domain_props.status = Some(DomainStatus::Active);
            domain_props.is_registered = Some(true);
        } else if let Some(status) = value_after(line, "Domain Status:") {
            saw_icann_status = true;
            domain_props.is_registered = Some(true);
            update_icann_status(&mut domain_props.status, status);
        }
    }

    if saw_icann_status && domain_props.status.is_none() {
        domain_props.status = Some(DomainStatus::Active);
    }

    domain_props
}
