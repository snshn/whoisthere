// NIC-IT: .it

use super::util::{date_to_rfc3339, value_after};
use crate::{DomainProps, DomainStatus, WhoisService};

pub fn parse_nicit_domain_whois_info(whois_info: &str) -> DomainProps<'_> {
    let mut domain_props = DomainProps {
        whois_service: Some(WhoisService::NicIt),
        ..Default::default()
    };

    let mut section = "";

    for line in whois_info.lines() {
        if line.trim().is_empty() {
            continue;
        }

        // Contact sections ("Registrant", "Registrar", …) are unindented headers
        // followed by indented fields
        if !line.starts_with([' ', '\t']) && !line.contains(':') {
            section = line.trim();
            continue;
        }

        if line.starts_with([' ', '\t']) {
            if section == "Registrar" {
                domain_props.registrar =
                    value_after(line.trim(), "Name:").or(domain_props.registrar);
            }
            continue;
        }

        if let Some(name) = value_after(line, "Domain:") {
            domain_props.name = name;
        } else if let Some(expires) = value_after(line, "Expire Date:") {
            // TODO: find out what kind of time zone is used by this NIC
            if domain_props.expiry_date.is_none() {
                domain_props.expiry_date = date_to_rfc3339(expires, "%Y-%m-%d");
            }
            domain_props.is_registered = Some(true);
        } else if let Some(status) = value_after(line, "Status:") {
            parse_nicit_status(&mut domain_props, status);
        }
    }

    domain_props
}

fn parse_nicit_status(domain_props: &mut DomainProps<'_>, raw_status: &str) {
    let mut has_redemption = false;
    let mut has_pending_delete = false;
    let mut has_active = false;
    let mut is_available = false;

    for token in raw_status.split('/').map(str::trim) {
        if token.eq_ignore_ascii_case("AVAILABLE") {
            is_available = true;
        } else if token.eq_ignore_ascii_case("redemptionPeriod") {
            has_redemption = true;
        } else if token.eq_ignore_ascii_case("pendingDelete") {
            has_pending_delete = true;
        } else if token.eq_ignore_ascii_case("ok")
            || token.starts_with("client")
            || token.starts_with("server")
        {
            has_active = true;
        }
    }

    if is_available {
        domain_props.is_registered.get_or_insert(false);
        return;
    }

    if has_redemption {
        domain_props.is_registered = Some(true);
        domain_props.status = Some(DomainStatus::ExpiredRedemptionPeriod);
    } else if has_pending_delete {
        domain_props.is_registered = Some(true);
        domain_props.status = Some(DomainStatus::ExpiredPendingDelete);
    } else if has_active {
        domain_props.is_registered = Some(true);
        domain_props.status = Some(DomainStatus::Active);
    }
}
