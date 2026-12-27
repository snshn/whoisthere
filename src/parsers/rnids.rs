// RNIDS: .rs

use super::util::{cet_datetime_to_rfc3339, value_after};
use crate::{DomainProps, DomainStatus, WhoisService};

pub fn parse_rnids_domain_whois_info(whois_info: &str) -> DomainProps<'_> {
    let mut domain_props = DomainProps {
        whois_service: Some(WhoisService::Rnids),
        ..Default::default()
    };

    for line in whois_info.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        if domain_props.is_registered != Some(true)
            && line == "%ERROR:103: Domain is not registered"
        {
            domain_props.is_registered = Some(false);
            break;
        }

        if let Some(registrar) = value_after(line, "Registrar:") {
            domain_props.registrar.get_or_insert(registrar);
        } else if let Some(expires) = value_after(line, "Expiration date:") {
            if domain_props.expiry_date.is_none() {
                domain_props.expiry_date = cet_datetime_to_rfc3339(expires, "%d.%m.%Y %H:%M:%S");
            }
            domain_props.is_registered = Some(true);
        } else if let Some(name) = value_after(line, "Domain name:") {
            if domain_props.name.is_empty() {
                domain_props.name = name;
            }
            domain_props.is_registered = Some(true);
        } else if let Some(status) = value_after(line, "Domain status:") {
            domain_props.is_registered = Some(true);
            let next = if status.starts_with("In redemption") || status.starts_with("Redemption") {
                Some(DomainStatus::ExpiredRedemptionPeriod)
            } else if status.starts_with("Expired") {
                Some(DomainStatus::ExpiredGracePeriod)
            } else if status.starts_with("Active") || status.starts_with("Locked") {
                Some(DomainStatus::Active)
            } else {
                None
            };
            let current_rank = domain_props.status.map_or(0, status_rank);
            if next.is_some_and(|s| status_rank(s) > current_rank) {
                domain_props.status = next;
            }
        }
    }

    domain_props
}

fn status_rank(status: DomainStatus) -> u8 {
    match status {
        DomainStatus::Active => 1,
        DomainStatus::ExpiredGracePeriod => 2,
        DomainStatus::ExpiredRedemptionPeriod => 3,
        DomainStatus::ExpiredPendingDelete => 4,
    }
}
