// Nominet: .uk

use super::util::{date_to_rfc3339, value_after};
use crate::{DomainProps, DomainStatus, WhoisService};

#[derive(PartialEq)]
enum Group {
    No,
    DomainName,
    DataValidation,
    Registrar,
    RelevantDates,
    RegistrationStatus,
    NameServers,
}

pub fn parse_nominet_domain_whois_info(whois_info: &str) -> DomainProps<'_> {
    let mut domain_props = DomainProps {
        whois_service: Some(WhoisService::Nominet),
        ..Default::default()
    };

    let mut group = Group::No;

    for line in whois_info.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            group = Group::No;
            continue;
        }

        if domain_props.is_registered != Some(true)
            && trimmed == "This domain name has not been registered."
        {
            domain_props.is_registered = Some(false);
            break;
        }

        let next_group = match trimmed {
            "Domain name:" => Some(Group::DomainName),
            "Data validation:" => Some(Group::DataValidation),
            "Registrar:" => Some(Group::Registrar),
            "Relevant dates:" => Some(Group::RelevantDates),
            "Registration status:" => Some(Group::RegistrationStatus),
            "Name servers:" => Some(Group::NameServers),
            "Registrant:"
            | "Registrant type:"
            | "Registrant's address:"
            | "Trading name:"
            | "DNSSEC:" => Some(Group::No),
            _ => None,
        };
        if let Some(next_group) = next_group {
            group = next_group;
            continue;
        }

        match group {
            Group::DomainName => {
                if domain_props.name.is_empty() {
                    domain_props.name = trimmed;
                }
                domain_props.is_registered = Some(true);
            }
            Group::Registrar if domain_props.registrar.is_none() => {
                domain_props.registrar = Some(trimmed);
            }
            Group::RelevantDates => {
                if let Some(expires) = value_after(trimmed, "Expiry date:") {
                    if domain_props.expiry_date.is_none() {
                        domain_props.expiry_date = date_to_rfc3339(expires, "%d-%b-%Y");
                    }
                    domain_props.is_registered = Some(true);
                }
            }
            Group::RegistrationStatus => {
                if trimmed == "Registered until expiry date." {
                    domain_props.status = Some(DomainStatus::Active);
                    domain_props.is_registered = Some(true);
                } else if trimmed == "Renewal required." {
                    domain_props.status = Some(DomainStatus::ExpiredGracePeriod);
                    domain_props.is_registered = Some(true);
                }
            }
            _ => {}
        }
    }

    domain_props
}
