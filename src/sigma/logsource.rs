//! Which timeline events a rule's `logsource` selects, and how field names
//! change for each kind of event.
//!
//! WLP evaluates Sigma rules against Windows event log records (`evtx`
//! events). The mapping follows SigmaHQ's own processing pipelines, pinned in
//! `docs/sigma.md`:
//!
//! - `service`: pySigma 2.4.0 `sigma/pipelines/common.py`
//!   `windows_logsource_mapping` (service to channel), as used by the
//!   `windows-logsources` pipeline (pySigma-pipeline-windows 3.0.0);
//! - `category` on Sysmon: pySigma-pipeline-sysmon 3.0.0
//!   `sysmon_generic_logsource_eventid_mapping` and its extra `EventType`
//!   conditions for `registry_add` and `registry_delete`;
//! - `ps_*` categories: pySigma-pipeline-windows 3.0.0
//!   `windows_generic_category_channel_mapping`;
//! - `category` on Windows Security auditing (events 4688, 4689): the
//!   `windows-audit` pipeline of pySigma-pipeline-windows 3.0.0, including
//!   its field renames and the fields it refuses.
//!
//! A rule can have several branches (a `process_creation` rule runs on Sysmon
//! event 1 and on Security event 4688); an event is evaluated on the branch
//! whose channel and event ID it carries.

/// Field handling of a Security-auditing branch (windows-audit pipeline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audit {
    /// 4688: Image, ParentImage, LogonId, Details renamed; User split into
    /// TargetUserName / TargetDomainName; IntegrityLevel to MandatoryLabel.
    ProcessCreation,
    /// 4689: Image to ProcessName; ProcessGuid, ProcessId and User refused.
    ProcessTermination,
}

#[derive(Debug, Clone)]
pub struct Branch {
    /// Short name used in hit rows and `rules.jsonl`.
    pub name: &'static str,
    /// Channels (compared case-insensitively); empty means any channel.
    pub channels: Vec<&'static str>,
    /// Event IDs; empty means any.
    pub event_ids: Vec<&'static str>,
    /// Further field conditions the pipeline adds (field, any of values).
    pub extra: Vec<(&'static str, Vec<&'static str>)>,
    pub audit: Option<Audit>,
}

/// pySigma 2.4.0 `windows_logsource_mapping`.
pub const SERVICES: &[(&str, &[&str])] = &[
    ("security", &["Security"]),
    ("application", &["Application"]),
    ("system", &["System"]),
    ("sysmon", &["Microsoft-Windows-Sysmon/Operational"]),
    (
        "powershell",
        &[
            "Microsoft-Windows-PowerShell/Operational",
            "PowerShellCore/Operational",
        ],
    ),
    ("powershell-classic", &["Windows PowerShell"]),
    (
        "taskscheduler",
        &["Microsoft-Windows-TaskScheduler/Operational"],
    ),
    ("wmi", &["Microsoft-Windows-WMI-Activity/Operational"]),
    ("dns-server", &["DNS Server"]),
    ("dns-server-audit", &["Microsoft-Windows-DNS-Server/Audit"]),
    (
        "dns-server-analytic",
        &["Microsoft-Windows-DNS-Server/Analytical"],
    ),
    (
        "driver-framework",
        &["Microsoft-Windows-DriverFrameworks-UserMode/Operational"],
    ),
    ("ntlm", &["Microsoft-Windows-NTLM/Operational"]),
    ("adfs", &["AD FS/Admin"]),
    ("dhcp", &["Microsoft-Windows-DHCP-Server/Operational"]),
    ("msexchange-management", &["MSExchange Management"]),
    (
        "applocker",
        &[
            "Microsoft-Windows-AppLocker/MSI and Script",
            "Microsoft-Windows-AppLocker/EXE and DLL",
            "Microsoft-Windows-AppLocker/Packaged app-Deployment",
            "Microsoft-Windows-AppLocker/Packaged app-Execution",
        ],
    ),
    (
        "printservice-admin",
        &["Microsoft-Windows-PrintService/Admin"],
    ),
    (
        "printservice-operational",
        &["Microsoft-Windows-PrintService/Operational"],
    ),
    (
        "codeintegrity-operational",
        &["Microsoft-Windows-CodeIntegrity/Operational"],
    ),
    (
        "smbclient-security",
        &["Microsoft-Windows-SmbClient/Security"],
    ),
    (
        "firewall-as",
        &["Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"],
    ),
    (
        "bits-client",
        &["Microsoft-Windows-Bits-Client/Operational"],
    ),
    (
        "windefend",
        &["Microsoft-Windows-Windows Defender/Operational"],
    ),
    (
        "terminalservices-localsessionmanager",
        &["Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"],
    ),
    (
        "servicebus-client",
        &[
            "Microsoft-ServiceBus-Client/Operational",
            "Microsoft-ServiceBus-Client/Admin",
        ],
    ),
    (
        "microsoft-servicebus-client",
        &[
            "Microsoft-ServiceBus-Client/Operational",
            "Microsoft-ServiceBus-Client/Admin",
        ],
    ),
    ("ldap", &["Microsoft-Windows-LDAP-Client/Debug"]),
    ("ldap_debug", &["Microsoft-Windows-LDAP-Client/Debug"]),
    (
        "security-mitigations",
        &[
            "Microsoft-Windows-Security-Mitigations/Kernel Mode",
            "Microsoft-Windows-Security-Mitigations/User Mode",
        ],
    ),
    (
        "diagnosis-scripted",
        &["Microsoft-Windows-Diagnosis-Scripted/Operational"],
    ),
    ("shell-core", &["Microsoft-Windows-Shell-Core/Operational"]),
    ("openssh", &["OpenSSH/Operational"]),
    (
        "bitlocker",
        &["Microsoft-Windows-BitLocker/BitLocker Management"],
    ),
    ("vhdmp", &["Microsoft-Windows-VHDMP/Operational"]),
    (
        "appxdeployment-server",
        &["Microsoft-Windows-AppXDeploymentServer/Operational"],
    ),
    ("lsa-server", &["Microsoft-Windows-LSA/Operational"]),
    (
        "appxpackaging-om",
        &["Microsoft-Windows-AppxPackaging/Operational"],
    ),
    (
        "dns-client",
        &["Microsoft-Windows-DNS Client Events/Operational"],
    ),
    (
        "appmodel-runtime",
        &["Microsoft-Windows-AppModel-Runtime/Admin"],
    ),
    ("capi2", &["Microsoft-Windows-CAPI2/Operational"]),
    (
        "certificateservicesclient-lifecycle-system",
        &["Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational"],
    ),
    (
        "application-experience",
        &[
            "Microsoft-Windows-Application-Experience/Program-Telemetry",
            "Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant",
        ],
    ),
    ("hyper-v-worker", &["Microsoft-Windows-Hyper-V-Worker"]),
    (
        "iis-configuration",
        &["Microsoft-IIS-Configuration/Operational"],
    ),
    (
        "kernel-event-tracing",
        &["Microsoft-Windows-Kernel-EventTracing"],
    ),
    (
        "kernel-shimengine",
        &[
            "Microsoft-Windows-Kernel-ShimEngine/Operational",
            "Microsoft-Windows-Kernel-ShimEngine/Diagnostic",
        ],
    ),
    ("ntfs", &["Microsoft-Windows-Ntfs/Operational"]),
    ("sense", &["Microsoft-Windows-SENSE/Operational"]),
];

const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";

/// pySigma-pipeline-sysmon 3.0.0 `sysmon_generic_logsource_eventid_mapping`.
pub const SYSMON_CATEGORIES: &[(&str, &[&str])] = &[
    ("process_creation", &["1"]),
    ("file_change", &["2"]),
    ("network_connection", &["3"]),
    ("sysmon_status", &["4", "16"]),
    ("process_termination", &["5"]),
    ("driver_load", &["6"]),
    ("image_load", &["7"]),
    ("create_remote_thread", &["8"]),
    ("raw_access_thread", &["9"]),
    ("process_access", &["10"]),
    ("file_event", &["11"]),
    ("registry_add", &["12"]),
    ("registry_delete", &["12"]),
    ("registry_set", &["13"]),
    ("registry_rename", &["14"]),
    ("registry_event", &["12", "13", "14"]),
    ("create_stream_hash", &["15"]),
    ("pipe_created", &["17", "18"]),
    ("wmi_event", &["19", "20", "21"]),
    ("dns_query", &["22"]),
    ("file_delete", &["23"]),
    ("clipboard_capture", &["24"]),
    ("process_tampering", &["25"]),
    ("file_delete_detected", &["26"]),
    ("file_block_executable", &["27"]),
    ("file_block_shredding", &["28"]),
    ("file_executable_detected", &["29"]),
    ("sysmon_error", &["255"]),
];

/// pySigma-pipeline-windows 3.0.0 `windows_generic_category_channel_mapping`.
const PS_CATEGORIES: &[(&str, &str, &str)] = &[
    ("ps_module", "powershell", "4103"),
    ("ps_script", "powershell", "4104"),
    ("ps_classic_start", "powershell-classic", "400"),
    ("ps_classic_provider_start", "powershell-classic", "600"),
    ("ps_classic_script", "powershell-classic", "800"),
];

/// Categories the Sigma taxonomy appendix describes as ETW providers, which
/// are not written to an event log channel.
const ETW_CATEGORIES: &[&str] = &["file_access", "file_rename"];

pub fn service_channels(s: &str) -> Option<&'static [&'static str]> {
    SERVICES.iter().find(|(k, _)| *k == s).map(|(_, v)| *v)
}

/// What a logsource maps to.
#[derive(Debug)]
pub enum Mapping {
    Branches(Vec<Branch>),
    /// The product is not Windows (or none is named): WLP holds no such events.
    NotApplicable(String),
    /// A Windows log source WLP has no mapping for.
    Unsupported(String),
}

/// The branches for one rule's `logsource`. Notes about branches that were
/// left out (with the reason) go to `notes`.
pub fn map(
    product: Option<&str>,
    category: Option<&str>,
    service: Option<&str>,
    notes: &mut Vec<String>,
) -> Mapping {
    match product {
        Some("windows") => {}
        Some(p) => {
            return Mapping::NotApplicable(format!(
                "logsource product {p:?}: WLP evaluates Sigma rules on Windows event logs only"
            ))
        }
        None => {
            return Mapping::NotApplicable(
                "logsource names no product; WLP evaluates rules for product windows only".into(),
            )
        }
    }
    let svc_channels = match service {
        Some(s) => match service_channels(s) {
            Some(c) => Some(c),
            None => {
                return Mapping::Unsupported(format!(
                    "logsource service {s:?} has no channel mapping in pySigma's windows_logsource_mapping"
                ))
            }
        },
        None => None,
    };
    let Some(cat) = category else {
        return Mapping::Branches(vec![Branch {
            name: if service.is_some() {
                "channel"
            } else {
                "any_windows_event"
            },
            channels: svc_channels.map(|c| c.to_vec()).unwrap_or_default(),
            event_ids: vec![],
            extra: vec![],
            audit: None,
        }]);
    };
    let mut out = Vec::new();
    if let Some((_, svc, eid)) = PS_CATEGORIES.iter().find(|(c, _, _)| *c == cat) {
        out.push(Branch {
            name: "powershell",
            channels: service_channels(svc).unwrap().to_vec(),
            event_ids: vec![eid],
            extra: vec![],
            audit: None,
        });
    } else if let Some((_, eids)) = SYSMON_CATEGORIES.iter().find(|(c, _)| *c == cat) {
        let extra = match cat {
            "registry_add" => vec![("EventType", vec!["CreateKey"])],
            "registry_delete" => vec![("EventType", vec!["DeleteKey", "DeleteValue"])],
            _ => vec![],
        };
        out.push(Branch {
            name: "sysmon",
            channels: vec![SYSMON],
            event_ids: eids.to_vec(),
            extra,
            audit: None,
        });
        match cat {
            "process_creation" => out.push(Branch {
                name: "security_4688",
                channels: vec!["Security"],
                event_ids: vec!["4688"],
                extra: vec![],
                audit: Some(Audit::ProcessCreation),
            }),
            "process_termination" => out.push(Branch {
                name: "security_4689",
                channels: vec!["Security"],
                event_ids: vec!["4689"],
                extra: vec![],
                audit: Some(Audit::ProcessTermination),
            }),
            "registry_event" | "registry_set" | "registry_add" => notes.push(
                "Security event 4657 branch not evaluated: the windows-audit pipeline compares OperationType with rendered text (\"Existing registry value modified\"), while event log records carry an insertion string such as %%1905, which WLP does not resolve".into(),
            ),
            _ => {}
        }
    } else if ETW_CATEGORIES.contains(&cat) {
        return Mapping::Unsupported(format!(
            "logsource category {cat:?} is an ETW provider (Microsoft-Windows-Kernel-File), not an event log channel"
        ));
    } else {
        return Mapping::Unsupported(format!(
            "logsource category {cat:?} has no event log mapping in the Sysmon or Windows pipelines"
        ));
    }
    if let Some(sc) = svc_channels {
        // a category with a service too: keep the branches on that service's channels
        out.retain(|b| b.channels.iter().any(|c| sc.contains(c)));
        if out.is_empty() {
            return Mapping::Unsupported(format!(
                "logsource category {cat:?} and service {:?} select no common channel",
                service.unwrap_or("")
            ));
        }
    }
    Mapping::Branches(out)
}

/// pySigma-pipeline-windows 3.0.0 `windows_audit_integrity_levels`.
pub const INTEGRITY_LEVELS: &[(&str, &str)] = &[
    ("Untrusted", "S-1-16-0"),
    ("Low", "S-1-16-4096"),
    ("Medium", "S-1-16-8192"),
    ("Medium Plus", "S-1-16-8448"),
    ("High", "S-1-16-12288"),
    ("System", "S-1-16-16384"),
    ("Protected", "S-1-16-20480"),
];

/// How a field of a rule is read on a branch.
#[derive(Debug, PartialEq, Eq)]
pub enum FieldMap {
    /// Read these event fields (any of them).
    Fields(Vec<String>),
    /// 4688 `User`: values are rewritten (see `Audit::ProcessCreation`).
    User,
    /// 4688 `IntegrityLevel`: names mapped to mandatory label SIDs.
    IntegrityLevel,
    /// The pipeline refuses the field on this branch.
    Refused(String),
}

pub fn field(branch: &Branch, f: &str) -> FieldMap {
    let one = |s: &str| FieldMap::Fields(vec![s.to_string()]);
    match branch.audit {
        None => one(f),
        Some(Audit::ProcessCreation) => match f {
            "User" => FieldMap::User,
            "IntegrityLevel" => FieldMap::IntegrityLevel,
            _ => generic_audit(f).map(one).unwrap_or_else(|| one(f)),
        },
        Some(Audit::ProcessTermination) => match f {
            "ProcessGuid" | "ProcessId" | "User" => FieldMap::Refused(format!(
                "windows-audit: field {f} has no equivalent in Windows Security event 4689"
            )),
            "Image" => one("ProcessName"),
            _ => generic_audit(f).map(one).unwrap_or_else(|| one(f)),
        },
    }
}

/// pySigma-pipeline-windows 3.0.0 `windows_audit_fieldmappings`.
fn generic_audit(f: &str) -> Option<&'static str> {
    Some(match f {
        "Image" => "NewProcessName",
        "ParentImage" => "ParentProcessName",
        "Details" => "NewValue",
        "LogonId" => "SubjectLogonId",
        _ => return None,
    })
}
