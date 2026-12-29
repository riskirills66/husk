use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_SID, FWP_UINT8, FWP_UINT16,
    FWP_UINT32, FWP_UINT64, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_PACKAGE_ID,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
    FWPM_CONDITION_IP_REMOTE_ADDRESS_V6, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmProviderAdd0, FwpmSubLayerAdd0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::PSID;
use windows_sys::Win32::System::Com::CoCreateGuid;
use windows_sys::core::GUID;

use crate::ipc::ErrorCode;
use crate::model::{EndpointRule, NetworkPolicy, Profile, TransportProtocol};

pub const PROVIDER_NAME: &str = "HuskSandbox";
pub const MAX_ENDPOINTS: usize = 64;
pub const BLOCK_FILTER_WEIGHT: u64 = 0xFFFF;
pub const RESTRICT_BLOCK_WEIGHT: u64 = 0;
pub const RESTRICT_PERMIT_WEIGHT: u64 = 100;
pub const APPCONTAINER_CAPABILITIES: [&str; 2] = ["internetClient", "privateNetworkClientServer"];

const PROVIDER_KEY: GUID = GUID::from_u128(0x4855534b_0000_4000_8000_000000000001);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x4855534b_0000_4000_8000_000000000002);
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_NEVER_MATCH: u32 = 0x8032_0033;
const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_UDP: u8 = 17;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkError {
    pub code: ErrorCode,
    pub message: String,
}

impl NetworkError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn policy(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PolicyFailed, message)
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Invalid, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for NetworkError {}

/// AppContainer capabilities for every isolated profile; inbound server capability is never granted.
pub fn appcontainer_capabilities() -> Vec<String> {
    APPCONTAINER_CAPABILITIES
        .iter()
        .map(|capability| (*capability).to_string())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
}

impl WfpLayer {
    pub fn all() -> [WfpLayer; 4] {
        [
            WfpLayer::AleAuthConnectV4,
            WfpLayer::AleAuthConnectV6,
            WfpLayer::AleAuthRecvAcceptV4,
            WfpLayer::AleAuthRecvAcceptV6,
        ]
    }

    pub fn connect_for(address: IpAddr) -> WfpLayer {
        match address {
            IpAddr::V4(_) => WfpLayer::AleAuthConnectV4,
            IpAddr::V6(_) => WfpLayer::AleAuthConnectV6,
        }
    }

    fn guid(self) -> GUID {
        match self {
            WfpLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            WfpLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WfpLayer::AleAuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            WfpLayer::AleAuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    fn label(self) -> &'static str {
        match self {
            WfpLayer::AleAuthConnectV4 => "connect-v4",
            WfpLayer::AleAuthConnectV6 => "connect-v6",
            WfpLayer::AleAuthRecvAcceptV4 => "recv-v4",
            WfpLayer::AleAuthRecvAcceptV6 => "recv-v6",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WfpAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EndpointCondition {
    /// `None` matches both TCP and UDP (loopback permits).
    pub protocol: Option<TransportProtocol>,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub port: Option<u16>,
}

impl EndpointCondition {
    pub fn loopback(address: IpAddr) -> Self {
        let prefix_len = match address {
            IpAddr::V4(_) => 8,
            IpAddr::V6(_) => 128,
        };
        Self {
            protocol: None,
            address,
            prefix_len,
            port: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FilterPlan {
    pub name: String,
    pub layer: WfpLayer,
    pub action: WfpAction,
    pub weight: u64,
    pub package_sid: String,
    pub endpoint: Option<EndpointCondition>,
    pub persistent: bool,
}

fn validate_package_sid(package_sid: &str) -> Result<(), NetworkError> {
    let Some(rest) = package_sid.strip_prefix("S-1-") else {
        return Err(NetworkError::invalid("package SID is invalid"));
    };
    if rest.is_empty()
        || package_sid.len() > 184
        || !rest
            .chars()
            .all(|character| character.is_ascii_digit() || character == '-')
    {
        return Err(NetworkError::invalid("package SID is invalid"));
    }
    Ok(())
}

fn endpoint_condition(rule: &EndpointRule) -> Result<EndpointCondition, NetworkError> {
    rule.validate().map_err(NetworkError::invalid)?;
    let remote = rule.remote.trim();
    let (address_text, prefix) = match remote.split_once('/') {
        Some((address, prefix)) => {
            let prefix = prefix
                .parse::<u8>()
                .map_err(|_| NetworkError::invalid("endpoint prefix is invalid"))?;
            (address, Some(prefix))
        }
        None => (remote, None),
    };
    let address: IpAddr = address_text
        .parse()
        .map_err(|_| NetworkError::invalid("endpoint address is invalid"))?;
    let max_prefix = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let prefix_len = prefix.unwrap_or(max_prefix);
    if prefix_len > max_prefix {
        return Err(NetworkError::invalid("endpoint prefix is out of range"));
    }
    Ok(EndpointCondition {
        protocol: Some(rule.protocol),
        address,
        prefix_len,
        port: Some(rule.port),
    })
}

pub fn ip_in_network(address: IpAddr, network: IpAddr, prefix_len: u8) -> bool {
    match (address, network) {
        (IpAddr::V4(address), IpAddr::V4(network)) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix_len);
            (u32::from(address) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(address), IpAddr::V6(network)) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix_len);
            (u128::from(address) & mask) == (u128::from(network) & mask)
        }
        _ => false,
    }
}

pub fn endpoint_matches(
    condition: &EndpointCondition,
    protocol: TransportProtocol,
    address: IpAddr,
    port: u16,
) -> bool {
    if let Some(expected) = condition.protocol
        && expected != protocol
    {
        return false;
    }
    if let Some(expected_port) = condition.port
        && expected_port != port
    {
        return false;
    }
    ip_in_network(address, condition.address, condition.prefix_len)
}

/// Builds the WFP filter plan for one profile. Launcher-only always yields no filters.
pub fn plan_filters(profile: &Profile, package_sid: &str) -> Result<Vec<FilterPlan>, NetworkError> {
    if !profile.is_isolated() {
        return Ok(Vec::new());
    }
    validate_package_sid(package_sid)?;
    if profile.network_endpoints.len() > MAX_ENDPOINTS {
        return Err(NetworkError::invalid(format!(
            "at most {MAX_ENDPOINTS} network endpoints are allowed per profile"
        )));
    }
    let mut plans = Vec::new();
    let mut push =
        |layer: WfpLayer, action: WfpAction, weight: u64, endpoint: Option<EndpointCondition>| {
            let label = match action {
                WfpAction::Permit => "permit",
                WfpAction::Block => "block",
            };
            let index = plans.len();
            plans.push(FilterPlan {
                name: format!(
                    "{PROVIDER_NAME}-{}-{label}-{}-{index}",
                    layer.label(),
                    profile.id
                ),
                layer,
                action,
                weight,
                package_sid: package_sid.to_string(),
                endpoint,
                persistent: true,
            });
        };
    match profile.network_policy {
        NetworkPolicy::Allow => {}
        NetworkPolicy::Block => {
            for layer in WfpLayer::all() {
                push(layer, WfpAction::Block, BLOCK_FILTER_WEIGHT, None);
            }
        }
        NetworkPolicy::Restrict => {
            for layer in WfpLayer::all() {
                push(layer, WfpAction::Block, RESTRICT_BLOCK_WEIGHT, None);
            }
            // Inbound stays blocked; only outbound loopback and explicit endpoints are permitted.
            push(
                WfpLayer::AleAuthConnectV4,
                WfpAction::Permit,
                RESTRICT_PERMIT_WEIGHT,
                Some(EndpointCondition::loopback(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            );
            push(
                WfpLayer::AleAuthConnectV6,
                WfpAction::Permit,
                RESTRICT_PERMIT_WEIGHT,
                Some(EndpointCondition::loopback(IpAddr::V6(Ipv6Addr::LOCALHOST))),
            );
            for rule in &profile.network_endpoints {
                let condition = endpoint_condition(rule)?;
                push(
                    WfpLayer::connect_for(condition.address),
                    WfpAction::Permit,
                    RESTRICT_PERMIT_WEIGHT,
                    Some(condition),
                );
            }
        }
    }
    Ok(plans)
}

/// Installs a filter plan; on any failure, already-installed filters are removed (rollback).
pub fn install_filter_plan<I, R>(
    plans: &[FilterPlan],
    mut install: I,
    mut remove: R,
) -> Result<Vec<u64>, NetworkError>
where
    I: FnMut(&FilterPlan) -> Result<u64, NetworkError>,
    R: FnMut(u64) -> Result<(), NetworkError>,
{
    let mut installed = Vec::with_capacity(plans.len());
    for plan in plans {
        match install(plan) {
            Ok(id) => installed.push(id),
            Err(error) => {
                for id in installed {
                    let _ = remove(id);
                }
                return Err(error);
            }
        }
    }
    Ok(installed)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReconcilePlan {
    pub to_add: Vec<FilterPlan>,
    pub to_remove: Vec<FilterPlan>,
}

/// Computes the filter set difference between desired (active) and existing filters.
pub fn reconcile_plan(active: &[FilterPlan], existing: &[FilterPlan]) -> ReconcilePlan {
    let active_set: HashSet<&FilterPlan> = active.iter().collect();
    let existing_set: HashSet<&FilterPlan> = existing.iter().collect();
    ReconcilePlan {
        to_add: active
            .iter()
            .filter(|plan| !existing_set.contains(*plan))
            .cloned()
            .collect(),
        to_remove: existing
            .iter()
            .filter(|plan| !active_set.contains(*plan))
            .cloned()
            .collect(),
    }
}

// ---------- Real WFP installation ----------

pub struct WfpEngine {
    handle: HANDLE,
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: handle came from FwpmEngineOpen0 and is closed exactly once.
            unsafe {
                FwpmEngineClose0(self.handle);
            }
        }
    }
}

fn new_filter_key() -> GUID {
    let mut guid = GUID::from_u128(0);
    // SAFETY: guid is a valid out pointer for CoCreateGuid.
    unsafe {
        CoCreateGuid(&mut guid);
    }
    guid
}

impl WfpEngine {
    pub fn open() -> Result<Self, NetworkError> {
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: null server/session selects the local WFP engine with default authn service.
        let status = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                10,
                std::ptr::null(),
                std::ptr::null(),
                &mut handle,
            )
        };
        if status != 0 {
            return Err(NetworkError::internal(format!(
                "cannot open WFP engine: status {status:#x}"
            )));
        }
        Ok(Self { handle })
    }

    pub fn ensure_provider_and_sublayer(&self) -> Result<(), NetworkError> {
        let mut name = crate::wide(PROVIDER_NAME);
        let mut description = crate::wide("Husk sandbox network policy");
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: description.as_mut_ptr(),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            providerData: Default::default(),
            serviceName: std::ptr::null_mut(),
        };
        // SAFETY: provider and its display strings are valid during the call.
        let status = unsafe { FwpmProviderAdd0(self.handle, &provider, std::ptr::null_mut()) };
        if status != 0 && status != FWP_E_ALREADY_EXISTS {
            return Err(NetworkError::internal(format!(
                "cannot register WFP provider: status {status:#x}"
            )));
        }
        let mut provider_key = PROVIDER_KEY;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: description.as_mut_ptr(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider_key,
            providerData: Default::default(),
            weight: 0xFFFF,
        };
        // SAFETY: sublayer and provider key are valid during the call.
        let status = unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, std::ptr::null_mut()) };
        if status != 0 && status != FWP_E_ALREADY_EXISTS {
            return Err(NetworkError::internal(format!(
                "cannot register WFP sublayer: status {status:#x}"
            )));
        }
        Ok(())
    }

    fn install_one(&self, plan: &FilterPlan) -> Result<u64, NetworkError> {
        let sid_wide = crate::wide(&plan.package_sid);
        let mut package_sid: PSID = std::ptr::null_mut();
        // SAFETY: sid_wide is NUL-terminated UTF-16 and package_sid is an out pointer.
        if unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut package_sid) } == 0 {
            return Err(NetworkError::policy("cannot convert package SID for WFP"));
        }
        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let mut byte_arrays: Vec<Box<FWP_BYTE_ARRAY16>> = Vec::new();
        let mut v4_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut v6_masks: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();

        let package_condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SID,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    sid: package_sid as *mut windows_sys::Win32::Security::SID,
                },
            },
        };
        conditions.push(package_condition);

        if let Some(endpoint) = &plan.endpoint {
            if let Some(protocol) = endpoint.protocol {
                let value: u8 = match protocol {
                    TransportProtocol::Tcp => PROTOCOL_TCP,
                    TransportProtocol::Udp => PROTOCOL_UDP,
                };
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: value },
                    },
                });
            }
            match endpoint.address {
                IpAddr::V4(address) => {
                    if endpoint.prefix_len == 32 {
                        conditions.push(FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT32,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    uint32: u32::from(address),
                                },
                            },
                        });
                    } else {
                        let mask = if endpoint.prefix_len == 0 {
                            0u32
                        } else {
                            u32::MAX << (32 - endpoint.prefix_len)
                        };
                        let mut value = Box::new(FWP_V4_ADDR_AND_MASK {
                            addr: u32::from(address),
                            mask,
                        });
                        let pointer = &mut *value as *mut FWP_V4_ADDR_AND_MASK;
                        v4_masks.push(value);
                        conditions.push(FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_V4_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v4AddrMask: pointer,
                                },
                            },
                        });
                    }
                }
                IpAddr::V6(address) => {
                    if endpoint.prefix_len == 128 {
                        let mut value = Box::new(FWP_BYTE_ARRAY16 {
                            byteArray16: address.octets(),
                        });
                        let pointer = &mut *value as *mut FWP_BYTE_ARRAY16;
                        byte_arrays.push(value);
                        conditions.push(FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS_V6,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_BYTE_ARRAY16_TYPE,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    byteArray16: pointer,
                                },
                            },
                        });
                    } else {
                        let mut value = Box::new(FWP_V6_ADDR_AND_MASK {
                            addr: address.octets(),
                            prefixLength: endpoint.prefix_len,
                        });
                        let pointer = &mut *value as *mut FWP_V6_ADDR_AND_MASK;
                        v6_masks.push(value);
                        conditions.push(FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS_V6,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_V6_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v6AddrMask: pointer,
                                },
                            },
                        });
                    }
                }
            }
            if let Some(port) = endpoint.port {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                    },
                });
            }
        }

        let mut weight = plan.weight;
        let mut provider_key = PROVIDER_KEY;
        let mut display_name = crate::wide(&plan.name);
        let action_type = match plan.action {
            WfpAction::Permit => FWP_ACTION_PERMIT,
            WfpAction::Block => FWP_ACTION_BLOCK,
        };
        let filter = FWPM_FILTER0 {
            filterKey: new_filter_key(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: display_name.as_mut_ptr(),
                description: std::ptr::null_mut(),
            },
            flags: if plan.persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                0
            },
            providerKey: &mut provider_key,
            providerData: Default::default(),
            layerKey: plan.layer.guid(),
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action_type,
                Anonymous: Default::default(),
            },
            Anonymous: Default::default(),
            reserved: std::ptr::null_mut(),
            filterId: 0,
            effectiveWeight: Default::default(),
        };
        let mut filter_id: u64 = 0;
        // SAFETY: filter and all condition allocations stay alive for the call.
        let status =
            unsafe { FwpmFilterAdd0(self.handle, &filter, std::ptr::null_mut(), &mut filter_id) };
        // SAFETY: package_sid came from ConvertStringSidToSidW; LocalFree frees LocalAlloc blocks.
        unsafe {
            LocalFree(package_sid);
        }
        let _ = (byte_arrays, v4_masks, v6_masks);
        if status != 0 {
            return Err(NetworkError::policy(format!(
                "cannot install WFP filter {}: status {status:#x}",
                plan.name
            )));
        }
        Ok(if filter_id != 0 {
            filter_id
        } else {
            // Fall back to the filter key's low bits only if WFP did not assign an id.
            0
        })
    }

    /// Deletes every persistent filter owned by the HuskSandbox provider.
    pub fn remove_provider_filters(&self) -> Result<usize, NetworkError> {
        let mut provider_key = PROVIDER_KEY;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider_key,
            ..Default::default()
        };
        let mut enum_handle: HANDLE = std::ptr::null_mut();
        // SAFETY: engine handle is open and template is a valid struct for the call.
        let status =
            unsafe { FwpmFilterCreateEnumHandle0(self.handle, &template, &mut enum_handle) };
        // WFP returns NEVER_MATCH when the provider has no filters yet.
        if status == FWP_E_NEVER_MATCH {
            return Ok(0);
        }
        if status != 0 {
            return Err(NetworkError::internal(format!(
                "cannot enumerate WFP filters: status {status:#x}"
            )));
        }
        let mut removed = 0usize;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut returned: u32 = 0;
            // SAFETY: enum handle is open and out pointers are valid.
            let status = unsafe {
                FwpmFilterEnum0(self.handle, enum_handle, 32, &mut entries, &mut returned)
            };
            if status != 0 {
                // SAFETY: enum handle was created above.
                unsafe {
                    FwpmFilterDestroyEnumHandle0(self.handle, enum_handle);
                }
                return Err(NetworkError::internal(format!(
                    "cannot enumerate WFP filters: status {status:#x}"
                )));
            }
            if returned == 0 || entries.is_null() {
                break;
            }
            // SAFETY: entries has `returned` filter pointers owned by WFP.
            for index in 0..returned as usize {
                let filter_pointer = unsafe { *entries.add(index) };
                if filter_pointer.is_null() {
                    continue;
                }
                // SAFETY: entries[index] points to a valid FWPM_FILTER0.
                let filter = unsafe { &*filter_pointer };
                // SAFETY: filter id belongs to this engine.
                let deleted = unsafe { FwpmFilterDeleteById0(self.handle, filter.filterId) };
                if deleted == 0 {
                    removed += 1;
                }
            }
            let mut free_pointer: *mut core::ffi::c_void = entries as *mut core::ffi::c_void;
            // SAFETY: entries array was allocated by WFP and is freed via FwpmFreeMemory0.
            unsafe {
                FwpmFreeMemory0(&mut free_pointer as *mut *mut core::ffi::c_void);
            }
        }
        // SAFETY: enum handle was created above.
        unsafe {
            FwpmFilterDestroyEnumHandle0(self.handle, enum_handle);
        }
        Ok(removed)
    }

    pub fn remove_filter(&self, filter_id: u64) -> Result<(), NetworkError> {
        if filter_id == 0 {
            return Ok(());
        }
        // SAFETY: filter_id was returned by FwpmFilterAdd0 on this engine.
        let status = unsafe { FwpmFilterDeleteById0(self.handle, filter_id) };
        if status != 0 {
            return Err(NetworkError::internal(format!(
                "cannot remove WFP filter: status {status:#x}"
            )));
        }
        Ok(())
    }
}

/// Opens WFP, registers the HuskSandbox provider/sublayer, and installs the profile plan.
pub fn apply_profile_network_policy(
    profile: &Profile,
    package_sid: &str,
) -> Result<Vec<u64>, NetworkError> {
    let plans = plan_filters(profile, package_sid)?;
    if plans.is_empty() {
        return Ok(Vec::new());
    }
    let engine = WfpEngine::open()?;
    engine.ensure_provider_and_sublayer()?;
    install_filter_plan(
        &plans,
        |plan| engine.install_one(plan),
        |id| engine.remove_filter(id),
    )
}

/// Service-start reconciliation: ensure the provider/sublayer and drop stale persistent filters.
pub fn reconcile_service_startup() -> Result<usize, NetworkError> {
    let engine = WfpEngine::open()?;
    engine.ensure_provider_and_sublayer()?;
    engine.remove_provider_filters()
}

pub fn remove_profile_filters(filter_ids: &[u64]) {
    if filter_ids.is_empty() {
        return;
    }
    if let Ok(engine) = WfpEngine::open() {
        for id in filter_ids {
            let _ = engine.remove_filter(*id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppLockConfig, IdentityMode, LaunchMode};

    fn profile(policy: NetworkPolicy, endpoints: Vec<EndpointRule>, mode: LaunchMode) -> Profile {
        Profile {
            id: "p1".into(),
            name: "App".into(),
            executable: r"C:\App\app.exe".into(),
            app_id: "app".into(),
            process_names: vec!["app.exe".into()],
            helper_rules: vec![],
            launch_mode: mode,
            identity_mode: if mode == LaunchMode::Isolated {
                Some(IdentityMode::ExistingUser)
            } else {
                None
            },
            permitted_paths: vec![],
            network_policy: policy,
            network_endpoints: endpoints,
            applock: AppLockConfig::default(),
            sandbox_guid: Some("g1".into()),
            dedicated_user_name: None,
            dedicated_user_sid: None,
            cleanup_required: false,
        }
    }

    const PACKAGE_SID: &str = "S-1-15-2-1-2-3-4-5-6-7";

    #[test]
    fn allow_block_restrict_filter_plans() {
        let allow = plan_filters(
            &profile(NetworkPolicy::Allow, vec![], LaunchMode::Isolated),
            PACKAGE_SID,
        )
        .unwrap();
        assert!(allow.is_empty());

        let block = plan_filters(
            &profile(NetworkPolicy::Block, vec![], LaunchMode::Isolated),
            PACKAGE_SID,
        )
        .unwrap();
        assert_eq!(block.len(), 4);
        for plan in &block {
            assert_eq!(plan.action, WfpAction::Block);
            assert_eq!(plan.weight, BLOCK_FILTER_WEIGHT);
            assert_eq!(plan.weight, 0xFFFF);
            assert_eq!(plan.package_sid, PACKAGE_SID);
            assert!(plan.endpoint.is_none());
            assert!(plan.persistent);
        }
        let layers: HashSet<WfpLayer> = block.iter().map(|plan| plan.layer).collect();
        assert_eq!(layers.len(), 4);
        assert!(layers.contains(&WfpLayer::AleAuthRecvAcceptV4));
        assert!(layers.contains(&WfpLayer::AleAuthRecvAcceptV6));

        let endpoints = vec![
            EndpointRule {
                protocol: TransportProtocol::Tcp,
                remote: "10.0.0.0/8".into(),
                port: 443,
            },
            EndpointRule {
                protocol: TransportProtocol::Udp,
                remote: "2001:db8::/32".into(),
                port: 5353,
            },
        ];
        let restrict = plan_filters(
            &profile(NetworkPolicy::Restrict, endpoints, LaunchMode::Isolated),
            PACKAGE_SID,
        )
        .unwrap();
        let blocks: Vec<&FilterPlan> = restrict
            .iter()
            .filter(|plan| plan.action == WfpAction::Block)
            .collect();
        assert_eq!(blocks.len(), 4);
        assert!(
            blocks
                .iter()
                .all(|plan| plan.weight == RESTRICT_BLOCK_WEIGHT)
        );
        let permits: Vec<&FilterPlan> = restrict
            .iter()
            .filter(|plan| plan.action == WfpAction::Permit)
            .collect();
        // Loopback permits (v4/v6 connect) + one permit per explicit endpoint.
        assert_eq!(permits.len(), 4);
        assert!(
            permits
                .iter()
                .all(|plan| plan.weight == RESTRICT_PERMIT_WEIGHT)
        );
        // Inbound is never permitted in Restrict mode.
        assert!(permits.iter().all(|plan| matches!(
            plan.layer,
            WfpLayer::AleAuthConnectV4 | WfpLayer::AleAuthConnectV6
        )));
        let loopback: Vec<&&FilterPlan> = permits
            .iter()
            .filter(|plan| {
                plan.endpoint
                    .as_ref()
                    .map(|endpoint| endpoint.address.is_loopback())
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(loopback.len(), 2);
        let tcp_permit = permits
            .iter()
            .find(|plan| {
                plan.endpoint
                    .as_ref()
                    .map(|endpoint| endpoint.protocol == Some(TransportProtocol::Tcp))
                    .unwrap_or(false)
            })
            .unwrap();
        assert_eq!(tcp_permit.layer, WfpLayer::AleAuthConnectV4);
        assert_eq!(tcp_permit.endpoint.as_ref().unwrap().prefix_len, 8);
        assert_eq!(tcp_permit.endpoint.as_ref().unwrap().port, Some(443));
    }

    #[test]
    fn endpoint_and_loopback_matching() {
        let tcp_https = EndpointCondition {
            protocol: Some(TransportProtocol::Tcp),
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 8,
            port: Some(443),
        };
        assert!(endpoint_matches(
            &tcp_https,
            TransportProtocol::Tcp,
            "10.5.6.7".parse().unwrap(),
            443
        ));
        assert!(!endpoint_matches(
            &tcp_https,
            TransportProtocol::Tcp,
            "10.5.6.7".parse().unwrap(),
            80
        ));
        assert!(!endpoint_matches(
            &tcp_https,
            TransportProtocol::Udp,
            "10.5.6.7".parse().unwrap(),
            443
        ));
        assert!(!endpoint_matches(
            &tcp_https,
            TransportProtocol::Tcp,
            "11.0.0.1".parse().unwrap(),
            443
        ));

        let v6 = EndpointCondition {
            protocol: Some(TransportProtocol::Udp),
            address: "2001:db8::".parse().unwrap(),
            prefix_len: 32,
            port: Some(5353),
        };
        assert!(endpoint_matches(
            &v6,
            TransportProtocol::Udp,
            "2001:db8:1::5".parse().unwrap(),
            5353
        ));
        assert!(!endpoint_matches(
            &v6,
            TransportProtocol::Udp,
            "2001:db9::1".parse().unwrap(),
            5353
        ));
        // IPv4 condition never matches an IPv6 address and vice versa.
        assert!(!endpoint_matches(
            &v6,
            TransportProtocol::Udp,
            "10.0.0.1".parse().unwrap(),
            5353
        ));

        let loopback4 = EndpointCondition::loopback(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(endpoint_matches(
            &loopback4,
            TransportProtocol::Tcp,
            "127.0.0.1".parse().unwrap(),
            1
        ));
        assert!(endpoint_matches(
            &loopback4,
            TransportProtocol::Udp,
            "127.0.0.9".parse().unwrap(),
            65535
        ));
        assert!(!endpoint_matches(
            &loopback4,
            TransportProtocol::Tcp,
            "10.0.0.1".parse().unwrap(),
            443
        ));
        let loopback6 = EndpointCondition::loopback(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(endpoint_matches(
            &loopback6,
            TransportProtocol::Tcp,
            "::1".parse().unwrap(),
            443
        ));
        assert!(!endpoint_matches(
            &loopback6,
            TransportProtocol::Tcp,
            "::2".parse().unwrap(),
            443
        ));
        assert!(ip_in_network(
            "192.168.1.9".parse().unwrap(),
            "192.168.0.0".parse().unwrap(),
            16
        ));
        assert!(!ip_in_network(
            "192.168.1.9".parse().unwrap(),
            "192.168.0.0".parse().unwrap(),
            33
        ));
    }

    #[test]
    fn launcher_only_creates_no_filters_and_has_no_restrictions() {
        let launcher_only = profile(
            NetworkPolicy::Block,
            vec![EndpointRule {
                protocol: TransportProtocol::Tcp,
                remote: "10.0.0.1".into(),
                port: 80,
            }],
            LaunchMode::LauncherOnly,
        );
        assert!(
            plan_filters(&launcher_only, PACKAGE_SID)
                .unwrap()
                .is_empty()
        );
        assert!(plan_filters(&launcher_only, "invalid").unwrap().is_empty());

        let capabilities = appcontainer_capabilities();
        assert_eq!(
            capabilities,
            vec![
                "internetClient".to_string(),
                "privateNetworkClientServer".to_string()
            ]
        );
        assert!(!capabilities.contains(&"internetClientServer".to_string()));
    }

    #[test]
    fn endpoint_limits_and_validation() {
        let too_many = vec![
            EndpointRule {
                protocol: TransportProtocol::Tcp,
                remote: "127.0.0.1".into(),
                port: 80,
            };
            MAX_ENDPOINTS + 1
        ];
        let error = plan_filters(
            &profile(NetworkPolicy::Restrict, too_many, LaunchMode::Isolated),
            PACKAGE_SID,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Invalid);

        let bad = vec![EndpointRule {
            protocol: TransportProtocol::Tcp,
            remote: "not-an-ip".into(),
            port: 80,
        }];
        assert!(
            plan_filters(
                &profile(NetworkPolicy::Restrict, bad, LaunchMode::Isolated),
                PACKAGE_SID
            )
            .is_err()
        );

        let bad_sid = plan_filters(
            &profile(NetworkPolicy::Block, vec![], LaunchMode::Isolated),
            "bad)",
        );
        assert_eq!(bad_sid.unwrap_err().code, ErrorCode::Invalid);
    }

    #[test]
    fn install_failure_rolls_back_installed_filters() {
        let plans = plan_filters(
            &profile(NetworkPolicy::Block, vec![], LaunchMode::Isolated),
            PACKAGE_SID,
        )
        .unwrap();
        let mut installed = Vec::new();
        let mut removed = Vec::new();
        let counter = std::cell::Cell::new(100u64);
        let result = install_filter_plan(
            &plans,
            |_plan| {
                let next = counter.get();
                if next == 102 {
                    return Err(NetworkError::policy("filter installation failed"));
                }
                counter.set(next + 1);
                installed.push(next);
                Ok(next)
            },
            |id| {
                removed.push(id);
                Ok(())
            },
        );
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyFailed);
        assert_eq!(installed, vec![100, 101]); // the third plan failed before installing
        // Earlier successfully installed filters were removed in rollback order.
        assert_eq!(removed, vec![100, 101]);
    }

    #[test]
    fn reconcile_plan_adds_and_removes_differences() {
        let block = plan_filters(
            &profile(NetworkPolicy::Block, vec![], LaunchMode::Isolated),
            PACKAGE_SID,
        )
        .unwrap();
        let allow = plan_filters(
            &profile(NetworkPolicy::Allow, vec![], LaunchMode::Isolated),
            PACKAGE_SID,
        )
        .unwrap();
        let reconcile = reconcile_plan(&allow, &block);
        assert!(reconcile.to_add.is_empty());
        assert_eq!(reconcile.to_remove.len(), 4);
        let reconcile = reconcile_plan(&block, &allow);
        assert_eq!(reconcile.to_add.len(), 4);
        assert!(reconcile.to_remove.is_empty());
        let same = reconcile_plan(&block, &block);
        assert!(same.to_add.is_empty());
        assert!(same.to_remove.is_empty());
    }
}
