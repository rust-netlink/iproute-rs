// SPDX-License-Identifier: MIT

use std::collections::HashMap;

use iproute_rs::{CliError, mac_to_string, parse_mac_str};
use rtnetlink::{
    LinkBridge, LinkMessageBuilder,
    packet_route::link::{
        BridgeBooleanOptionFlags as BoolOptFlags, BridgeGroupFwdMask,
        BridgeMulticastIgmpVersion, BridgeMulticastMldVersion,
        BridgeMulticastRouterType, BridgePortState, BridgeQuerierState,
        BridgeStpMode, InfoBridge, InfoBridgePort, InfoPortData, InfoPortKind,
        LinkInfo,
    },
};
use serde::Serialize;

use super::parse::{
    extract_link_info, parse_from_str, parse_on_off_01, parse_u8, parse_u16,
    parse_u32, parse_u64,
};
use crate::link::{LinkBaseConf, set::get_ifindex_by_name};

#[derive(Serialize)]
pub(crate) struct CliLinkInfoDataBridge {
    forward_delay: u32,
    hello_time: u32,
    max_age: u32,
    ageing_time: u32,
    stp_state: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    stp_mode: Option<String>,
    priority: u16,
    vlan_filtering: u8,
    vlan_protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridge_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_id: Option<String>,
    root_port: u16,
    root_path_cost: u32,
    topology_change: u8,
    topology_change_detected: u8,
    hello_timer: u64,
    tcn_timer: u64,
    topology_change_timer: u64,
    gc_timer: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    fdb_n_learned: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fdb_max_learned: Option<u32>,
    vlan_default_pvid: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    vlan_stats_enabled: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vlan_stats_per_port: Option<u8>,
    group_fwd_mask: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    group_addr: String,
    mcast_snooping: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    no_linklocal_learn: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcast_vlan_snooping: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mst_enabled: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mdb_offload_fail_notification: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fdb_local_vlan_0: Option<u8>,
    mcast_router: u8,
    mcast_query_use_ifaddr: u8,
    mcast_querier: u8,
    mcast_hash_elasticity: u32,
    mcast_hash_max: u32,
    mcast_last_member_cnt: u32,
    mcast_startup_query_cnt: u32,
    mcast_last_member_intvl: u64,
    mcast_membership_intvl: u64,
    mcast_querier_intvl: u64,
    mcast_query_intvl: u64,
    mcast_query_response_intvl: u64,
    mcast_startup_query_intvl: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcast_stats_enabled: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcast_igmp_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcast_mld_version: Option<u8>,
    nf_call_iptables: u8,
    nf_call_ip6tables: u8,
    nf_call_arptables: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcast_querier_ipv4_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcast_querier_ipv6_addr: Option<String>,
}

impl From<&[InfoBridge]> for CliLinkInfoDataBridge {
    fn from(info: &[InfoBridge]) -> Self {
        use rtnetlink::packet_route::link::InfoBridge;

        let mut forward_delay = 0;
        let mut hello_time = 0;
        let mut max_age = 0;
        let mut ageing_time = 0;
        let mut stp_state = 0;
        let mut stp_mode = None;
        let mut priority = 0;
        let mut vlan_filtering = 0;
        let mut vlan_protocol = String::new();
        let mut bridge_id = None;
        let mut root_id = None;
        let mut root_port = 0;
        let mut root_path_cost = 0;
        let mut topology_change = 0;
        let mut topology_change_detected = 0;
        let mut hello_timer = 0;
        let mut tcn_timer = 0;
        let mut topology_change_timer = 0;
        let mut gc_timer = 0;
        let mut group_fwd_mask_val = 0u16;
        let mut group_addr = String::new();
        let mut mcast_router = 0;
        let mut mcast_snooping = 0;
        let mut mcast_query_use_ifaddr = 0;
        let mut mcast_querier = 0;
        let mut mcast_hash_elasticity = 0;
        let mut mcast_hash_max = 0;
        let mut mcast_last_member_cnt = 0;
        let mut mcast_startup_query_cnt = 0;
        let mut mcast_last_member_intvl = 0;
        let mut mcast_membership_intvl = 0;
        let mut mcast_querier_intvl = 0;
        let mut mcast_query_intvl = 0;
        let mut mcast_query_response_intvl = 0;
        let mut mcast_startup_query_intvl = 0;
        let mut nf_call_iptables = 0;
        let mut nf_call_ip6tables = 0;
        let mut nf_call_arptables = 0;
        let mut vlan_default_pvid = 0;
        let mut vlan_stats_enabled = None;
        let mut vlan_stats_per_port = None;
        let mut mcast_stats_enabled = None;
        let mut mcast_igmp_version = None;
        let mut mcast_mld_version = None;
        let mut fdb_n_learned = None;
        let mut fdb_max_learned = None;
        let mut no_linklocal_learn = None;
        let mut mcast_vlan_snooping = None;
        let mut mst_enabled = None;
        let mut mdb_offload_fail_notification = None;
        let mut fdb_local_vlan_0 = None;
        let mut mcast_querier_ipv4_addr = None;
        let mut mcast_querier_ipv6_addr = None;

        for nla in info {
            match nla {
                InfoBridge::ForwardDelay(v) => forward_delay = *v,
                InfoBridge::HelloTime(v) => hello_time = *v,
                InfoBridge::MaxAge(v) => max_age = *v,
                InfoBridge::AgeingTime(v) => ageing_time = *v,
                InfoBridge::StpState(v) => stp_state = (*v).into(),
                InfoBridge::StpMode(v) => {
                    stp_mode = Some(match *v {
                        BridgeStpMode::Auto => "auto".to_string(),
                        BridgeStpMode::User => "user".to_string(),
                        BridgeStpMode::Kernel => "kernel".to_string(),
                        _ => "(unknown)".to_string(),
                    });
                }
                InfoBridge::Priority(v) => priority = *v,
                InfoBridge::VlanFiltering(v) => {
                    vlan_filtering = if *v { 1 } else { 0 }
                }
                InfoBridge::VlanProtocol(v) => vlan_protocol = v.to_string(),
                InfoBridge::BridgeId(v) => {
                    bridge_id = Some(format_bridge_id(v.priority, v.address));
                }
                InfoBridge::RootId(v) => {
                    root_id = Some(format_bridge_id(v.priority, v.address));
                }
                InfoBridge::RootPort(v) => root_port = *v,
                InfoBridge::RootPathCost(v) => root_path_cost = *v,
                InfoBridge::TopologyChange(v) => topology_change = u8::from(*v),
                InfoBridge::TopologyChangeDetected(v) => {
                    topology_change_detected = u8::from(*v)
                }
                InfoBridge::HelloTimer(v) => hello_timer = *v,
                InfoBridge::TcnTimer(v) => tcn_timer = *v,
                InfoBridge::TopologyChangeTimer(v) => {
                    topology_change_timer = *v
                }
                InfoBridge::GcTimer(v) => gc_timer = *v,
                InfoBridge::GroupFwdMask(v) => group_fwd_mask_val = v.bits(),
                InfoBridge::GroupAddr(v) => group_addr = mac_to_string(v),
                InfoBridge::MulticastRouter(v) => mcast_router = (*v).into(),
                InfoBridge::MulticastSnooping(v) => {
                    mcast_snooping = (*v).into()
                }
                InfoBridge::MulticastQueryUseIfaddr(v) => {
                    mcast_query_use_ifaddr = (*v).into()
                }
                InfoBridge::MulticastQuerier(v) => mcast_querier = (*v).into(),
                InfoBridge::MulticastHashElasticity(v) => {
                    mcast_hash_elasticity = *v
                }
                InfoBridge::MulticastHashMax(v) => mcast_hash_max = *v,
                InfoBridge::MulticastLastMemberCount(v) => {
                    mcast_last_member_cnt = *v
                }
                InfoBridge::MulticastStartupQueryCount(v) => {
                    mcast_startup_query_cnt = *v
                }
                InfoBridge::MulticastLastMemberInterval(v) => {
                    mcast_last_member_intvl = *v
                }
                InfoBridge::MulticastMembershipInterval(v) => {
                    mcast_membership_intvl = *v
                }
                InfoBridge::MulticastQuerierInterval(v) => {
                    mcast_querier_intvl = *v
                }
                InfoBridge::MulticastQueryInterval(v) => mcast_query_intvl = *v,
                InfoBridge::MulticastQueryResponseInterval(v) => {
                    mcast_query_response_intvl = *v
                }
                InfoBridge::MulticastStartupQueryInterval(v) => {
                    mcast_startup_query_intvl = *v
                }
                InfoBridge::NfCallIpTables(v) => nf_call_iptables = (*v).into(),
                InfoBridge::NfCallIp6Tables(v) => {
                    nf_call_ip6tables = (*v).into()
                }
                InfoBridge::NfCallArpTables(v) => {
                    nf_call_arptables = (*v).into()
                }
                InfoBridge::VlanDefaultPvid(v) => vlan_default_pvid = *v,
                InfoBridge::VlanStatsEnabled(v) => {
                    vlan_stats_enabled = Some((*v).into())
                }
                InfoBridge::VlanStatsPerPort(v) => {
                    vlan_stats_per_port = Some((*v).into())
                }
                InfoBridge::MulticastStatsEnabled(v) => {
                    mcast_stats_enabled = Some((*v).into())
                }
                InfoBridge::MulticastIgmpVersion(v) => {
                    mcast_igmp_version = Some(u8::from(*v))
                }
                InfoBridge::MulticastMldVersion(v) => {
                    mcast_mld_version = Some(u8::from(*v))
                }
                InfoBridge::FdbNLearned(v) => fdb_n_learned = Some(*v),
                InfoBridge::FdbMaxLearned(v) => fdb_max_learned = Some(*v),
                InfoBridge::MultiBoolOpt(opts) => {
                    if opts.mask.contains(BoolOptFlags::NoLinkLocalLearn) {
                        no_linklocal_learn = Some(
                            opts.value
                                .contains(BoolOptFlags::NoLinkLocalLearn)
                                .into(),
                        );
                    }
                    if opts.mask.contains(BoolOptFlags::VlanMulticastSnooping) {
                        mcast_vlan_snooping = Some(
                            opts.value
                                .contains(BoolOptFlags::VlanMulticastSnooping)
                                .into(),
                        );
                    }
                    if opts.mask.contains(BoolOptFlags::MstEnable) {
                        mst_enabled = Some(
                            opts.value.contains(BoolOptFlags::MstEnable).into(),
                        );
                    }
                    if opts.mask.contains(BoolOptFlags::MdbOffloadFailNotif) {
                        mdb_offload_fail_notification = Some(
                            opts.value
                                .contains(BoolOptFlags::MdbOffloadFailNotif)
                                .into(),
                        );
                    }
                    if opts.mask.contains(BoolOptFlags::FdbLocalVlan0) {
                        fdb_local_vlan_0 = Some(
                            opts.value
                                .contains(BoolOptFlags::FdbLocalVlan0)
                                .into(),
                        );
                    }
                }
                InfoBridge::MulticastQuerierState(states) => {
                    for state in states {
                        match state {
                            BridgeQuerierState::Ipv4Address(a) => {
                                mcast_querier_ipv4_addr = Some(a.to_string());
                            }
                            BridgeQuerierState::Ipv6Address(a) => {
                                mcast_querier_ipv6_addr = Some(a.to_string());
                            }
                            _ => (),
                        }
                    }
                }
                _ => (),
            }
        }

        let group_fwd_mask = format!("{}", group_fwd_mask_val);

        Self {
            forward_delay,
            hello_time,
            max_age,
            ageing_time,
            stp_state,
            stp_mode,
            priority,
            vlan_filtering,
            vlan_protocol,
            bridge_id,
            root_id,
            root_port,
            root_path_cost,
            topology_change,
            topology_change_detected,
            hello_timer,
            tcn_timer,
            topology_change_timer,
            gc_timer,
            fdb_n_learned,
            fdb_max_learned,
            vlan_default_pvid,
            vlan_stats_enabled,
            vlan_stats_per_port,
            group_fwd_mask,
            group_addr,
            mcast_snooping,
            no_linklocal_learn,
            mcast_vlan_snooping,
            mst_enabled,
            mdb_offload_fail_notification,
            fdb_local_vlan_0,
            mcast_router,
            mcast_query_use_ifaddr,
            mcast_querier,
            mcast_hash_elasticity,
            mcast_hash_max,
            mcast_last_member_cnt,
            mcast_startup_query_cnt,
            mcast_last_member_intvl,
            mcast_membership_intvl,
            mcast_querier_intvl,
            mcast_query_intvl,
            mcast_query_response_intvl,
            mcast_startup_query_intvl,
            mcast_stats_enabled,
            mcast_igmp_version,
            mcast_mld_version,
            nf_call_iptables,
            nf_call_ip6tables,
            nf_call_arptables,
            mcast_querier_ipv4_addr,
            mcast_querier_ipv6_addr,
        }
    }
}

impl std::fmt::Display for CliLinkInfoDataBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "forward_delay {}", self.forward_delay)?;
        write!(f, " hello_time {}", self.hello_time)?;
        write!(f, " max_age {}", self.max_age)?;
        write!(f, " ageing_time {}", self.ageing_time)?;
        write!(f, " stp_state {}", self.stp_state)?;
        if let Some(v) = &self.stp_mode {
            write!(f, " stp_mode {v}")?;
        }
        write!(f, " priority {}", self.priority)?;
        write!(f, " vlan_filtering {}", self.vlan_filtering)?;
        write!(f, " vlan_protocol {}", self.vlan_protocol)?;
        if let Some(bid) = &self.bridge_id {
            write!(f, " bridge_id {}", bid)?;
        }
        if let Some(rid) = &self.root_id {
            write!(f, " designated_root {}", rid)?;
        }
        write!(f, " root_port {}", self.root_port)?;
        write!(f, " root_path_cost {}", self.root_path_cost)?;
        write!(f, " topology_change {}", self.topology_change)?;
        write!(
            f,
            " topology_change_detected {}",
            self.topology_change_detected
        )?;
        write!(f, " hello_timer {}", format_bridge_timer(self.hello_timer))?;
        write!(f, " tcn_timer {}", format_bridge_timer(self.tcn_timer))?;
        write!(
            f,
            " topology_change_timer {}",
            format_bridge_timer(self.topology_change_timer)
        )?;
        write!(f, " gc_timer {}", format_bridge_timer(self.gc_timer))?;
        if let Some(v) = self.fdb_n_learned {
            write!(f, " fdb_n_learned {}", v)?;
        }
        if let Some(v) = self.fdb_max_learned {
            write!(f, " fdb_max_learned {}", v)?;
        }
        write!(f, " vlan_default_pvid {}", self.vlan_default_pvid)?;
        if let Some(v) = self.vlan_stats_enabled {
            write!(f, " vlan_stats_enabled {}", v)?;
        }
        if let Some(v) = self.vlan_stats_per_port {
            write!(f, " vlan_stats_per_port {}", v)?;
        }
        let mask_val: u16 = self.group_fwd_mask.parse().unwrap_or(0);
        if mask_val == 0 {
            write!(f, " group_fwd_mask {}", mask_val)?;
        } else {
            write!(f, " group_fwd_mask {:#x}", mask_val)?;
        }
        if !self.group_addr.is_empty() {
            write!(f, " group_address {}", self.group_addr)?;
        }
        write!(f, " mcast_snooping {}", self.mcast_snooping)?;
        if let Some(v) = self.no_linklocal_learn {
            write!(f, " no_linklocal_learn {v}")?;
        }
        if let Some(v) = self.mcast_vlan_snooping {
            write!(f, " mcast_vlan_snooping {v}")?;
        }
        if let Some(v) = self.mst_enabled {
            write!(f, " mst_enabled {v}")?;
        }
        if let Some(v) = self.mdb_offload_fail_notification {
            write!(f, " mdb_offload_fail_notification {v}")?;
        }
        if let Some(v) = self.fdb_local_vlan_0 {
            write!(f, " fdb_local_vlan_0 {v}")?;
        }
        write!(f, " mcast_router {}", self.mcast_router)?;
        write!(f, " mcast_query_use_ifaddr {}", self.mcast_query_use_ifaddr)?;
        write!(f, " mcast_querier {}", self.mcast_querier)?;
        if let Some(addr) = &self.mcast_querier_ipv4_addr {
            write!(f, " mcast_querier_ipv4_addr {}", addr)?;
        }
        if let Some(addr) = &self.mcast_querier_ipv6_addr {
            write!(f, " mcast_querier_ipv6_addr {}", addr)?;
        }
        write!(f, " mcast_hash_elasticity {}", self.mcast_hash_elasticity)?;
        write!(f, " mcast_hash_max {}", self.mcast_hash_max)?;
        write!(f, " mcast_last_member_count {}", self.mcast_last_member_cnt)?;
        write!(
            f,
            " mcast_startup_query_count {}",
            self.mcast_startup_query_cnt
        )?;
        write!(
            f,
            " mcast_last_member_interval {}",
            self.mcast_last_member_intvl
        )?;
        write!(
            f,
            " mcast_membership_interval {}",
            self.mcast_membership_intvl
        )?;
        write!(f, " mcast_querier_interval {}", self.mcast_querier_intvl)?;
        write!(f, " mcast_query_interval {}", self.mcast_query_intvl)?;
        write!(
            f,
            " mcast_query_response_interval {}",
            self.mcast_query_response_intvl
        )?;
        write!(
            f,
            " mcast_startup_query_interval {}",
            self.mcast_startup_query_intvl
        )?;
        if let Some(v) = self.mcast_stats_enabled {
            write!(f, " mcast_stats_enabled {}", v)?;
        }
        if let Some(v) = self.mcast_igmp_version {
            write!(f, " mcast_igmp_version {}", v)?;
        }
        if let Some(v) = self.mcast_mld_version {
            write!(f, " mcast_mld_version {}", v)?;
        }
        write!(f, " nf_call_iptables {}", self.nf_call_iptables)?;
        write!(f, " nf_call_ip6tables {}", self.nf_call_ip6tables)?;
        write!(f, " nf_call_arptables {}", self.nf_call_arptables)?;
        Ok(())
    }
}

#[derive(Serialize)]
pub(crate) struct CliLinkInfoDataBridgePort {
    state: String,
    priority: u32,
    cost: u32,
    hairpin: bool,
    guard: bool,
    root_block: bool,
    fastleave: bool,
    learning: bool,
    flood: bool,
    id: String,
    no: String,
    designated_port: u32,
    designated_cost: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridge_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_id: Option<String>,
    hold_timer: u64,
    message_age_timer: u64,
    forward_delay_timer: u64,
    topology_change_ack: u8,
    config_pending: u8,
    proxy_arp: bool,
    proxy_arp_wifi: bool,
    multicast_router: u8,
    mcast_flood: bool,
    bcast_flood: bool,
    mcast_to_unicast: bool,
    neigh_suppress: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    neigh_vlan_suppress: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    neigh_forward_grat: Option<bool>,
    group_fwd_mask: String,
    group_fwd_mask_str: String,
    vlan_tunnel: bool,
    isolated: bool,
    locked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    mab: Option<bool>,
    #[serde(skip_serializing)]
    backup_port: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "backup_port")]
    backup_port_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_nhid: Option<u32>,
}

impl CliLinkInfoDataBridgePort {
    pub(crate) fn resolve_link(&mut self, index_2_name: &HashMap<u32, String>) {
        if let Some(idx) = self.backup_port
            && let Some(name) = index_2_name.get(&idx)
        {
            self.backup_port_name = Some(name.clone());
        }
    }
}

impl From<&[InfoBridgePort]> for CliLinkInfoDataBridgePort {
    fn from(info: &[InfoBridgePort]) -> Self {
        let mut state = String::new();
        let mut priority = 0;
        let mut cost = 0;
        let mut hairpin = false;
        let mut guard = false;
        let mut root_block = false;
        let mut fastleave = false;
        let mut learning = false;
        let mut flood = false;
        let mut id = String::new();
        let mut no = String::new();
        let mut designated_port = 0;
        let mut designated_cost = 0;
        let mut bridge_id = None;
        let mut root_id = None;
        let mut hold_timer = 0;
        let mut message_age_timer = 0;
        let mut forward_delay_timer = 0;
        let mut topology_change_ack = 0;
        let mut config_pending = 0;
        let mut proxy_arp = false;
        let mut proxy_arp_wifi = false;
        let mut multicast_router = 0;
        let mut mcast_flood = false;
        let mut bcast_flood = false;
        let mut mcast_to_unicast = false;
        let mut neigh_suppress = false;
        let mut neigh_vlan_suppress = None;
        let mut neigh_forward_grat = None;
        let mut group_fwd_mask: u16 = 0;
        let mut vlan_tunnel = false;
        let mut isolated = false;
        let mut locked = false;
        let mut mab = None;
        let mut backup_port = None;
        let mut backup_nhid = None;

        for nla in info {
            match nla {
                InfoBridgePort::State(v) => {
                    state = v.to_string();
                }
                InfoBridgePort::Priority(v) => priority = *v as u32,
                InfoBridgePort::Cost(v) => cost = *v,
                InfoBridgePort::HairpinMode(v) => hairpin = *v,
                InfoBridgePort::Guard(v) => guard = *v,
                InfoBridgePort::Protect(v) => root_block = *v,
                InfoBridgePort::FastLeave(v) => fastleave = *v,
                InfoBridgePort::Learning(v) => learning = *v,
                InfoBridgePort::UnicastFlood(v) => flood = *v,
                InfoBridgePort::PortId(v) => id = format!("{:#x}", v),
                InfoBridgePort::PortNumber(v) => no = format!("{:#x}", v),
                InfoBridgePort::DesignatedPort(v) => {
                    designated_port = *v as u32
                }
                InfoBridgePort::DesignatedCost(v) => {
                    designated_cost = *v as u32
                }
                InfoBridgePort::BridgeId(v) => {
                    bridge_id = Some(format_bridge_id(v.priority, v.address));
                }
                InfoBridgePort::RootId(v) => {
                    root_id = Some(format_bridge_id(v.priority, v.address));
                }
                InfoBridgePort::HoldTimer(v) => hold_timer = *v,
                InfoBridgePort::MessageAgeTimer(v) => message_age_timer = *v,
                InfoBridgePort::ForwardDelayTimer(v) => {
                    forward_delay_timer = *v
                }
                InfoBridgePort::TopologyChangeAck(v) => {
                    topology_change_ack = if *v { 1 } else { 0 }
                }
                InfoBridgePort::ConfigPending(v) => {
                    config_pending = if *v { 1 } else { 0 }
                }
                InfoBridgePort::ProxyArp(v) => proxy_arp = *v,
                InfoBridgePort::ProxyArpWifi(v) => proxy_arp_wifi = *v,
                InfoBridgePort::MulticastRouter(v) => {
                    multicast_router = (*v).into()
                }
                InfoBridgePort::MulticastFlood(v) => mcast_flood = *v,
                InfoBridgePort::BroadcastFlood(v) => bcast_flood = *v,
                InfoBridgePort::MulticastToUnicast(v) => mcast_to_unicast = *v,
                InfoBridgePort::NeighSuppress(v) => neigh_suppress = *v,
                InfoBridgePort::NeighVlanSuppress(v) => {
                    neigh_vlan_suppress = Some(*v)
                }
                InfoBridgePort::NeighForwardGrat(v) => {
                    neigh_forward_grat = Some(*v)
                }
                InfoBridgePort::GroupFwdMask(v) => group_fwd_mask = v.bits(),
                InfoBridgePort::VlanTunnel(v) => vlan_tunnel = *v,
                InfoBridgePort::Isolated(v) => isolated = *v,
                InfoBridgePort::Locked(v) => locked = *v,
                InfoBridgePort::Mab(v) => mab = Some(*v),
                InfoBridgePort::BackupPort(v) => {
                    if *v != 0 {
                        backup_port = Some(*v);
                    }
                }
                InfoBridgePort::BackupNextHopId(v) if *v != 0 => {
                    backup_nhid = Some(*v);
                }
                _ => (),
            }
        }

        let group_fwd_mask_str = if group_fwd_mask == 0 {
            "0x0".to_string()
        } else {
            format!("{:#x}", group_fwd_mask)
        };

        let group_fwd_mask_string = format!("{}", group_fwd_mask);

        Self {
            state,
            priority,
            cost,
            hairpin,
            guard,
            root_block,
            fastleave,
            learning,
            flood,
            id,
            no,
            designated_port,
            designated_cost,
            bridge_id,
            root_id,
            hold_timer,
            message_age_timer,
            forward_delay_timer,
            topology_change_ack,
            config_pending,
            proxy_arp,
            proxy_arp_wifi,
            multicast_router,
            mcast_flood,
            bcast_flood,
            mcast_to_unicast,
            neigh_suppress,
            neigh_vlan_suppress,
            neigh_forward_grat,
            group_fwd_mask: group_fwd_mask_string,
            group_fwd_mask_str,
            vlan_tunnel,
            isolated,
            locked,
            mab,
            backup_port,
            backup_port_name: None,
            backup_nhid,
        }
    }
}

impl std::fmt::Display for CliLinkInfoDataBridgePort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let on_off = |val: bool| if val { "on" } else { "off" };

        write!(f, "state {}", self.state)?;
        write!(f, " priority {}", self.priority)?;
        write!(f, " cost {}", self.cost)?;
        write!(f, " hairpin {}", on_off(self.hairpin))?;
        write!(f, " guard {}", on_off(self.guard))?;
        write!(f, " root_block {}", on_off(self.root_block))?;
        write!(f, " fastleave {}", on_off(self.fastleave))?;
        write!(f, " learning {}", on_off(self.learning))?;
        write!(f, " flood {}", on_off(self.flood))?;
        write!(f, " port_id {}", self.id)?;
        write!(f, " port_no {}", self.no)?;
        write!(f, " designated_port {}", self.designated_port)?;
        write!(f, " designated_cost {}", self.designated_cost)?;
        if let Some(bid) = &self.bridge_id {
            write!(f, " designated_bridge {}", bid)?;
        }
        if let Some(rid) = &self.root_id {
            write!(f, " designated_root {}", rid)?;
        }
        write!(f, " hold_timer {}", format_bridge_timer(self.hold_timer))?;
        write!(
            f,
            " message_age_timer {}",
            format_bridge_timer(self.message_age_timer)
        )?;
        write!(
            f,
            " forward_delay_timer {}",
            format_bridge_timer(self.forward_delay_timer)
        )?;
        write!(f, " topology_change_ack {}", self.topology_change_ack)?;
        write!(f, " config_pending {}", self.config_pending)?;
        write!(f, " proxy_arp {}", on_off(self.proxy_arp))?;
        write!(f, " proxy_arp_wifi {}", on_off(self.proxy_arp_wifi))?;
        write!(f, " mcast_router {}", self.multicast_router)?;
        write!(f, " mcast_fast_leave {}", on_off(self.fastleave))?;
        write!(f, " mcast_flood {}", on_off(self.mcast_flood))?;
        write!(f, " bcast_flood {}", on_off(self.bcast_flood))?;
        write!(f, " mcast_to_unicast {}", on_off(self.mcast_to_unicast))?;
        write!(f, " neigh_suppress {}", on_off(self.neigh_suppress))?;
        if let Some(v) = self.neigh_vlan_suppress {
            write!(f, " neigh_vlan_suppress {}", on_off(v))?;
        } else {
            write!(f, " neigh_vlan_suppress off")?;
        }
        if let Some(v) = self.neigh_forward_grat {
            write!(f, " neigh_forward_grat {}", on_off(v))?;
        }
        write!(f, " group_fwd_mask {}", self.group_fwd_mask)?;
        write!(f, " group_fwd_mask_str {}", self.group_fwd_mask_str)?;
        write!(f, " vlan_tunnel {}", on_off(self.vlan_tunnel))?;
        write!(f, " isolated {}", on_off(self.isolated))?;
        write!(f, " locked {}", on_off(self.locked))?;
        if let Some(v) = self.mab {
            write!(f, " mab {}", on_off(v))?;
        } else {
            write!(f, " mab off")?;
        }
        if let Some(v) = &self.backup_port_name {
            write!(f, " backup_port {v}")?;
        } else if let Some(v) = self.backup_port {
            write!(f, " backup_port {v}")?;
        }
        if let Some(v) = self.backup_nhid {
            write!(f, " backup_nhid {v}")?;
        }

        Ok(())
    }
}

fn format_bridge_timer(v: u64) -> String {
    let seconds = v as f64 / 100.0;
    format!("{:>7.2}", seconds)
}

fn apply_bridge_args<'a>(
    mut builder: LinkMessageBuilder<LinkBridge>,
    iter: &mut impl Iterator<Item = &'a str>,
) -> Result<LinkMessageBuilder<LinkBridge>, CliError> {
    while let Some(key) = iter.next() {
        if key == "fdb_flush" {
            builder = builder.fdb_flush();
            continue;
        }
        let Some(v) = iter.next() else {
            return Err(CliError::from(format!(
                "bridge {key} requires a value"
            )));
        };
        match key {
            "forward_delay" | "forwarddelay" => {
                builder = builder.forward_delay(parse_u32(v, "forward_delay")?);
            }
            "hello_time" | "hellotime" => {
                builder = builder.hello_time(parse_u32(v, "hello_time")?);
            }
            "max_age" | "maxage" => {
                builder = builder.max_age(parse_u32(v, "max_age")?);
            }
            "ageing_time" | "ageingtime" => {
                builder = builder.ageing_time(parse_u32(v, "ageing_time")?);
            }
            "stp_state" | "stp" => {
                builder = builder.stp_state(parse_from_str(v, "stp_state")?);
            }
            "stp_mode" => {
                builder = builder.stp_mode(parse_from_str(v, "stp_mode")?);
            }
            "priority" => {
                builder = builder.priority(parse_u32(v, "priority")? as u16);
            }
            "vlan_filtering" => {
                builder = builder.vlan_filtering(parse_on_off_01(v)?);
            }
            "vlan_protocol" => {
                builder =
                    builder.vlan_protocol(parse_from_str(v, "vlan_protocol")?);
            }
            "vlan_default_pvid" => {
                builder = builder
                    .vlan_default_pvid(
                        parse_u32(v, "vlan_default_pvid")? as u16
                    );
            }
            "vlan_stats_enabled" => {
                builder = builder.vlan_stats_enabled(parse_on_off_01(v)?);
            }
            "vlan_stats_per_port" => {
                builder = builder.vlan_stats_per_port(parse_on_off_01(v)?);
            }
            "group_fwd_mask" => {
                builder = builder.group_fwd_mask(
                    BridgeGroupFwdMask::from_bits_retain(parse_u32(
                        v,
                        "group_fwd_mask",
                    )?
                        as u16),
                );
            }
            "group_address" => {
                let mac: [u8; 6] =
                    parse_mac_str(v)?.try_into().map_err(|_| {
                        CliError::from(format!(
                            "Invalid group_address MAC: {v}"
                        ))
                    })?;
                builder = builder.group_address(mac);
            }
            "mcast_snooping" => {
                builder = builder.mcast_snooping(parse_on_off_01(v)?);
            }
            "mcast_vlan_snooping" => {
                builder = builder.mcast_vlan_snooping(parse_on_off_01(v)?);
            }
            "mcast_router" => {
                builder =
                    builder.mcast_router(parse_from_str(v, "mcast_router")?);
            }
            "mcast_query_use_ifaddr" => {
                builder = builder.mcast_query_use_ifaddr(parse_on_off_01(v)?);
            }
            "mcast_querier" => {
                builder = builder.mcast_querier(parse_on_off_01(v)?);
            }
            "mcast_hash_elasticity" => {
                builder = builder.mcast_hash_elasticity(parse_u32(
                    v,
                    "mcast_hash_elasticity",
                )?);
            }
            "mcast_hash_max" => {
                builder =
                    builder.mcast_hash_max(parse_u32(v, "mcast_hash_max")?);
            }
            "mcast_last_member_count" => {
                builder = builder.mcast_last_member_count(parse_u32(
                    v,
                    "mcast_last_member_count",
                )?);
            }
            "mcast_startup_query_count" => {
                builder = builder.mcast_startup_query_count(parse_u32(
                    v,
                    "mcast_startup_query_count",
                )?);
            }
            "mcast_last_member_interval" => {
                builder = builder.mcast_last_member_interval(parse_u64(
                    v,
                    "mcast_last_member_interval",
                )?);
            }
            "mcast_membership_interval" => {
                builder = builder.mcast_membership_interval(parse_u64(
                    v,
                    "mcast_membership_interval",
                )?);
            }
            "mcast_querier_interval" => {
                builder = builder.mcast_querier_interval(parse_u64(
                    v,
                    "mcast_querier_interval",
                )?);
            }
            "mcast_query_interval" => {
                builder = builder.mcast_query_interval(parse_u64(
                    v,
                    "mcast_query_interval",
                )?);
            }
            "mcast_query_response_interval" => {
                builder = builder.mcast_query_response_interval(parse_u64(
                    v,
                    "mcast_query_response_interval",
                )?);
            }
            "mcast_startup_query_interval" => {
                builder = builder.mcast_startup_query_interval(parse_u64(
                    v,
                    "mcast_startup_query_interval",
                )?);
            }
            "mcast_stats_enabled" => {
                builder = builder.mcast_stats_enabled(parse_on_off_01(v)?);
            }
            "mcast_igmp_version" => {
                builder = builder.mcast_igmp_version(
                    BridgeMulticastIgmpVersion::from(parse_u8(
                        v,
                        "mcast_igmp_version",
                    )?),
                );
            }
            "mcast_mld_version" => {
                builder =
                    builder.mcast_mld_version(BridgeMulticastMldVersion::from(
                        parse_u8(v, "mcast_mld_version")?,
                    ));
            }
            "nf_call_iptables" => {
                builder = builder.nf_call_iptables(parse_on_off_01(v)?);
            }
            "nf_call_ip6tables" => {
                builder = builder.nf_call_ip6tables(parse_on_off_01(v)?);
            }
            "nf_call_arptables" => {
                builder = builder.nf_call_arptables(parse_on_off_01(v)?);
            }
            "no_linklocal_learn" => {
                builder = builder.no_linklocal_learn(parse_on_off_01(v)?);
            }
            "mdb_offload_fail_notification" => {
                builder =
                    builder.mdb_offload_fail_notification(parse_on_off_01(v)?);
            }
            "mst_enabled" => {
                builder = builder.mst_enabled(parse_on_off_01(v)?);
            }
            "fdb_local_vlan_0" => {
                builder = builder.fdb_local_vlan_0(parse_on_off_01(v)?);
            }
            "fdb_max_learned" => {
                builder =
                    builder.fdb_max_learned(parse_u32(v, "fdb_max_learned")?);
            }
            _ => {
                return Err(CliError::from(format!(
                    "Unknown bridge argument: {key}"
                )));
            }
        }
    }
    Ok(builder)
}

impl LinkBaseConf {
    pub(crate) fn apply_bridge(
        &self,
    ) -> Result<LinkMessageBuilder<LinkBridge>, CliError> {
        let builder = LinkBridge::new(&self.name);
        let mut iter = self.iface_specific.iter().map(|s| s.as_str());
        apply_bridge_args(builder, &mut iter)
    }
}

async fn apply_bridge_port_args(
    handle: &rtnetlink::Handle,
    mut infos: Vec<LinkInfo>,
    iter: &mut impl Iterator<Item = impl AsRef<str>>,
) -> Result<Vec<LinkInfo>, CliError> {
    let mut port_data: Vec<InfoBridgePort> = Vec::new();
    while let Some(key) = iter.next() {
        let Some(v) = iter.next() else {
            return Err(CliError::from(format!(
                "bridge port {} requires a value",
                key.as_ref()
            )));
        };
        match key.as_ref() {
            "fdb_flush" => {
                port_data.push(InfoBridgePort::Flush);
            }
            "state" => {
                let state =
                    v.as_ref().parse::<BridgePortState>().map_err(|e| {
                        CliError::from(format!(
                            "Invalid bridge port state: {}: {e}",
                            v.as_ref()
                        ))
                    })?;
                port_data.push(InfoBridgePort::State(state));
            }
            "priority" => {
                port_data.push(InfoBridgePort::Priority(parse_u16(
                    v.as_ref(),
                    "priority",
                )?));
            }
            "cost" => {
                port_data
                    .push(InfoBridgePort::Cost(parse_u32(v.as_ref(), "cost")?));
            }
            "hairpin" => {
                port_data.push(InfoBridgePort::HairpinMode(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "guard" => {
                port_data
                    .push(InfoBridgePort::Guard(parse_on_off_01(v.as_ref())?));
            }
            "root_block" => {
                port_data.push(InfoBridgePort::Protect(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "fastleave" | "mcast_fast_leave" => {
                port_data.push(InfoBridgePort::FastLeave(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "learning" => {
                port_data.push(InfoBridgePort::Learning(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "flood" => {
                port_data.push(InfoBridgePort::UnicastFlood(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "proxy_arp" => {
                port_data.push(InfoBridgePort::ProxyArp(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "proxy_arp_wifi" => {
                port_data.push(InfoBridgePort::ProxyArpWifi(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "mcast_router" => {
                let mcast_router = v
                    .as_ref()
                    .parse::<BridgeMulticastRouterType>()
                    .map_err(|e| {
                        CliError::from(format!(
                            "Invalid mcast_router: {}: {e}",
                            v.as_ref()
                        ))
                    })?;
                port_data.push(InfoBridgePort::MulticastRouter(mcast_router));
            }
            "mcast_flood" => {
                port_data.push(InfoBridgePort::MulticastFlood(
                    parse_on_off_01(v.as_ref())?,
                ));
            }
            "bcast_flood" => {
                port_data.push(InfoBridgePort::BroadcastFlood(
                    parse_on_off_01(v.as_ref())?,
                ));
            }
            "mcast_to_unicast" => {
                port_data.push(InfoBridgePort::MulticastToUnicast(
                    parse_on_off_01(v.as_ref())?,
                ));
            }
            "group_fwd_mask" => {
                port_data.push(InfoBridgePort::GroupFwdMask(
                    BridgeGroupFwdMask::from_bits_retain(parse_u16(
                        v.as_ref(),
                        "group_fwd_mask",
                    )?),
                ));
            }
            "neigh_suppress" => {
                port_data.push(InfoBridgePort::NeighSuppress(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "neigh_vlan_suppress" => {
                port_data.push(InfoBridgePort::NeighVlanSuppress(
                    parse_on_off_01(v.as_ref())?,
                ));
            }
            "neigh_forward_grat" => {
                port_data.push(InfoBridgePort::NeighForwardGrat(
                    parse_on_off_01(v.as_ref())?,
                ));
            }
            "vlan_tunnel" => {
                port_data.push(InfoBridgePort::VlanTunnel(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "isolated" => {
                port_data.push(InfoBridgePort::Isolated(parse_on_off_01(
                    v.as_ref(),
                )?));
            }
            "locked" => {
                port_data
                    .push(InfoBridgePort::Locked(parse_on_off_01(v.as_ref())?));
            }
            "mab" => {
                port_data
                    .push(InfoBridgePort::Mab(parse_on_off_01(v.as_ref())?));
            }
            "nobackup_port" => {
                port_data.push(InfoBridgePort::BackupPort(0));
            }
            "backup_port" => {
                let ifindex = get_ifindex_by_name(handle, v.as_ref()).await?;
                port_data.push(InfoBridgePort::BackupPort(ifindex));
            }
            "backup_nhid" => {
                port_data.push(InfoBridgePort::BackupNextHopId(parse_u32(
                    v.as_ref(),
                    "backup_nhid",
                )?));
            }
            _ => {
                return Err(CliError::from(format!(
                    "Unknown bridge port argument: {}",
                    key.as_ref(),
                )));
            }
        }
    }
    infos.push(LinkInfo::PortKind(InfoPortKind::Bridge));
    if !port_data.is_empty() {
        infos.push(LinkInfo::PortData(InfoPortData::BridgePort(port_data)));
    }
    Ok(infos)
}

pub(crate) struct IfaceBridgePort;

impl IfaceBridgePort {
    pub(crate) async fn build_entries(
        handle: &rtnetlink::Handle,
        args: &[String],
    ) -> Result<Vec<LinkInfo>, CliError> {
        let infos = Vec::new();
        let mut iter = args.iter();
        apply_bridge_port_args(handle, infos, &mut iter).await
    }

    #[rustfmt::skip]
    pub(crate) fn print_help() -> &'static str {
        r"Usage: ... bridge_slave [ fdb_flush ]
                        [ state STATE ]
                        [ priority PRIO ]
                        [ cost COST ]
                        [ guard {on | off} ]
                        [ hairpin {on | off} ]
                        [ fastleave {on | off} ]
                        [ root_block {on | off} ]
                        [ learning {on | off} ]
                        [ flood {on | off} ]
                        [ proxy_arp {on | off} ]
                        [ proxy_arp_wifi {on | off} ]
                        [ mcast_router MULTICAST_ROUTER ]
                        [ mcast_fast_leave {on | off} ]
                        [ mcast_flood {on | off} ]
                        [ bcast_flood {on | off} ]
                        [ mcast_to_unicast {on | off} ]
                        [ group_fwd_mask MASK ]
                        [ neigh_suppress {on | off} ]
                        [ neigh_vlan_suppress {on | off} ]
                        [ neigh_forward_grat {on | off} ]
                        [ vlan_tunnel {on | off} ]
                        [ isolated {on | off} ]
                        [ locked {on | off} ]
                        [ mab {on | off} ]
                        [ backup_port DEVICE ] [ nobackup_port ]
                        [ backup_nhid NHID ]
"
    }
}

/// Format bridge ID to match iproute2's format:
/// Priority is 4 hex digits, MAC address bytes use minimal formatting (no
/// leading zeros for bytes < 0x10)
fn format_bridge_id(priority: u16, mac_bytes: [u8; 6]) -> String {
    format!(
        "{:04x}.{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
        priority,
        mac_bytes[0],
        mac_bytes[1],
        mac_bytes[2],
        mac_bytes[3],
        mac_bytes[4],
        mac_bytes[5]
    )
}

pub(crate) struct IfaceBridge;

impl IfaceBridge {
    pub(crate) fn build_entries(
        args: &[String],
    ) -> Result<Vec<LinkInfo>, CliError> {
        use rtnetlink::packet_route::link::InfoKind;

        let builder = LinkMessageBuilder::<LinkBridge>::new_with_info_kind(
            InfoKind::Bridge,
        );
        let mut iter = args.iter().map(|s| s.as_str());
        let builder = apply_bridge_args(builder, &mut iter)?;
        Ok(extract_link_info(builder.build()))
    }

    #[rustfmt::skip]
    pub(crate) fn print_help() -> &'static str {
        r"Usage: ... bridge [ fdb_flush ]
                  [ forward_delay FORWARD_DELAY ]
                  [ hello_time HELLO_TIME ]
                  [ max_age MAX_AGE ]
                  [ ageing_time AGEING_TIME ]
                  [ stp_state STP_STATE ]
                  [ stp_mode STP_MODE ]
                  [ mst_enabled MST_ENABLED ]
                  [ priority PRIORITY ]
                  [ group_fwd_mask MASK ]
                  [ group_address ADDRESS ]
                  [ no_linklocal_learn NO_LINKLOCAL_LEARN ]
                  [ fdb_local_vlan_0 FDB_LOCAL_VLAN_0 ]
                  [ fdb_max_learned FDB_MAX_LEARNED ]
                  [ vlan_filtering VLAN_FILTERING ]
                  [ vlan_protocol VLAN_PROTOCOL ]
                  [ vlan_default_pvid VLAN_DEFAULT_PVID ]
                  [ vlan_stats_enabled VLAN_STATS_ENABLED ]
                  [ vlan_stats_per_port VLAN_STATS_PER_PORT ]
                  [ mcast_snooping MULTICAST_SNOOPING ]
                  [ mcast_vlan_snooping MULTICAST_VLAN_SNOOPING ]
                  [ mcast_router MULTICAST_ROUTER ]
                  [ mcast_query_use_ifaddr MCAST_QUERY_USE_IFADDR ]
                  [ mcast_querier MULTICAST_QUERIER ]
                  [ mcast_hash_elasticity HASH_ELASTICITY ]
                  [ mcast_hash_max HASH_MAX ]
                  [ mcast_last_member_count LAST_MEMBER_COUNT ]
                  [ mcast_startup_query_count STARTUP_QUERY_COUNT ]
                  [ mcast_last_member_interval LAST_MEMBER_INTERVAL ]
                  [ mcast_membership_interval MEMBERSHIP_INTERVAL ]
                  [ mcast_querier_interval QUERIER_INTERVAL ]
                  [ mcast_query_interval QUERY_INTERVAL ]
                  [ mcast_query_response_interval QUERY_RESPONSE_INTERVAL ]
                  [ mcast_startup_query_interval STARTUP_QUERY_INTERVAL ]
                  [ mcast_stats_enabled MCAST_STATS_ENABLED ]
                  [ mcast_igmp_version IGMP_VERSION ]
                  [ mcast_mld_version MLD_VERSION ]
                  [ nf_call_iptables NF_CALL_IPTABLES ]
                  [ nf_call_ip6tables NF_CALL_IP6TABLES ]
                  [ nf_call_arptables NF_CALL_ARPTABLES ]
                  [ mdb_offload_fail_notification MDB_OFFLOAD_FAIL_NOTIFICATION ]

Where: VLAN_PROTOCOL := { 802.1Q | 802.1ad }
       STP_MODE := { auto | user | kernel }
"
    }
}
