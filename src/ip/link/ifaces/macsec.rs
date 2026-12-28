// SPDX-License-Identifier: MIT

use iproute_rs::CliError;
use rtnetlink::{
    LinkMacSec, LinkMessageBuilder,
    packet_route::link::{
        InfoKind, InfoMacsec, LinkInfo, MacsecCipherId, MacsecOffload,
        MacsecValidate,
    },
};
use serde::Serialize;

use super::parse::{extract_link_info, parse_on_off_01, parse_u8, parse_u32};
use crate::link::LinkBaseConf;

#[derive(Serialize, Default)]
pub(crate) struct CliLinkInfoDataMacSec {
    #[serde(skip_serializing_if = "Option::is_none")]
    sci: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    protect: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    cipher_suite: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    icv_len: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encoding_sa: Option<u8>,
    #[serde(skip_serializing_if = "String::is_empty")]
    validation: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    offload: String,
    #[serde(skip_serializing_if = "is_false")]
    encrypt: bool,
    #[serde(skip_serializing_if = "is_false", rename = "inc_sci")]
    send_sci: bool,
    #[serde(skip_serializing_if = "is_false")]
    es: bool,
    #[serde(skip_serializing_if = "is_false")]
    scb: bool,
    #[serde(skip_serializing_if = "is_false", rename = "replay_protect")]
    replay: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    window: Option<u32>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

// Legacy cipher suite ID reported by the kernel for the default cipher.
const MACSEC_DEFAULT_CIPHER_ID: u64 = 0x0080_0200_0100_0001;

fn cipher_id_to_name(cs: &MacsecCipherId) -> &'static str {
    match cs {
        MacsecCipherId::GcmAes128 => "GCM-AES-128",
        MacsecCipherId::GcmAes256 => "GCM-AES-256",
        MacsecCipherId::GcmAesXpn128 => "GCM-AES-XPN-128",
        MacsecCipherId::GcmAesXpn256 => "GCM-AES-XPN-256",
        MacsecCipherId::Other(v) if *v == MACSEC_DEFAULT_CIPHER_ID => {
            "GCM-AES-128"
        }
        _ => "(unknown)",
    }
}

fn validate_to_str(v: &MacsecValidate) -> &'static str {
    match v {
        MacsecValidate::Disabled => "disabled",
        MacsecValidate::Check => "check",
        MacsecValidate::Strict => "strict",
        _ => "(unknown)",
    }
}

fn offload_to_str(v: &MacsecOffload) -> &'static str {
    match v {
        MacsecOffload::Off => "off",
        MacsecOffload::Phy => "phy",
        MacsecOffload::Mac => "mac",
        _ => "(unknown)",
    }
}

impl From<&[InfoMacsec]> for CliLinkInfoDataMacSec {
    fn from(info: &[InfoMacsec]) -> Self {
        let mut sci = None;
        let mut protect = false;
        let mut cipher_suite = String::new();
        let mut icv_len = None;
        let mut encoding_sa = None;
        let mut validation = String::new();
        let mut offload = String::new();
        let mut encrypt = false;
        let mut send_sci = false;
        let mut es = false;
        let mut scb = false;
        let mut replay = false;
        let mut window = None;

        for nla in info {
            match nla {
                InfoMacsec::Sci(v) => {
                    sci = Some(format!("{:016x}", u64::from(*v)));
                }
                InfoMacsec::Port(_) => {}
                InfoMacsec::IcvLen(v) => icv_len = Some(*v),
                InfoMacsec::CipherSuite(v) => {
                    cipher_suite = cipher_id_to_name(v).to_string();
                }
                InfoMacsec::Window(v) => window = Some(*v),
                InfoMacsec::EncodingSa(v) => encoding_sa = Some(*v),
                InfoMacsec::Encrypt(v) => encrypt = *v,
                InfoMacsec::Protect(v) => protect = *v,
                InfoMacsec::IncSci(v) => send_sci = *v,
                InfoMacsec::Es(v) => es = *v,
                InfoMacsec::Scb(v) => scb = *v,
                InfoMacsec::ReplayProtect(v) => replay = *v,
                InfoMacsec::Validation(v) => {
                    validation = validate_to_str(v).to_string();
                }
                InfoMacsec::Offload(v) => {
                    offload = offload_to_str(v).to_string();
                }
                _ => {}
            }
        }

        Self {
            sci,
            protect,
            cipher_suite,
            icv_len,
            encoding_sa,
            validation,
            offload,
            encrypt,
            send_sci,
            es,
            scb,
            replay,
            window,
        }
    }
}

impl std::fmt::Display for CliLinkInfoDataMacSec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut sep = "";
        if let Some(v) = &self.sci {
            write!(f, "{sep}sci {v}")?;
            sep = " ";
        }
        write!(
            f,
            "{sep}protect {}",
            if self.protect { "on" } else { "off" }
        )?;
        sep = " ";
        if !self.cipher_suite.is_empty() {
            write!(f, "{sep}cipher {}", self.cipher_suite)?;
        }
        if let Some(v) = self.icv_len {
            write!(f, "{sep}icvlen {v}")?;
        }
        if let Some(v) = self.encoding_sa {
            write!(f, "{sep}encodingsa {v}")?;
        }
        if !self.validation.is_empty() {
            write!(f, "{sep}validate {}", self.validation)?;
        }
        if !self.offload.is_empty() {
            write!(f, "{sep}offload {}", self.offload)?;
        }
        write!(
            f,
            "{sep}encrypt {} send_sci {} end_station {} scb {} replay {}",
            if self.encrypt { "on" } else { "off" },
            if self.send_sci { "on" } else { "off" },
            if self.es { "on" } else { "off" },
            if self.scb { "on" } else { "off" },
            if self.replay { "on" } else { "off" },
        )?;
        if let Some(v) = self.window {
            write!(f, " window {v}")?;
        }
        Ok(())
    }
}

fn parse_macsec_args<'a>(
    mut builder: LinkMessageBuilder<LinkMacSec>,
    iter: &mut impl Iterator<Item = &'a str>,
) -> Result<LinkMessageBuilder<LinkMacSec>, CliError> {
    let mut pending_window = None;
    while let Some(key) = iter.next() {
        match key {
            "sci" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from("MACSEC sci requires a value"));
                };
                let val = u64::from_str_radix(v.trim_start_matches("0x"), 16)
                    .map_err(|_| {
                    CliError::from(format!("Invalid MACSEC sci: {v}"))
                })?;
                builder = builder
                    .sci(rtnetlink::packet_route::link::MacsecSci::from(val));
            }
            "port" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from("MACSEC port requires a value"));
                };
                let val: u16 = v.parse().map_err(|_| {
                    CliError::from(format!("Invalid MACSEC port: {v}"))
                })?;
                builder = builder.port(val);
            }
            "cipher" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC cipher requires a value",
                    ));
                };
                let val = match v {
                    "default" => {
                        MacsecCipherId::Other(MACSEC_DEFAULT_CIPHER_ID)
                    }
                    "gcm-aes-128" | "GCM-AES-128" => MacsecCipherId::GcmAes128,
                    "gcm-aes-256" | "GCM-AES-256" => MacsecCipherId::GcmAes256,
                    "gcm-aes-xpn-128" | "GCM-AES-XPN-128" => {
                        MacsecCipherId::GcmAesXpn128
                    }
                    "gcm-aes-xpn-256" | "GCM-AES-XPN-256" => {
                        MacsecCipherId::GcmAesXpn256
                    }
                    _ => {
                        return Err(CliError::from(format!(
                            "Unknown MACSEC cipher: {v}, supported: default, \
                             gcm-aes-128, gcm-aes-256, gcm-aes-xpn-128, \
                             gcm-aes-xpn-256"
                        )));
                    }
                };
                builder = builder.cipher_suite(val);
            }
            "icvlen" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC icvlen requires a value",
                    ));
                };
                let val = parse_u8(v, "MACSEC icvlen")?;
                builder = builder.icv_len(val);
            }
            "encrypt" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC encrypt requires a value",
                    ));
                };
                let val = parse_on_off_01(v)?;
                builder = builder.encrypt(val);
            }
            "send_sci" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC send_sci requires a value",
                    ));
                };
                let val = parse_on_off_01(v)?;
                builder = builder.inc_sci(val);
            }
            "end_station" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC end_station requires a value",
                    ));
                };
                let val = parse_on_off_01(v)?;
                builder = builder.es(val);
            }
            "scb" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from("MACSEC scb requires a value"));
                };
                let val = parse_on_off_01(v)?;
                builder = builder.scb(val);
            }
            "protect" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC protect requires a value",
                    ));
                };
                let val = parse_on_off_01(v)?;
                builder = builder.protect(val);
            }
            "replay" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC replay requires a value",
                    ));
                };
                let val = parse_on_off_01(v)?;
                builder = builder.replay_protect(val);
                if val {
                    pending_window = Some(());
                }
            }
            "validate" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC validate requires a value",
                    ));
                };
                let val = match v {
                    "disabled" => MacsecValidate::Disabled,
                    "check" => MacsecValidate::Check,
                    "strict" => MacsecValidate::Strict,
                    _ => {
                        return Err(CliError::from(format!(
                            "Unknown MACSEC validate: {v}, supported: \
                             disabled, check, strict"
                        )));
                    }
                };
                builder = builder.validation(val);
            }
            "encodingsa" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC encodingsa requires a value",
                    ));
                };
                let val: u8 = v.parse().map_err(|_| {
                    CliError::from(format!("Invalid MACSEC encodingsa: {v}"))
                })?;
                if val > 3 {
                    return Err(CliError::from(format!(
                        "MACSEC encodingsa must be 0-3, got {v}"
                    )));
                }
                builder = builder.encoding_sa(val);
            }
            "offload" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC offload requires a value",
                    ));
                };
                let val = match v {
                    "off" => MacsecOffload::Off,
                    "phy" => MacsecOffload::Phy,
                    "mac" => MacsecOffload::Mac,
                    _ => {
                        return Err(CliError::from(format!(
                            "Unknown MACSEC offload: {v}, supported: off, \
                             phy, mac"
                        )));
                    }
                };
                builder = builder.offload(val);
            }
            "address" => {
                let Some(_v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC address requires a value",
                    ));
                };
            }
            "window" if pending_window.is_some() => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC window requires a value",
                    ));
                };
                let val = parse_u32(v, "MACSEC window")?;
                builder = builder.window(val);
                pending_window = None;
            }
            "window" => {
                let Some(v) = iter.next() else {
                    return Err(CliError::from(
                        "MACSEC window requires a value",
                    ));
                };
                let val = parse_u32(v, "MACSEC window")?;
                builder = builder.window(val);
            }
            _ => {
                return Err(CliError::from(format!(
                    "Unknown MACSEC argument: {key}"
                )));
            }
        }
    }
    if pending_window.is_some() {
        // replay on but no window arg following; that's fine
    }
    Ok(builder)
}

impl LinkBaseConf {
    pub(crate) async fn apply_macsec(
        &self,
        handle: &rtnetlink::Handle,
    ) -> Result<LinkMessageBuilder<LinkMacSec>, CliError> {
        let link_name = self
            .link
            .as_deref()
            .ok_or_else(|| CliError::from("MACSEC requires link device"))?;

        let link_ifindex = self.get_ifindex_by_name(handle, link_name).await?;

        let builder = LinkMessageBuilder::<LinkMacSec>::new(&self.name)
            .link(link_ifindex);

        let mut iter = self.iface_specific.iter().map(|s| s.as_str());
        let builder = parse_macsec_args(builder, &mut iter)?;

        Ok(builder)
    }
}

pub(crate) struct IfaceMacSec;

impl IfaceMacSec {
    pub(crate) fn build_entries(
        args: &[String],
    ) -> Result<Vec<LinkInfo>, CliError> {
        let builder = LinkMessageBuilder::<LinkMacSec>::new_with_info_kind(
            InfoKind::Macsec,
        );
        let mut iter = args.iter().map(|s| s.as_str());
        let builder = parse_macsec_args(builder, &mut iter)?;
        Ok(extract_link_info(builder.build()))
    }

    #[rustfmt::skip]
    pub(crate) fn print_help() -> &'static str {
        r"Usage: ... macsec [ [ address <lladdr> ] port { 1..2^16-1 } | sci <u64> ]
                  [ cipher { default | gcm-aes-128 | gcm-aes-256 | gcm-aes-xpn-128 | gcm-aes-xpn-256 } ]
                  [ icvlen { 8..16 } ]
                  [ encrypt { on | off } ]
                  [ send_sci { on | off } ]
                  [ end_station { on | off } ]
                  [ scb { on | off } ]
                  [ protect { on | off } ]
                  [ replay { on | off} window { 0..2^32-1 } ]
                  [ validate { strict | check | disabled } ]
                  [ encodingsa { 0..3 } ]
                  [ offload { mac | phy | off } ]
"
    }
}
