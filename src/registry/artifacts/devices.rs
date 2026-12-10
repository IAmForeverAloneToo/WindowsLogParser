//! Parsers that need a key's subkeys before they can describe it: services
//! (`Parameters\ServiceDll`) and USB devices (`Properties`, `Device
//! Parameters\Partmgr`). The key waits in `Pending` until the walk leaves it.
//!
//! Services: `ControlSetNNN\Services\<name>` with both a `Type` and a `Start`
//! value, one `service` event at the key's last-write time. Type and start
//! names are Microsoft's (`CreateServiceW`, `dwServiceType` and `dwStartType`).
//!
//! USB devices: each instance key `ControlSetNNN\Enum\USBSTOR\<device>\<instance>`
//! and `ControlSetNNN\Enum\USB\<device>\<instance>`, one `usb_device` event at
//! the instance key's last-write time and one per device property date. The
//! properties are under `Properties\{property set}\{property id}`, stored two
//! ways:
//!
//! - Windows 7: the property id key name is 8 hex digits and it has a subkey
//!   `00000000` whose `Type` value is the DEVPROPTYPE and `Data` the bytes (the
//!   layout Plaso's `windows_usbstor_devices` reads).
//! - Windows 8 and later: the property id key name is 4 hex digits and its
//!   default value holds the data, with registry value type `0xFFFF0000` plus
//!   the DEVPROPTYPE (the layout regipy's `usbstor_plugin` reads; observed in
//!   regipy's SYSTEM_WIN_10_1709 sample as type 0xFFFF0010 on the date keys).
//!
//! Property ids, from Microsoft's DEVPKEY definitions (devpkey.h):
//! `{83da6326-97a6-4088-9453-a1923f573b29}` 100 InstallDate, 101
//! FirstInstallDate, 102 LastArrivalDate, 103 LastRemovalDate;
//! `{540b947e-8b40-45bc-a8a2-6a0b894cbda2}` 4 BusReportedDeviceDesc, 17
//! FirmwareDate.

use std::collections::BTreeMap;

use super::*;

pub const FIELD_INSTALL: &str = "device install date";
pub const FIELD_FIRST_INSTALL: &str = "device first install date";
pub const FIELD_LAST_ARRIVAL: &str = "device last arrival date";
pub const FIELD_LAST_REMOVAL: &str = "device last removal date";
pub const FIELD_FIRMWARE: &str = "device firmware date";

const SET_DEVICE: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";
const SET_BUS: &str = "{540b947e-8b40-45bc-a8a2-6a0b894cbda2}";

/// (property set, id, name in `parsed`, field of the timeline event if a date)
const PROPS: &[(&str, u32, &str, Option<&str>)] = &[
    (SET_DEVICE, 100, "install_date", Some(FIELD_INSTALL)),
    (
        SET_DEVICE,
        101,
        "first_install_date",
        Some(FIELD_FIRST_INSTALL),
    ),
    (
        SET_DEVICE,
        102,
        "last_arrival_date",
        Some(FIELD_LAST_ARRIVAL),
    ),
    (
        SET_DEVICE,
        103,
        "last_removal_date",
        Some(FIELD_LAST_REMOVAL),
    ),
    (SET_BUS, 4, "bus_reported_device_desc", None),
    (SET_BUS, 17, "firmware_date", Some(FIELD_FIRMWARE)),
];

/// A property value as read from either storage layout.
struct Prop {
    devprop_type: u32,
    data: Vec<u8>,
    /// The value that held the data: its name and `vk` cell.
    value_name: &'static str,
    file_offset: u64,
    layout: &'static str,
}

struct Usb {
    b: EntryBuilder,
    props: BTreeMap<(String, u32), Prop>,
    disk_id: Option<String>,
}

#[derive(Default)]
pub struct Pending {
    services: BTreeMap<String, EntryBuilder>,
    usb: BTreeMap<String, Usb>,
}

pub fn service_type_names(t: u32) -> Vec<&'static str> {
    const T: &[(u32, &str)] = &[
        (0x1, "SERVICE_KERNEL_DRIVER"),
        (0x2, "SERVICE_FILE_SYSTEM_DRIVER"),
        (0x4, "SERVICE_ADAPTER"),
        (0x8, "SERVICE_RECOGNIZER_DRIVER"),
        (0x10, "SERVICE_WIN32_OWN_PROCESS"),
        (0x20, "SERVICE_WIN32_SHARE_PROCESS"),
        (0x40, "SERVICE_USER_SERVICE"),
        (0x80, "SERVICE_USERSERVICE_INSTANCE"),
        (0x100, "SERVICE_INTERACTIVE_PROCESS"),
    ];
    T.iter()
        .filter(|(b, _)| t & b != 0)
        .map(|(_, n)| *n)
        .collect()
}

pub fn start_name(s: u32) -> Option<&'static str> {
    Some(match s {
        0 => "SERVICE_BOOT_START",
        1 => "SERVICE_SYSTEM_START",
        2 => "SERVICE_AUTO_START",
        3 => "SERVICE_DEMAND_START",
        4 => "SERVICE_DISABLED",
        _ => return None,
    })
}

/// `enum\usbstor|usb\<device>\<instance>` and what follows it, from the part
/// of a SYSTEM path after `controlsetNNN\`.
fn usb_parts(tail: &str) -> Option<(&'static str, &str, &str, usize, &str)> {
    let rest = tail.strip_prefix("enum\\")?;
    let (bus, rest) = if let Some(r) = rest.strip_prefix("usbstor\\") {
        ("usbstor", r)
    } else {
        ("usb", rest.strip_prefix("usb\\")?)
    };
    let (dev, rest) = rest.split_once('\\')?;
    let (inst, below) = match rest.split_once('\\') {
        Some((i, b)) => (i, b),
        None => (rest, ""),
    };
    if dev.is_empty() || inst.is_empty() {
        return None;
    }
    // length of `enum\<bus>\<dev>\<inst>` within tail
    let len = 5 + bus.len() + 1 + dev.len() + 1 + inst.len();
    Some((bus, dev, inst, len, below))
}

fn parse_pid(name: &str) -> Option<(u32, &'static str)> {
    let layout = match name.len() {
        4 => "win8_default_value",
        8 => "win7_type_data",
        _ => return None,
    };
    u32::from_str_radix(name, 16).ok().map(|p| (p, layout))
}

impl Pending {
    pub fn on_key(&mut self, k: &KeyView, out: &mut Emitted) {
        let Some((cs, tail)) = control_set(k.lower) else {
            return;
        };
        let prefix_len = k.lower.len() - tail.len();
        if let Some(rest) = tail.strip_prefix("services\\") {
            self.service_key(k, cs, rest);
            return;
        }
        let Some((bus, _dev, _inst, len, below)) = usb_parts(tail) else {
            return;
        };
        let inst_lower = &k.lower[..prefix_len + len];
        if below.is_empty() {
            self.usb_instance(k, cs, bus);
            return;
        }
        let Some(u) = self.usb.get_mut(inst_lower) else {
            return;
        };
        let parts: Vec<&str> = below.split('\\').collect();
        match parts.as_slice() {
            ["device parameters", "partmgr"] => {
                if let Some(v) = k.value("DiskId") {
                    u.disk_id = value_text(v);
                }
            }
            ["properties", set, pid] => {
                let Some((pid, layout)) = parse_pid(pid) else {
                    return;
                };
                if layout != "win8_default_value" {
                    return;
                }
                if let Some(v) = k.value("") {
                    if v.type_code & 0xffff_0000 == 0xffff_0000 {
                        u.props.insert(
                            (set.to_string(), pid),
                            Prop {
                                devprop_type: v.type_code & 0xffff,
                                data: v.data.to_vec(),
                                value_name: "",
                                file_offset: v.file_offset,
                                layout,
                            },
                        );
                    }
                }
            }
            ["properties", set, pid, _] => {
                let Some((pid, layout)) = parse_pid(pid) else {
                    return;
                };
                if layout != "win7_type_data" {
                    return;
                }
                let ty = k.value("Type").and_then(value_u32);
                match (ty, k.value("Data")) {
                    (Some(ty), Some(d)) => {
                        u.props.insert(
                            (set.to_string(), pid),
                            Prop {
                                devprop_type: ty,
                                data: d.data.to_vec(),
                                value_name: "Data",
                                file_offset: d.file_offset,
                                layout,
                            },
                        );
                    }
                    _ => out.warn(
                        "registry.artifact_unparsed",
                        k.file_offset,
                        format!(
                            "device property key {:?} has no readable Type and Data values",
                            k.path
                        ),
                    ),
                }
            }
            _ => {}
        }
    }

    fn service_key(&mut self, k: &KeyView, cs: u32, rest: &str) {
        match rest.split_once('\\') {
            None => {
                let (Some(t), Some(s)) = (
                    k.value("Type").and_then(value_u32),
                    k.value("Start").and_then(value_u32),
                ) else {
                    return;
                };
                let mut b = EntryBuilder::new("service", k, k.file_offset);
                b.set("control_set", cs);
                b.set("name", k.name);
                b.set("service_type", t);
                b.set("service_type_names", service_type_names(t));
                b.set("start_type", s);
                b.set_opt("start_type_name", start_name(s));
                for (field, name) in [
                    ("image_path", "ImagePath"),
                    ("display_name", "DisplayName"),
                    ("object_name", "ObjectName"),
                    ("description", "Description"),
                    ("group", "Group"),
                ] {
                    b.set_opt(field, k.value(name).and_then(value_text));
                }
                b.set_opt("error_control", k.value("ErrorControl").and_then(value_u32));
                b.set(
                    "values",
                    Json::Object(
                        k.values
                            .iter()
                            .map(|v| (v.name.to_string(), value_json(v)))
                            .collect(),
                    ),
                );
                b.time("key_last_write", filetime(k.last_write, KEY_LW_FIELD));
                self.services.insert(k.lower.to_string(), b);
            }
            Some((_, "parameters")) => {
                // the service key is everything before "\parameters"
                let svc = &k.lower[..k.lower.len() - "\\parameters".len()];
                if let Some(b) = self.services.get_mut(svc) {
                    if let Some(v) = k.value("ServiceDll") {
                        b.set_opt("service_dll", value_text(v));
                    }
                }
            }
            _ => {}
        }
    }

    fn usb_instance(&mut self, k: &KeyView, cs: u32, bus: &'static str) {
        let mut b = EntryBuilder::new("usb_device", k, k.file_offset);
        b.set("control_set", cs);
        b.set("bus", bus);
        let dev = k.path.rsplit('\\').nth(1).unwrap_or_default().to_string();
        b.set("device", dev.as_str());
        b.set("instance", k.name);
        if bus == "usbstor" {
            // Disk&Ven_<vendor>&Prod_<product>&Rev_<revision>
            let parts: Vec<&str> = dev.split('&').collect();
            b.set_opt("device_type", parts.first().copied());
            for p in &parts[1..] {
                for (pre, field) in [
                    ("Ven_", "vendor"),
                    ("Prod_", "product"),
                    ("Rev_", "revision"),
                ] {
                    if let Some(x) = p.strip_prefix(pre) {
                        b.set(field, x);
                    }
                }
            }
        } else {
            for p in dev.split('&') {
                let up = p.to_ascii_uppercase();
                if let Some(x) = up.strip_prefix("VID_") {
                    b.set("vendor_id", x);
                } else if let Some(x) = up.strip_prefix("PID_") {
                    b.set("product_id", x);
                }
            }
        }
        for (field, name) in [
            ("friendly_name", "FriendlyName"),
            ("device_desc", "DeviceDesc"),
            ("parent_id_prefix", "ParentIdPrefix"),
            ("container_id", "ContainerID"),
        ] {
            b.set_opt(field, k.value(name).and_then(value_text));
        }
        b.time("key_last_write", filetime(k.last_write, KEY_LW_FIELD));
        self.usb.insert(
            k.lower.to_string(),
            Usb {
                b,
                props: BTreeMap::new(),
                disk_id: None,
            },
        );
    }

    pub fn on_close(&mut self, lower: &str, out: &mut Emitted) {
        if let Some(b) = self.services.remove(lower) {
            b.finish(out, KEY_LW_FIELD, "the key's last-write time is not valid");
            return;
        }
        if let Some(u) = self.usb.remove(lower) {
            finish_usb(u, out);
        }
    }
}

fn devprop_json(p: &Prop) -> Json {
    match (p.devprop_type, p.data.len()) {
        (0x12, _) => Json::String(utf16z(&p.data).0),
        (0x07, 4) => u32_at(&p.data, 0).into(),
        (0x11, 1) => (p.data[0] != 0).into(),
        (0x0d, 16) => guid_at(&p.data, 0).map_or(Json::Null, Json::String),
        (0x10, 8) => time_json(&filetime(u64_at(&p.data, 0).unwrap(), "device property")),
        _ => raw_json(&p.data),
    }
}

fn finish_usb(u: Usb, out: &mut Emitted) {
    let Usb {
        mut b,
        props,
        disk_id,
    } = u;
    b.set_opt("disk_id", disk_id);
    let mut all = Map::new();
    for ((set, pid), p) in &props {
        let mut m = Map::new();
        m.insert(
            "devprop_type".into(),
            format!("0x{:x}", p.devprop_type).into(),
        );
        m.insert("layout".into(), p.layout.into());
        m.insert("value_file_offset".into(), p.file_offset.into());
        m.insert("value".into(), devprop_json(p));
        all.insert(format!("{set}\\{pid}"), Json::Object(m));
    }
    for (set, pid, name, field) in PROPS {
        let Some(p) = props.get(&(set.to_string(), *pid)) else {
            continue;
        };
        match field {
            Some(f) => {
                if p.devprop_type == 0x10 && p.data.len() == 8 {
                    b.time_from(
                        name,
                        filetime(u64_at(&p.data, 0).unwrap(), f),
                        p.value_name,
                        p.file_offset,
                    );
                } else {
                    out.warn(
                        "registry.artifact_unparsed",
                        p.file_offset,
                        format!(
                            "device property {set}\\{pid} of {:?}: type 0x{:x} with {} byte(s), not a FILETIME",
                            b.base.key_path,
                            p.devprop_type,
                            p.data.len()
                        ),
                    );
                }
            }
            None => {
                b.set(name, devprop_json(p));
            }
        }
    }
    if !all.is_empty() {
        b.set("properties", Json::Object(all));
    }
    b.finish(out, KEY_LW_FIELD, "the key's last-write time is not valid");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key<'a>(path: &'a str, lower: &'a str, values: &'a [ValueView<'a>]) -> KeyView<'a> {
        KeyView {
            path,
            lower,
            name: path.rsplit('\\').next().unwrap(),
            last_write: 130_000_000_000_000_000,
            file_offset: 4096,
            values,
            path_status: "valid",
        }
    }

    fn visit(p: &mut Pending, path: &str, values: &[ValueView], out: &mut Emitted) {
        let lower = path.to_lowercase();
        p.on_key(&key(path, &lower, values), out);
    }

    #[test]
    fn service_with_dll() {
        let mut p = Pending::default();
        let mut out = Emitted::default();
        let t = 0x20u32.to_le_bytes();
        let s = 2u32.to_le_bytes();
        let vals = [
            ValueView {
                name: "Type",
                type_code: 4,
                data: &t,
                file_offset: 10,
            },
            ValueView {
                name: "Start",
                type_code: 4,
                data: &s,
                file_offset: 11,
            },
        ];
        visit(&mut p, "ControlSet001\\Services\\Svc", &vals, &mut out);
        let dll: Vec<u8> = "x.dll\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let pv = [ValueView {
            name: "ServiceDll",
            type_code: 2,
            data: &dll,
            file_offset: 12,
        }];
        visit(
            &mut p,
            "ControlSet001\\Services\\Svc\\Parameters",
            &pv,
            &mut out,
        );
        p.on_close("controlset001\\services\\svc\\parameters", &mut out);
        assert!(out.events.is_empty());
        p.on_close("controlset001\\services\\svc", &mut out);
        assert_eq!(out.events.len(), 1);
        let e = &out.events[0];
        assert_eq!(e.parsed["service_dll"], "x.dll");
        assert_eq!(e.parsed["start_type_name"], "SERVICE_AUTO_START");
        assert_eq!(
            e.parsed["service_type_names"][0],
            "SERVICE_WIN32_SHARE_PROCESS"
        );
    }

    #[test]
    fn usbstor_both_property_layouts() {
        let mut p = Pending::default();
        let mut out = Emitted::default();
        let inst = "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_HP&Prod_v100w&Rev_1024\\AA95&0";
        visit(&mut p, inst, &[], &mut out);
        // Windows 8+: default value typed 0xFFFF0010
        let ft = 132_289_165_589_554_900u64.to_le_bytes();
        let v = [ValueView {
            name: "",
            type_code: 0xffff_0010,
            data: &ft,
            file_offset: 20,
        }];
        visit(
            &mut p,
            &format!("{inst}\\Properties\\{SET_DEVICE}\\0066"),
            &v,
            &mut out,
        );
        // Windows 7: subkey 00000000 with Type and Data
        let ty = 0x10u32.to_le_bytes();
        let ft2 = 129_000_000_000_000_000u64.to_le_bytes();
        let v7 = [
            ValueView {
                name: "Type",
                type_code: 4,
                data: &ty,
                file_offset: 30,
            },
            ValueView {
                name: "Data",
                type_code: 3,
                data: &ft2,
                file_offset: 31,
            },
        ];
        visit(
            &mut p,
            &format!("{inst}\\Properties\\{SET_DEVICE}\\00000065\\00000000"),
            &v7,
            &mut out,
        );
        p.on_close(&inst.to_lowercase(), &mut out);
        // key last write + last arrival + first install
        assert_eq!(out.events.len(), 3);
        let fields: Vec<&str> = out.events.iter().map(|e| e.time.field).collect();
        assert!(fields.contains(&FIELD_LAST_ARRIVAL));
        assert!(fields.contains(&FIELD_FIRST_INSTALL));
        assert_eq!(out.events[0].parsed["vendor"], "HP");
        assert_eq!(out.events[0].parsed["product"], "v100w");
    }

    #[test]
    fn usb_vid_pid() {
        let mut p = Pending::default();
        let mut out = Emitted::default();
        let inst = "ControlSet001\\Enum\\USB\\VID_0781&PID_5530\\2006";
        visit(&mut p, inst, &[], &mut out);
        p.on_close(&inst.to_lowercase(), &mut out);
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].parsed["vendor_id"], "0781");
        assert_eq!(out.events[0].parsed["product_id"], "5530");
    }
}
