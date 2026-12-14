//! Windows-only parts: privileges, the snapshot, the registry lists, the
//! raw volume handle. Elsewhere each function says it is not available.

#![allow(clippy::missing_safety_doc)]

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID, STILL_ACTIVE,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation,
        LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, GetDiskFreeSpaceExW, WIN32_FIND_DATAW,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE,
        HKEY_USERS, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken, SetPriorityClass,
        PROCESS_MODE_BACKGROUND_BEGIN, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut tok: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
                return false;
            }
            let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(
                tok,
                TokenElevation,
                &mut el as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            CloseHandle(tok);
            ok != 0 && el.TokenIsElevated != 0
        }
    }

    pub fn enable_privilege(name: &str) -> Result<(), String> {
        unsafe {
            let mut tok: HANDLE = null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut tok,
            ) == 0
            {
                return Err(format!("OpenProcessToken failed: error {}", GetLastError()));
            }
            let mut luid = LUID {
                LowPart: 0,
                HighPart: 0,
            };
            let n = wide(name);
            if LookupPrivilegeValueW(null(), n.as_ptr(), &mut luid) == 0 {
                let e = GetLastError();
                CloseHandle(tok);
                return Err(format!("LookupPrivilegeValue({name}) failed: error {e}"));
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let ok = AdjustTokenPrivileges(tok, 0, &tp, 0, null_mut(), null_mut());
            let e = GetLastError();
            CloseHandle(tok);
            if ok == 0 {
                return Err(format!("AdjustTokenPrivileges({name}) failed: error {e}"));
            }
            if e == ERROR_NOT_ALL_ASSIGNED {
                return Err(format!("{name} is not held by this account"));
            }
            Ok(())
        }
    }

    /// Low CPU, I/O and memory priority for this process (not its children).
    pub fn background_mode() -> Result<(), String> {
        unsafe {
            if SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN) == 0 {
                return Err(format!("SetPriorityClass failed: error {}", GetLastError()));
            }
        }
        Ok(())
    }

    pub fn pid_alive(pid: u32) -> Option<bool> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                // gone, or not ours to query (access denied): say only "gone"
                // when the error says the process does not exist
                return if GetLastError() == 87 {
                    Some(false)
                } else {
                    None
                };
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            if ok == 0 {
                return None;
            }
            Some(code == STILL_ACTIVE as u32)
        }
    }

    /// A file's attributes as a directory enumeration reports them,
    /// without opening the file. `FILE_ATTRIBUTE_RECALL_ON_OPEN` appears
    /// only there, and opening such a file fetches it from the cloud
    /// (learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants).
    pub fn enumerated_attributes(path: &std::path::Path) -> Option<u32> {
        let w = wide(&path.to_string_lossy());
        unsafe {
            let mut fd: WIN32_FIND_DATAW = std::mem::zeroed();
            let h = FindFirstFileW(w.as_ptr(), &mut fd);
            if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                return None;
            }
            FindClose(h);
            Some(fd.dwFileAttributes)
        }
    }

    pub fn free_space(path: &std::path::Path) -> Option<u64> {
        let w = wide(&path.to_string_lossy());
        let mut free = 0u64;
        unsafe {
            if GetDiskFreeSpaceExW(w.as_ptr(), &mut free, null_mut(), null_mut()) == 0 {
                return None;
            }
        }
        Some(free)
    }

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn open(root: HKEY, path: &str) -> Option<Key> {
        let mut k: HKEY = null_mut();
        let p = wide(path);
        unsafe {
            if RegOpenKeyExW(root, p.as_ptr(), 0, KEY_READ, &mut k) != 0 {
                return None;
            }
        }
        Some(Key(k))
    }

    fn subkeys(k: &Key) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0u32;
        loop {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(
                    k.0,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if r != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            i += 1;
        }
        out
    }

    fn string_value(root: HKEY, sub: &str, name: &str) -> Option<String> {
        let s = wide(sub);
        let n = wide(name);
        let mut len = 0u32;
        unsafe {
            if RegGetValueW(
                root,
                s.as_ptr(),
                n.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                null_mut(),
                null_mut(),
                &mut len,
            ) != 0
            {
                return None;
            }
            let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
            let mut len2 = (buf.len() * 2) as u32;
            if RegGetValueW(
                root,
                s.as_ptr(),
                n.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                null_mut(),
                buf.as_mut_ptr() as *mut _,
                &mut len2,
            ) != 0
            {
                return None;
            }
            let chars = (len2 as usize / 2).min(buf.len());
            let end = buf[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
            Some(String::from_utf16_lossy(&buf[..end]))
        }
    }

    fn dword_value(root: HKEY, sub: &str, name: &str) -> Option<u32> {
        let s = wide(sub);
        let n = wide(name);
        let mut v = 0u32;
        let mut len = 4u32;
        unsafe {
            if RegGetValueW(
                root,
                s.as_ptr(),
                n.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                &mut v as *mut _ as *mut _,
                &mut len,
            ) != 0
            {
                return None;
            }
        }
        Some(v)
    }

    /// ProfileList: (SID, ProfileImagePath expanded).
    pub fn profile_list() -> Vec<(String, String)> {
        const PL: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
        let Some(k) = open(HKEY_LOCAL_MACHINE, PL) else {
            return Vec::new();
        };
        subkeys(&k)
            .into_iter()
            .filter_map(|sid| {
                let p = string_value(
                    HKEY_LOCAL_MACHINE,
                    &format!(r"{PL}\{sid}"),
                    "ProfileImagePath",
                )?;
                Some((sid, p))
            })
            .collect()
    }

    /// The user hives loaded under HKEY_USERS (not `.DEFAULT`, not
    /// `_Classes`).
    pub fn hku_sids() -> Vec<String> {
        let k = Key(HKEY_USERS);
        let mut v: Vec<String> = subkeys(&k)
            .into_iter()
            .filter(|s| !s.ends_with("_Classes") && s.starts_with("S-1-"))
            .collect();
        std::mem::forget(k); // a predefined key is not closed
        v.sort();
        v
    }

    pub fn os_description() -> Option<String> {
        const CV: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let name = string_value(HKEY_LOCAL_MACHINE, CV, "ProductName")?;
        let disp = string_value(HKEY_LOCAL_MACHINE, CV, "DisplayVersion");
        let build = string_value(HKEY_LOCAL_MACHINE, CV, "CurrentBuildNumber");
        let ubr = dword_value(HKEY_LOCAL_MACHINE, CV, "UBR");
        let mut s = name;
        if let Some(d) = disp {
            s.push_str(&format!(" {d}"));
        }
        if let Some(b) = build {
            s.push_str(&format!(" (build {b}"));
            if let Some(u) = ubr {
                s.push_str(&format!(".{u}"));
            }
            s.push(')');
        }
        Some(s)
    }

    // ------------------------------------------------------------ snapshot

    use serde::{Deserialize, Serialize};

    #[allow(non_camel_case_types, non_snake_case, dead_code)]
    #[derive(Deserialize, Debug)]
    struct Win32_ShadowCopy {
        ID: String,
        DeviceObject: String,
        VolumeName: Option<String>,
    }

    #[allow(non_snake_case)]
    #[derive(Serialize)]
    struct CreateIn {
        Volume: String,
        Context: String,
    }

    #[allow(non_snake_case)]
    #[derive(Deserialize)]
    struct CreateOut {
        ReturnValue: u32,
        ShadowID: Option<String>,
    }

    pub struct Shadow {
        pub id: String,
        pub device: String,
    }

    const CREATE_DOC: &str =
        "https://learn.microsoft.com/en-us/previous-versions/windows/desktop/vsswmi/create-method-in-class-win32-shadowcopy";

    /// Win32_ShadowCopy.Create(volume, "ClientAccessible"), as the script
    /// does, then its device path.
    pub fn create_shadow(volume: &str) -> Result<Shadow, String> {
        let con = wmi::WMIConnection::new().map_err(|e| format!("WMI connection: {e}"))?;
        let out: CreateOut = con
            .exec_class_method::<Win32_ShadowCopy, _>(
                "Create",
                CreateIn {
                    Volume: format!("{}\\", volume.trim_end_matches('\\')),
                    Context: "ClientAccessible".into(),
                },
            )
            .map_err(|e| format!("Win32_ShadowCopy.Create: {e}"))?;
        if out.ReturnValue != 0 {
            return Err(format!(
                "Win32_ShadowCopy.Create returned {} (the codes are listed at {CREATE_DOC})",
                out.ReturnValue
            ));
        }
        let id = out
            .ShadowID
            .ok_or("Win32_ShadowCopy.Create returned no ShadowID")?;
        let found: Vec<Win32_ShadowCopy> = con
            .raw_query(format!(
                "SELECT ID, DeviceObject, VolumeName FROM Win32_ShadowCopy WHERE ID = '{id}'"
            ))
            .map_err(|e| format!("query for snapshot {id}: {e}"))?;
        let s = found
            .into_iter()
            .next()
            .ok_or_else(|| format!("snapshot {id} was created but the query does not find it"))?;
        Ok(Shadow {
            id,
            device: s.DeviceObject,
        })
    }

    /// Delete the one snapshot `id` (never any other).
    pub fn delete_shadow(id: &str) -> Result<(), String> {
        let con = wmi::WMIConnection::new().map_err(|e| format!("WMI connection: {e}"))?;
        con.delete_instance(&format!("Win32_ShadowCopy.ID=\"{id}\""))
            .map_err(|e| format!("delete snapshot {id}: {e}"))?;
        let left: Vec<Win32_ShadowCopy> = con
            .raw_query(format!(
                "SELECT ID, DeviceObject, VolumeName FROM Win32_ShadowCopy WHERE ID = '{id}'"
            ))
            .map_err(|e| format!("query after deleting {id}: {e}"))?;
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!("snapshot {id} is still listed after the delete"))
        }
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
mod imp {
    pub fn is_elevated() -> bool {
        false
    }
    pub fn pid_alive(pid: u32) -> Option<bool> {
        if cfg!(target_os = "linux") {
            Some(std::path::Path::new(&format!("/proc/{pid}")).exists())
        } else {
            None
        }
    }
    pub fn free_space(_: &std::path::Path) -> Option<u64> {
        None
    }
    pub fn enumerated_attributes(_: &std::path::Path) -> Option<u32> {
        None
    }
}

#[cfg(not(windows))]
pub use imp::*;
