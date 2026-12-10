use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};


fn pf_sootmark(b: &[u8]) -> Value {
    match prefetch::parse(b) {
        Ok(p) => json!({"ok":true,"version":p.version,"compressed":p.compressed,"exe":p.executable,"hash":format!("{:08X}",p.hash),"run_count":p.run_count,
            "last_runs":p.last_runs,"volumes":p.volumes.iter().map(|v| json!({"path":v.device_path,"serial":v.serial,"created":v.created,"ndirs":v.directories.len()})).collect::<Vec<_>>(),
            "nfiles":p.files.len(),"problems":p.problems}),
        Err(e) => json!({"ok":false,"err":format!("{} @{}", e.reason, e.offset)}),
    }
}
fn pf_core(b: &[u8]) -> Value {
    match prefetch_core::parse(b) {
        Ok(p) => json!({"ok":true,"version":p.version,"exe":p.executable,"run_count":p.run_count,"last_runs":p.last_run_times,
            "volumes":p.volumes.iter().map(|v| json!({"path":v.device_path,"serial":v.serial,"created":v.creation_time})).collect::<Vec<_>>(),"nfiles":p.filenames.len()}),
        Err(e) => json!({"ok":false,"err":format!("{e:?}")}),
    }
}
fn lnk_s(l: &shell::lnk::Link) -> Value {
    json!({"ctime":l.created,"atime":l.accessed,"mtime":l.modified,"size":l.size,"attrs":l.attributes,"flags":l.flags,
      "local_path":l.local_path,"net":l.network_path,"common":l.common_path,"drive_type":l.volume.as_ref().map(|v|v.drive_type),"serial":l.volume.as_ref().map(|v|v.serial),
      "label":l.volume.as_ref().map(|v|v.label.clone()),"name":l.name,"relpath":l.relative_path,"workdir":l.working_dir,"args":l.arguments,"icon":l.icon_location,"env":l.environment_target,
      "machine":l.tracker.as_ref().map(|t|t.machine_id.clone()),"droid_vol":l.tracker.as_ref().map(|t|t.volume_id.clone()),"droid_obj":l.tracker.as_ref().map(|t|t.object_id.clone()),
      "mac":l.tracker.as_ref().map(|t|t.mac.clone()),"tracker_created":l.tracker.as_ref().map(|t|t.created),"target":l.target_path(),"nitems":l.target.len()})
}
fn lnk_c(l: &lnk_core::ShellLink) -> Value {
    let li = l.link_info.as_ref();
    json!({"ctime":l.header.creation_time,"atime":l.header.access_time,"mtime":l.header.write_time,"size":l.header.file_size,"attrs":l.header.file_attributes,"flags":l.header.link_flags,
      "local_path":li.and_then(|i|i.local_base_path.clone()),"net":li.and_then(|i|i.common_network_relative_link.as_ref().and_then(|n|n.net_name.clone())),
      "drive_type":li.and_then(|i|i.volume_id.as_ref().map(|v|v.drive_type)),"serial":li.and_then(|i|i.volume_id.as_ref().map(|v|v.drive_serial_number)),
      "label":li.and_then(|i|i.volume_id.as_ref().and_then(|v|v.volume_label.clone())),
      "name":l.string_data.name,"relpath":l.string_data.relative_path,"workdir":l.string_data.working_dir,"args":l.string_data.arguments,"icon":l.string_data.icon_location,
      "machine":l.tracker.as_ref().map(|t|t.machine_id.clone()),"droid_vol":l.tracker.as_ref().map(|t|t.droid.volume.clone()),"droid_obj":l.tracker.as_ref().map(|t|t.droid.object.clone()),
      "target":l.link_target_idlist.as_ref().and_then(|t|t.path.clone())})
}
fn run(kind: &str, b: &[u8], name: &str) -> Value {
    match kind {
        "pf-sootmark" => pf_sootmark(b),
        "pf-core" => pf_core(b),
        "lnk-sootmark" => match shell::lnk::parse(b) { Ok(l) => { let mut v = lnk_s(&l); v["ok"]=json!(true); v }, Err(e) => json!({"ok":false,"err":e.reason}) },
        "lnk-core" => match lnk_core::parse_shell_link(b) { Some(l) => { let mut v = lnk_c(&l); v["ok"]=json!(true); v }, None => json!({"ok":false}) },
        "lnk-parser" => match lnk_parser::LNKParser::from_buffer(b) { Ok(_) => json!({"ok":true}), Err(e) => json!({"ok":false,"err":format!("{e:?}")}) },
        "jl-sootmark" => {
            if name.ends_with("customDestinations-ms") {
                let c = shell::jumplist::custom(b);
                json!({"ok":true,"links":c.categories.iter().flat_map(|cat| cat.links.iter().map(lnk_s)).collect::<Vec<_>>(),"problems":c.problems})
            } else { match shell::jumplist::automatic(b) {
                Ok(a) => json!({"ok":true,"version":a.version,"problems":a.problems,"entries":a.destinations.iter().map(|d| json!({"entry":d.entry,"last_used":d.last_used,"pin":d.pin,"count":d.access_count,"host":d.hostname,"path":d.path,
                    "droid_vol":d.volume_droid,"droid_file":d.file_droid,"bdroid_vol":d.volume_birth_droid,"bdroid_file":d.file_birth_droid,"droid_created":d.droid_created,"mac":d.mac,"link":d.link.as_ref().map(lnk_s)})).collect::<Vec<_>>()}),
                Err(e) => json!({"ok":false,"err":e.reason}) } }
        }
        "jl-core" => {
            let r = if name.ends_with("customDestinations-ms") { lnk_core::parse_custom_destinations_checked(b, Some(name)) } else { lnk_core::parse_automatic_destinations_checked(b, Some(name)) };
            match r { Ok(j) => json!({"ok":true,"entries":j.entries.iter().map(|e| json!({"entry":e.destlist.as_ref().map(|d|d.entry_number),"last_used":e.destlist.as_ref().map(|d|d.last_access),"pin":e.destlist.as_ref().map(|d|d.pinned),"count":e.destlist.as_ref().and_then(|d|d.access_count),"host":e.destlist.as_ref().map(|d|d.hostname.clone()),"path":e.destlist.as_ref().map(|d|d.path.clone()),"link":lnk_c(&e.link)})).collect::<Vec<_>>()}),
                Err(e) => json!({"ok":false,"err":format!("{e:?}")}) }
        }
        "jl-parser" => {
            let t = if name.ends_with("customDestinations-ms") { jumplist_parser::JumplistType::Custom } else { jumplist_parser::JumplistType::Automatic };
            match jumplist_parser::JumplistParser::from_reader(&mut std::io::Cursor::new(b.to_vec()), t) { Ok(_) => json!({"ok":true}), Err(e) => json!({"ok":false,"err":format!("{e:?}")}) }
        }
        "rb-sootmark" => {
            let r = if name.ends_with("INFO2") || name.contains("INFO2_") { match recyclebin::parse_info2(b) { Ok(i) => json!({"ok":true,"entries":i.entries.iter().map(|d| json!({"path":d.path,"size":d.size,"deleted":d.deleted.and_then(|t|t.ticks()).map(|x| x/1+0),"index":d.index,"drive":d.drive})).collect::<Vec<_>>(),"problems":i.problems}), Err(e)=>json!({"ok":false,"err":e.0}) } }
                else { match recyclebin::parse_index(b) { Ok(d) => json!({"ok":true,"version":d.version,"path":d.path,"size":d.size,"deleted_ticks_unix":d.deleted.and_then(|t|t.ticks())}), Err(e)=>json!({"ok":false,"err":e.0}) } };
            r
        }
        _ => panic!("kind"),
    }
}
fn fuzz(kind: &str, files: &[String]) {
    // deterministic mutations: truncations, single-byte flips, 4-byte 0xFF runs
    let mut seed: u64 = 0x9e3779b97f4a7c15;
    let mut rnd = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
    let (mut n, mut panics, mut slow) = (0u64, 0u64, 0u64);
    let mut worst = std::time::Duration::ZERO;
    for f in files {
        let orig = std::fs::read(f).unwrap();
        if orig.is_empty() { continue; }
        let per_file: u64 = std::env::var("SHELL_EVAL_PER_FILE").ok().and_then(|v| v.parse().ok()).unwrap_or(60);
        for i in 0..per_file {
            let mut b = orig.clone();
            match i % 3 {
                0 => { let cut = (rnd() as usize) % b.len(); b.truncate(cut); }
                1 => { for _ in 0..4 { let at = (rnd() as usize) % b.len(); b[at] = rnd() as u8; } }
                _ => { let at = (rnd() as usize) % b.len(); for k in 0..4 { if at + k < b.len() { b[at + k] = 0xff; } } }
            }
            if let Some(dir) = std::env::var_os("SHELL_EVAL_KEEP") {
                // Write the input before running it, so one that hangs is kept.
                std::fs::write(std::path::Path::new(&dir).join("current"), &b).unwrap();
                eprintln!("{f} mutation {i}");
            }
            let t = std::time::Instant::now();
            let r = catch_unwind(AssertUnwindSafe(|| run(kind, &b, f)));
            let d = t.elapsed();
            if d > worst { worst = d; }
            if d > std::time::Duration::from_secs(2) { slow += 1; }
            n += 1;
            if r.is_err() { panics += 1; if panics <= 3 { eprintln!("panic: {f} mutation {i}"); } }
        }
    }
    println!("{}", json!({"kind":kind,"mutations":n,"panics":panics,"slow_over_2s":slow,"worst_ms":worst.as_millis() as u64}));
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "fuzz" { std::panic::set_hook(Box::new(|_| {})); fuzz(&args[2], &args[3..]); return; }
    let kind = &args[1];
    for f in &args[2..] {
        let b = std::fs::read(f).unwrap();
        let r = catch_unwind(AssertUnwindSafe(|| run(kind, &b, f)));
        let mut v = match r { Ok(v) => v, Err(_) => json!({"ok":false,"panic":true}) };
        v["file"] = json!(f);
        println!("{}", v);
    }
}
