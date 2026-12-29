//! Declarative service unit definitions (`/etc/nilix/services/*.conf`)
//! and topological dependency sorting for `nilix-init`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceType {
    /// Long-running daemon supervised by `nilix-init`.
    Simple,
    /// Finite boot/setup task that must exit 0 before dependents start.
    Oneshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    No,
    OnFailure,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUnit {
    pub name: String,
    pub description: String,
    pub service_type: ServiceType,
    pub exec: Vec<String>,
    pub workdir: PathBuf,
    pub after: Vec<String>,
    pub restart: RestartPolicy,
    pub env: Vec<(String, String)>,
    pub enabled: bool,
    pub max_restarts: u32,
}

/// A fallback file stem is a literal name, including any outer whitespace.
/// Each service needs a nonempty name that fits on one control line.
pub(crate) fn validate_service_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("empty service name");
    }
    if name.contains(['\r', '\n']) {
        return Err("service name contains a line break");
    }
    Ok(())
}

impl ServiceUnit {
    pub fn parse(input: &str, fallback_name: &str) -> Result<Self, String> {
        let mut name = fallback_name.to_string();
        let mut description = String::new();
        let mut service_type = ServiceType::Simple;
        let mut exec: Vec<String> = Vec::new();
        let mut workdir = PathBuf::from("/");
        let mut after: Vec<String> = Vec::new();
        let mut restart = RestartPolicy::OnFailure;
        let mut env: Vec<(String, String)> = Vec::new();
        let mut enabled = true;
        let mut max_restarts: u32 = 5;

        for (idx, raw_line) in input.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!("line {}: expected key = value", idx + 1));
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "name" => {
                    if val.is_empty() {
                        return Err(format!("line {}: empty service name", idx + 1));
                    }
                    name = val.to_string();
                }
                "description" => description = val.to_string(),
                "type" => {
                    service_type = match val {
                        "simple" => ServiceType::Simple,
                        "oneshot" => ServiceType::Oneshot,
                        _ => return Err(format!("line {}: unknown type '{}'", idx + 1, val)),
                    };
                }
                "exec" => {
                    exec = split_shell_words(val)
                        .map_err(|e| format!("line {}: invalid exec: {}", idx + 1, e))?;
                }
                "workdir" => {
                    if !val.is_empty() {
                        workdir = PathBuf::from(val);
                    }
                }
                "after" => {
                    for dep in val.split([',', ' ']) {
                        let d = dep.trim();
                        if !d.is_empty() {
                            after.push(d.to_string());
                        }
                    }
                }
                "restart" => {
                    restart = match val {
                        "no" | "never" => RestartPolicy::No,
                        "on-failure" => RestartPolicy::OnFailure,
                        "always" => RestartPolicy::Always,
                        _ => return Err(format!("line {}: unknown restart '{}'", idx + 1, val)),
                    };
                }
                "env" => {
                    let Some((ek, ev)) = val.split_once('=') else {
                        return Err(format!("line {}: env must be KEY=VALUE", idx + 1));
                    };
                    env.push((ek.trim().to_string(), ev.to_string()));
                }
                "enabled" => {
                    enabled = match val {
                        "true" | "1" | "yes" => true,
                        "false" | "0" | "no" => false,
                        _ => return Err(format!("line {}: invalid bool '{}'", idx + 1, val)),
                    };
                }
                "max_restarts" => {
                    max_restarts = val
                        .parse::<u32>()
                        .map_err(|_| format!("line {}: invalid max_restarts '{}'", idx + 1, val))?;
                }
                _ => return Err(format!("line {}: unknown directive '{}'", idx + 1, key)),
            }
        }

        // Validate the effective name, including a file stem used as a fallback.
        validate_service_name(&name)?;
        if exec.is_empty() {
            return Err(format!("service '{}': missing required 'exec'", name));
        }

        Ok(ServiceUnit {
            name,
            description,
            service_type,
            exec,
            workdir,
            after,
            restart,
            env,
            enabled,
            max_restarts,
        })
    }
}

/// Split a command string into argv tokens, honoring single/double quotes and backslashes.
pub fn split_shell_words(input: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_word {
                    words.push(core::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                let mut closed = false;
                for sc in chars.by_ref() {
                    if sc == '\'' {
                        closed = true;
                        break;
                    }
                    cur.push(sc);
                }
                if !closed {
                    return Err("unterminated single quote".to_string());
                }
            }
            '"' => {
                in_word = true;
                let mut closed = false;
                while let Some(dc) = chars.next() {
                    if dc == '"' {
                        closed = true;
                        break;
                    }
                    if dc == '\\' {
                        if let Some(esc) = chars.next() {
                            cur.push(esc);
                        } else {
                            return Err("dangling escape in double quote".to_string());
                        }
                    } else {
                        cur.push(dc);
                    }
                }
                if !closed {
                    return Err("unterminated double quote".to_string());
                }
            }
            '\\' => {
                in_word = true;
                if let Some(esc) = chars.next() {
                    cur.push(esc);
                } else {
                    return Err("dangling trailing backslash".to_string());
                }
            }
            _ => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    Ok(words)
}

/// Load all `*.conf` service units from `dir`, sorted deterministically by filename.
pub fn load_units_from_dir(dir: &Path) -> Result<Vec<ServiceUnit>, String> {
    let mut files: Vec<PathBuf> = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("read_dir({}): {}", dir.display(), err)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry: {}", e))?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("conf") {
            files.push(path);
        }
    }
    files.sort();

    let mut units = Vec::new();
    for path in files {
        let content =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {}", path.display(), e))?;
        let fallback = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("service");
        let unit = ServiceUnit::parse(&content, fallback)
            .map_err(|e| format!("{}: {}", path.display(), e))?;
        units.push(unit);
    }
    sort_units(units)
}

/// Topologically sort units honoring `after` dependencies, preserving deterministic
/// alphabetical order among independent units.
pub fn sort_units(units: Vec<ServiceUnit>) -> Result<Vec<ServiceUnit>, String> {
    let mut by_name: BTreeMap<String, ServiceUnit> = BTreeMap::new();
    for u in units {
        if by_name.contains_key(&u.name) {
            return Err(format!("duplicate service unit '{}'", u.name));
        }
        by_name.insert(u.name.clone(), u);
    }

    let mut indegree: HashMap<String, usize> = HashMap::new();
    let mut dependents: HashMap<String, Vec<String>> = HashMap::new();
    for name in by_name.keys() {
        indegree.insert(name.clone(), 0);
        dependents.insert(name.clone(), Vec::new());
    }

    for (name, unit) in &by_name {
        for dep in &unit.after {
            if by_name.contains_key(dep) {
                *indegree.get_mut(name).unwrap() += 1;
                dependents.get_mut(dep).unwrap().push(name.clone());
            }
        }
    }

    let mut ready: VecDeque<String> = by_name
        .keys()
        .filter(|name| indegree[*name] == 0)
        .cloned()
        .collect();
    let mut ordered_names = Vec::with_capacity(by_name.len());

    while let Some(name) = ready.pop_front() {
        ordered_names.push(name.clone());
        let mut next_ready = Vec::new();
        if let Some(children) = dependents.get(&name) {
            for child in children {
                let deg = indegree.get_mut(child).unwrap();
                *deg -= 1;
                if *deg == 0 {
                    next_ready.push(child.clone());
                }
            }
        }
        next_ready.sort();
        for c in next_ready {
            ready.push_back(c);
        }
    }

    if ordered_names.len() != by_name.len() {
        return Err("dependency cycle detected in service units".to_string());
    }

    let mut result = Vec::with_capacity(ordered_names.len());
    for name in ordered_names {
        result.push(by_name.remove(&name).unwrap());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_service_unit() {
        let raw = r#"
            # Network setup unit
            name = network
            description = Bring up lo and eth0
            type = oneshot
            exec = /sbin/nilix-net up --config "/etc/nilix/network.conf"
            restart = no
            env = PATH=/sbin:/bin
            env = RUST_BACKTRACE=0
            enabled = true
        "#;
        let u = ServiceUnit::parse(raw, "00-network").unwrap();
        assert_eq!(u.name, "network");
        assert_eq!(u.service_type, ServiceType::Oneshot);
        assert_eq!(
            u.exec,
            vec![
                "/sbin/nilix-net",
                "up",
                "--config",
                "/etc/nilix/network.conf"
            ]
        );
        assert_eq!(u.restart, RestartPolicy::No);
        assert_eq!(u.env.len(), 2);
        assert!(u.enabled);
    }

    #[test]
    fn service_unit_requires_a_representable_control_name() {
        let config = "exec = /bin/demo";
        for fallback in ["web  server", " web", "web ", " "] {
            assert_eq!(ServiceUnit::parse(config, fallback).unwrap().name, fallback);
        }
        for fallback in ["", "web\nserver", "web\rserver"] {
            assert!(ServiceUnit::parse(config, fallback).is_err());
        }
        assert!(ServiceUnit::parse("name = web\rserver\nexec = /bin/demo", "web").is_err());
        let unit = ServiceUnit::parse("name = web\nexec = /bin/demo", " bad fallback").unwrap();
        assert_eq!(unit.name, "web");
    }

    #[test]
    fn load_units_preserves_distinct_file_stems_and_siblings() {
        let dir = std::env::temp_dir().join(format!("nilix-ipc-units-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let stems = ["api worker", "api worker ", "ordinary"];
        for stem in stems {
            fs::write(dir.join(format!("{stem}.conf")), "exec = /bin/demo\n").unwrap();
        }
        let units = load_units_from_dir(&dir);
        fs::write(dir.join("broken.conf"), "name = broken\n").unwrap();
        let invalid = load_units_from_dir(&dir);
        fs::remove_dir_all(&dir).unwrap();

        let units = units.unwrap();
        let names: Vec<_> = units.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, stems);
        assert!(invalid.unwrap_err().contains("broken.conf"));
    }

    #[test]
    fn test_topological_sort_and_cycle_detection() {
        let a =
            ServiceUnit::parse("name = app\nexec = /bin/app\nafter = net, syslog", "app").unwrap();
        let b = ServiceUnit::parse("name = syslog\nexec = /bin/syslog", "syslog").unwrap();
        let c = ServiceUnit::parse("name = net\nexec = /bin/net\nafter = syslog", "net").unwrap();
        let sorted = sort_units(vec![a, b, c]).unwrap();
        let names: Vec<&str> = sorted.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, vec!["syslog", "net", "app"]);

        let cyc1 = ServiceUnit::parse("name = x\nexec = /bin/x\nafter = y", "x").unwrap();
        let cyc2 = ServiceUnit::parse("name = y\nexec = /bin/y\nafter = x", "y").unwrap();
        assert!(sort_units(vec![cyc1, cyc2]).is_err());
    }
}
