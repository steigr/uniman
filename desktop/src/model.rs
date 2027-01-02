use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    Missing,
    Forbidden,
    Outdated,
    Rebuilt,
    Ready,
}

impl Service {
    /// `build` is the fingerprint of the bundled uniman. A service of the same version from another build still works,
    /// so it is `Rebuilt`, not `Outdated`: the app offers the update next to the tunnel.
    pub fn from_answer(answer: &io::Result<Value>, build: Option<&str>) -> Self {
        match answer {
            Ok(status) if status["version"] != uniman::VERSION => Self::Outdated,
            Ok(status) if build.is_some_and(|build| status["build"] != build) => Self::Rebuilt,
            Ok(_) => Self::Ready,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => Self::Forbidden,
            Err(_) => Self::Missing,
        }
    }
}

/// How the tray icon and the panel show the service's state. A state that a newer service reports looks busy, so
/// the panel still offers to disconnect.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Look {
    Idle,
    Busy,
    Connected,
    Failed,
}

impl Look {
    pub fn of(state: Option<&str>) -> Self {
        match state {
            Some("connected") => Self::Connected,
            Some("failed") => Self::Failed,
            None | Some("stopped") => Self::Idle,
            Some(_) => Self::Busy,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Preferences {
    pub routes_everything: bool,
    pub networks: String,
    pub domains: String,
    #[serde(default, rename = "privateIPv4")]
    pub private_ipv4: bool,
    #[serde(default, rename = "privateIPv6")]
    pub private_ipv6: bool,
}

impl Preferences {
    /// The arguments for `uniman up`, or nothing when no network was chosen.
    pub fn arguments(&self) -> Option<Vec<String>> {
        let mut arguments = vec!["up".to_owned()];
        if self.routes_everything {
            return Some(arguments);
        }
        let private = [(self.private_ipv4, "--private-ipv4"), (self.private_ipv6, "--private-ipv6")];
        arguments.extend(private.iter().filter(|(chosen, _)| *chosen).map(|(_, option)| option.to_string()));
        let has_private = arguments.len() > 1;
        for (option, text) in [("--route", &self.networks), ("--dns", &self.domains)] {
            for item in items(text) {
                arguments.extend([option.to_owned(), item.to_owned()]);
            }
        }
        (has_private || items(&self.networks).next().is_some()).then_some(arguments)
    }
}

fn items(text: &str) -> impl Iterator<Item = &str> {
    text.split(|character: char| character == ',' || character.is_whitespace()).filter(|item| !item.is_empty())
}

/// pkexec runs the program as root, so it must be a file that only `owner` can change, in a folder that only `owner` can change.
pub fn only_owner_can_change(program: &Path, owner: u32) -> bool {
    let is_protected = |path: &Path, is_file: bool| {
        std::fs::symlink_metadata(path).is_ok_and(|metadata| {
            let has_kind = if is_file { metadata.is_file() } else { metadata.is_dir() };
            has_kind && metadata.uid() == owner && metadata.mode() & 0o022 == 0
        })
    };
    is_protected(program, true) && program.parent().is_some_and(|folder| is_protected(folder, false))
}

pub fn last_line(output: &[u8]) -> Option<String> {
    let output = String::from_utf8_lossy(output);
    output.lines().rfind(|line| !line.trim().is_empty()).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    fn preferences(routes_everything: bool, networks: &str, domains: &str) -> Preferences {
        Preferences {
            routes_everything,
            networks: networks.into(),
            domains: domains.into(),
            private_ipv4: false,
            private_ipv6: false,
        }
    }

    #[test]
    fn selected_networks_become_arguments() {
        assert_eq!(
            preferences(false, "192.168.1.0/24, 10.0.0.0/8\n", "home.arpa").arguments().unwrap(),
            ["up", "--route", "192.168.1.0/24", "--route", "10.0.0.0/8", "--dns", "home.arpa"]
        );
    }

    #[test]
    fn full_routing_ignores_networks_and_domains() {
        assert_eq!(preferences(true, "192.168.1.0/24", "home.arpa").arguments().unwrap(), ["up"]);
    }

    #[test]
    fn empty_selection_never_turns_into_full_routing() {
        assert!(preferences(false, " , ", "").arguments().is_none());
    }

    #[test]
    fn reads_the_preferences_the_page_saves() {
        let page = r#"{"routesEverything":false,"networks":"","domains":"","privateIPv4":true,"privateIPv6":false}"#;
        let preferences: Preferences = serde_json::from_str(page).unwrap();
        assert!(preferences.private_ipv4 && !preferences.private_ipv6);
        let earlier: Preferences = serde_json::from_str(r#"{"routesEverything":true,"networks":"","domains":""}"#).unwrap();
        assert!(!earlier.private_ipv4);
    }

    #[test]
    fn private_networks_alone_are_enough() {
        let only_ipv6 = Preferences { private_ipv6: true, ..preferences(false, "", "") };
        assert_eq!(only_ipv6.arguments().unwrap(), ["up", "--private-ipv6"]);
        let both = Preferences { private_ipv4: true, private_ipv6: true, ..preferences(false, "100.64.0.0/10", "lan") };
        assert_eq!(
            both.arguments().unwrap(),
            ["up", "--private-ipv4", "--private-ipv6", "--route", "100.64.0.0/10", "--dns", "lan"]
        );
    }

    #[test]
    fn recognises_service_from_its_answer() {
        let running = |version: &str| Ok(serde_json::json!({"version": version, "state": "stopped"}));
        assert_eq!(Service::from_answer(&running(uniman::VERSION), None), Service::Ready);
        assert_eq!(Service::from_answer(&running("0.0.1"), None), Service::Outdated);
        assert_eq!(Service::from_answer(&Err(Error::from(ErrorKind::NotFound)), None), Service::Missing);
        assert_eq!(Service::from_answer(&Err(Error::from(ErrorKind::ConnectionRefused)), None), Service::Missing);
        assert_eq!(Service::from_answer(&Err(Error::from(ErrorKind::PermissionDenied)), None), Service::Forbidden);
    }

    #[test]
    fn a_state_of_a_newer_service_looks_busy() {
        assert_eq!(Look::of(Some("suspended")), Look::Busy);
        assert_eq!(Look::of(Some("negotiating")), Look::Busy);
        assert_eq!(Look::of(Some("connected")), Look::Connected);
        assert_eq!(Look::of(Some("failed")), Look::Failed);
        assert_eq!(Look::of(Some("stopped")), Look::Idle);
        assert_eq!(Look::of(None), Look::Idle);
        let status = serde_json::json!({"version": uniman::VERSION, "state": "suspended", "mtu": 0});
        assert_eq!(Service::from_answer(&Ok(status.clone()), None), Service::Ready);
        assert_eq!(Look::of(status["state"].as_str()), Look::Busy);
        assert_eq!(serde_json::to_value(Look::Busy).unwrap(), "busy");
    }

    #[test]
    fn service_from_another_build_is_rebuilt() {
        let running = |build: Value| Ok(serde_json::json!({"version": uniman::VERSION, "build": build}));
        assert_eq!(Service::from_answer(&running("ab".into()), Some("ab")), Service::Ready);
        assert_eq!(Service::from_answer(&running("cd".into()), Some("ab")), Service::Rebuilt);
        assert_eq!(Service::from_answer(&running(Value::Null), Some("ab")), Service::Rebuilt);
        let older = Ok(serde_json::json!({"version": "0.0.1", "build": "cd"}));
        assert_eq!(Service::from_answer(&older, Some("ab")), Service::Outdated);
    }

    #[test]
    fn only_a_program_nobody_else_can_change_may_run_as_root() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let folder = std::env::temp_dir().join(format!("uniman-helper-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        let program = folder.join("uniman");
        std::fs::write(&program, "uniman").unwrap();
        let mode = |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        let me = std::fs::metadata(&program).unwrap().uid();
        mode(&program, 0o755);
        assert!(only_owner_can_change(&program, me));
        assert!(!only_owner_can_change(&program, 0));
        mode(&program, 0o775);
        assert!(!only_owner_can_change(&program, me));
        mode(&program, 0o755);
        mode(&folder, 0o777);
        assert!(!only_owner_can_change(&program, me));
        mode(&folder, 0o755);
        let link = folder.join("link");
        symlink(&program, &link).unwrap();
        assert!(!only_owner_can_change(&link, me));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn reports_only_the_last_line_of_errors() {
        let error = last_line(b"uniman: waiting for the console...\nuniman: access refused\n\n");
        assert_eq!(error.as_deref(), Some("uniman: access refused"));
        assert_eq!(last_line(b" \n"), None);
    }
}
