use std::os::unix::fs::PermissionsExt;
use uniman::session::{Session, load, save};

#[test]
fn saved_session_is_private_and_readable_back() {
    let directory = std::env::temp_dir().join(format!("uniman-session-{}", std::process::id()));
    let path = directory.join("session.json");
    let session = Session { token: "t".into(), secret: "s".into(), adaptive: false };
    save(&path, &session).unwrap();
    save(&path, &session).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(load(&path).unwrap(), session);
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn adaptive_is_off_in_older_files_and_kept_once_set() {
    let directory = std::env::temp_dir().join(format!("uniman-adaptive-{}", std::process::id()));
    let path = directory.join("session.json");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(&path, r#"{"token":"t","secret":"s"}"#).unwrap();
    let mut session = load(&path).unwrap();
    assert!(!session.adaptive);
    session.adaptive = true;
    save(&path, &session).unwrap();
    assert!(load(&path).unwrap().adaptive);
    std::fs::remove_dir_all(directory).unwrap();
}
