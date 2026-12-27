import CryptoKit
import Foundation

/// The helper becomes a root service, so the administrator prompt may only run a file that just root can change.
struct TrustedHelper: Equatable {
    let path: String
    let sha256: String

    /// Reads the file once through one descriptor, so the checked file and the hashed bytes are the same.
    static func check(_ file: URL, owner: uid_t = 0) throws -> TrustedHelper {
        let descriptor = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { throw untrusted }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == owner,
              info.st_mode & (S_IWGRP | S_IWOTH) == 0,
              let content = try handle.readToEnd()
        else { throw untrusted }
        let digest = SHA256.hash(data: content).map { String(format: "%02x", $0) }.joined()
        return TrustedHelper(path: file.path, sha256: digest)
    }

    static var untrusted: CommandFailure {
        CommandFailure(message: localized(
            "Uniman.app must belong to an administrator, so no other program can change the service. Install it with: sudo rm -rf /Applications/Uniman.app && sudo cp -R Uniman.app /Applications/"
        ))
    }

    /// Runs as root: copies the helper where only root can write, and runs the copy only if it is still the checked file.
    static let elevatedScript = """
    set -eu
    staging=$(/usr/bin/mktemp -d /private/var/tmp/uniman.XXXXXX)
    trap '/bin/rm -rf "$staging"' EXIT
    /bin/cp "$1" "$staging/uniman"
    if [ "$(/usr/bin/shasum -a 256 "$staging/uniman" | /usr/bin/cut -d ' ' -f 1)" != "$2" ]; then
        echo "uniman changed while it was being installed" >&2
        exit 1
    fi
    "$staging/uniman" "$3"
    """
}
