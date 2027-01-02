import Foundation

public enum TunnelState: Decodable, Equatable {
    case stopped, negotiating, handshaking, connected, recovering, waiting, offline, failed
    /// A state from a newer service. It is shown as busy, so the connection can still be ended.
    case unknown(String)

    public init(rawValue: String) {
        self = switch rawValue {
        case "stopped": .stopped
        case "negotiating": .negotiating
        case "handshaking": .handshaking
        case "connected": .connected
        case "recovering": .recovering
        case "waiting": .waiting
        case "offline": .offline
        case "failed": .failed
        default: .unknown(rawValue)
        }
    }

    public init(from decoder: Decoder) throws {
        self.init(rawValue: try decoder.singleValueContainer().decode(String.self))
    }

    public var isActive: Bool { self != .stopped && self != .failed }
}

public struct TunnelStatus: Decodable, Equatable {
    public let version: String
    public let state: TunnelState
    public let endpoint: String?
    public let address: String?
    public let ipv6Address: String?
    public let mtu: Int
    public let receivedBytes: UInt64
    public let sentBytes: UInt64
    public let lastError: String?
    /// Fingerprint of the service binary; older services don't report one.
    public var build: String? = nil

    public static func decode(_ data: Data) throws -> TunnelStatus {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(TunnelStatus.self, from: data)
    }
}
