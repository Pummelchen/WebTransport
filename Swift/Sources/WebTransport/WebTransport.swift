import Foundation
import WebTransportHTTP3Core
import WebTransportNetworkRuntime
import WebTransportQUICCore

/// Client-side options for Swift concurrency WebTransport session establishment.
public struct WebTransportClientConfiguration: Equatable, Sendable {
    /// The expected `:authority` value on the extended CONNECT request.
    ///
    /// Under the default system trust the client also checks the server's certificate against this name, so the
    /// endpoint may be an address the name is merely reachable at; the certificate is still refused when it does
    /// not cover the authority.
    public var authority: String
    /// The expected `:path` value on the extended CONNECT request.
    public var path: String
    /// Optional origin header value for server-side origin policy checks.
    public var origin: String?
    /// Client-offered WebTransport subprotocol tokens.
    public var availableProtocols: [String]
    /// Transport path used by the Network.framework runtime.
    public var transport: WebTransportNetworkTransport
    /// Certificate trust policy. Defaults to platform system trust.
    public var trustPolicy: WebTransportQUICPeerTrustPolicy
    /// HTTP/3 WebTransport settings validation profile.
    public var settingsValidation: HTTP3WebTransportSettingsValidation
    /// Capsules sent with the CONNECT request before the server response.
    public var optimisticCapsules: [WebTransportFlowCapsule]
    /// End-to-end connect timeout in milliseconds.
    public var timeoutMilliseconds: Int32

    public init(
        authority: String,
        path: String,
        origin: String? = nil,
        availableProtocols: [String] = [],
        transport: WebTransportNetworkTransport = .packet,
        trustPolicy: WebTransportQUICPeerTrustPolicy = .systemTrust,
        settingsValidation: HTTP3WebTransportSettingsValidation = .draft17Strict,
        optimisticCapsules: [WebTransportFlowCapsule] = [],
        timeoutMilliseconds: Int32 = 15_000
    ) {
        self.authority = authority
        self.path = path
        self.origin = origin
        self.availableProtocols = availableProtocols
        self.transport = transport
        self.trustPolicy = trustPolicy
        self.settingsValidation = settingsValidation
        self.optimisticCapsules = optimisticCapsules
        self.timeoutMilliseconds = timeoutMilliseconds
    }
}

/// Server-side options for Swift concurrency WebTransport session establishment.
public struct WebTransportServerConfiguration: Equatable, Sendable {
    /// Allowed CONNECT authority.
    public var authority: String
    /// Allowed CONNECT path.
    public var path: String
    /// Optional required origin value.
    public var origin: String?
    /// Server-supported WebTransport subprotocol tokens.
    public var supportedProtocols: [String]
    /// HTTP/3 WebTransport settings validation profile.
    ///
    /// Defaults to `.draft17Strict`, which is this implementation's reason for
    /// existing: out of the box the server is the draft-17 truth and accepts
    /// only peers that speak it.
    ///
    /// Deployed peers — browsers in particular — still implement earlier
    /// revisions: they send `:protocol = webtransport` rather than the registered
    /// `webtransport-h3` token, and they look for pre-draft-17 SETTINGS
    /// identifiers. Serving those peers is a deliberate, explicit choice, so set
    /// `.interoperable` rather than having leniency applied silently.
    public var settingsValidation: HTTP3WebTransportSettingsValidation
    /// Listener/session timeout in milliseconds.
    public var timeoutMilliseconds: Int32
    /// Restrict the listener to local traffic only. Defaults to false for deployable server bindings.
    public var localOnly: Bool
    /// TLS identity the listener presents to peers.
    ///
    /// Defaults to an ephemeral development certificate, which is **refused on
    /// any non-loopback bind address**. Production deployments must supply a
    /// CA-issued identity through `.pkcs12(data:passphrase:)` or
    /// `.certificateChain(chainDER:privateKeyDER:keyKind:)`.
    public var identity: WebTransportServerIdentity
    /// What the listener accepts before it starts refusing.
    ///
    /// Defaults preserve the previous behaviour (16 concurrent connections, no
    /// rate limit). Use `.publicFacing` as a starting point for a reachable
    /// deployment — it is not the default because raising limits raises resource
    /// consumption, which is the operator's call.
    public var admission: WebTransportAdmissionPolicy
    /// QUIC transport limits advertised to peers. These bound the memory an
    /// unauthenticated peer can cause the server to commit.
    public var transportLimits: WebTransportTransportLimits

    public init(
        authority: String = "localhost",
        path: String = "/wt",
        origin: String? = nil,
        supportedProtocols: [String] = [],
        settingsValidation: HTTP3WebTransportSettingsValidation = .draft17Strict,
        timeoutMilliseconds: Int32 = 15_000,
        localOnly: Bool = false,
        identity: WebTransportServerIdentity = .developmentSelfSigned,
        admission: WebTransportAdmissionPolicy = .default,
        transportLimits: WebTransportTransportLimits = .default
    ) {
        self.authority = authority
        self.path = path
        self.origin = origin
        self.supportedProtocols = supportedProtocols
        self.settingsValidation = settingsValidation
        self.timeoutMilliseconds = timeoutMilliseconds
        self.localOnly = localOnly
        self.identity = identity
        self.admission = admission
        self.transportLimits = transportLimits
    }
}

/// Sanitized production log event emitted by the high-level WebTransport API.
///
/// Events intentionally avoid TLS secrets, certificate material, QUIC connection
/// IDs, raw session IDs, packet bytes, datagram payloads, and close reason text.
public enum WebTransportLogEvent: Equatable, Sendable, CustomStringConvertible {
    case clientControlExchanged
    case serverControlAccepted
    case sessionEstablished(role: String)
    case datagramSent(byteCount: Int)
    case datagramReceived(byteCount: Int)
    case sessionClosed(applicationErrorCode: UInt32, reasonByteCount: Int)

    public var description: String {
        switch self {
        case .clientControlExchanged:
            return "webtransport.client_control_exchanged"
        case .serverControlAccepted:
            return "webtransport.server_control_accepted"
        case .sessionEstablished(let role):
            return "webtransport.session_established role=\(role)"
        case .datagramSent(let byteCount):
            return "webtransport.datagram_sent bytes=\(byteCount)"
        case .datagramReceived(let byteCount):
            return "webtransport.datagram_received bytes=\(byteCount)"
        case .sessionClosed(let applicationErrorCode, let reasonByteCount):
            return "webtransport.session_closed code=\(applicationErrorCode) reason_bytes=\(reasonByteCount)"
        }
    }
}

/// Opt-in sink for sanitized production log events.
public struct WebTransportLogger: Sendable {
    public typealias Sink = @Sendable (WebTransportLogEvent) -> Void

    /// Logger that drops all events.
    public static let disabled = WebTransportLogger()

    private let sink: Sink?

    public init(_ sink: Sink? = nil) {
        self.sink = sink
    }

    public func record(_ event: WebTransportLogEvent) {
        sink?(event)
    }
}

/// Public error text helper for production surfaces.
///
/// Use this for user-visible/logged error text when the original error might
/// carry peer input, close messages, packet bytes, or transport identifiers.
public enum WebTransportErrorSurface {
    public static func publicDescription(for error: Error) -> String {
        if let draftError = error as? WebTransportDraft17Error {
            return description(ofDraftError: draftError)
        }
        if error is QUICCodecError {
            return "WebTransport protocol codec rejected malformed input"
        }
        if let runtimeError = error as? WebTransportNetworkRuntimeError {
            return description(ofRuntimeError: runtimeError)
        }
        return "WebTransport operation failed"
    }

    /// The draft-17 names, one switch and no classifier above it.
    private static func description(ofDraftError error: WebTransportDraft17Error) -> String {
        switch error.kind {
        case .sessionGone:
            return "WebTransport session is gone"
        case .bufferedStreamRejected:
            return "WebTransport buffered stream was rejected"
        case .flowControl:
            return "WebTransport flow-control violation"
        case .requirementsNotMet:
            return "WebTransport peer requirements were not met"
        case .alpn:
            return "WebTransport ALPN negotiation failed"
        case .h3ID:
            return "WebTransport session identifier was invalid"
        case .requestRejected:
            return "WebTransport request was rejected"
        }
    }

    /// The runtime names, deliberately *without* the identifiers each case carries: this
    /// surface exists to keep transport identifiers out of user-visible text, and a stream
    /// or connection number is one. The role is a local label rather than peer input, so it
    /// is safe.
    private static func description(ofRuntimeError error: WebTransportNetworkRuntimeError) -> String {
        switch error {
        case .connectionEstablishmentFailed(let role, _, _):
            return "WebTransport \(role) connection could not be established"
        case .connectionTransportFailed(let role, _, _):
            return "WebTransport \(role) connection failed after it was taken on"
        case .peerControlStreamNotDelivered(let role, _):
            return "WebTransport \(role) did not receive the peer's HTTP/3 control stream"
        case .peerClosedStreamWithoutData:
            return "WebTransport peer ended a stream before sending any bytes"
        case .timeout:
            return "WebTransport operation timed out"
        case .invalidEndpoint, .invalidPayload, .invalidTransport, .exporterUnavailable,
            .unexpectedPacket, .unexpectedFrame:
            return "WebTransport operation failed"
        }
    }
}

/// Escapes peer-supplied text before it is written to an operator-facing line.
///
/// A payload interpolated raw can close the quoted field it sits in and forge
/// extra log lines with an embedded newline, and a C0 control byte can drive the
/// terminal. Every control byte, the double quote and the backslash are replaced
/// with a visible escape, so the text is preserved for diagnosis but the peer can
/// no longer choose where a line ends. This is the formatting companion to
/// ``WebTransportErrorSurface``, which keeps peer detail out of error text.
public enum WebTransportLogText {
    public static func escaped(_ value: String) -> String {
        var output = ""
        output.reserveCapacity(value.utf8.count)
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\\":
                output += "\\\\"
            case "\"":
                output += "\\\""
            case "\n":
                output += "\\n"
            case "\r":
                output += "\\r"
            case "\t":
                output += "\\t"
            default:
                if scalar.value < 0x20 || scalar.value == 0x7f {
                    let hex = String(scalar.value, radix: 16)
                    output += "\\x" + (hex.count == 1 ? "0" + hex : hex)
                } else {
                    output.unicodeScalars.append(scalar)
                }
            }
        }
        return output
    }
}

/// Network endpoint for the production WebTransport runtime.
public struct WebTransportEndpoint: Equatable, Sendable, CustomStringConvertible {
    public var host: String
    public var port: UInt16

    public init(host: String, port: UInt16) {
        self.host = host
        self.port = port
    }

    public static func parse(_ value: String) throws -> WebTransportEndpoint {
        let endpoint = try WebTransportNetworkEndpoint.parse(value)
        return WebTransportEndpoint(host: endpoint.host, port: endpoint.port)
    }

    public var description: String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    var networkEndpoint: WebTransportNetworkEndpoint {
        WebTransportNetworkEndpoint(host: host, port: port)
    }

    init(_ endpoint: WebTransportNetworkEndpoint) {
        self.host = endpoint.host
        self.port = endpoint.port
    }
}

/// Result returned by the production network WebTransport API.
public struct WebTransportConnectionResult: Equatable, Sendable {
    public var localEndpoint: WebTransportEndpoint
    public var remoteEndpoint: WebTransportEndpoint
    public var message: String
    public var transport: WebTransportNetworkTransport
    public var sessionEstablished: Bool

    init(_ result: WebTransportNetworkSessionResult) {
        self.localEndpoint = WebTransportEndpoint(result.localEndpoint)
        self.remoteEndpoint = WebTransportEndpoint(result.remoteEndpoint)
        self.message = result.message
        self.transport = result.transport
        self.sessionEstablished = result.sessionEstablished
    }
}

/// Bidirectional WebTransport stream backed by a real QUIC stream.
///
/// SAFETY: This wrapper is immutable after initialization and delegates all
/// mutable stream state to the runtime stream object, which serializes prefix
/// consumption through an actor. The underlying Network.framework stream handle
/// is concurrency-capable but is not modeled as `Sendable` by Swift.
public final class WebTransportBidirectionalStream: @unchecked Sendable {
    public let id: UInt64

    private let runtime: WebTransportNetworkBidirectionalStream

    init(_ runtime: WebTransportNetworkBidirectionalStream) {
        self.runtime = runtime
        self.id = runtime.streamID
    }

    public func send(_ data: Data, endOfStream: Bool = false) async throws {
        try await runtime.send(data, endOfStream: endOfStream)
    }

    public func receive(maximumBytes: Int = 64 * 1024) async throws -> Data {
        try await runtime.receive(maximumBytes: maximumBytes)
    }
}

/// A peer-initiated unidirectional WebTransport stream.
///
/// RFC 9000 section 2.1 gives a unidirectional stream to the endpoint that
/// initiated it, so a stream the peer initiated is **receive-only** here: this
/// type exposes ``receive(maximumBytes:)`` and deliberately has no `send`. A
/// caller that needs to send must have the peer open the stream, or open its own.
/// There is no abort method either: STOP_SENDING is the only signal the receive
/// half could produce, and the runtime's transport exposes no per-stream
/// STOP_SENDING.
public final class WebTransportUnidirectionalStream: Sendable {
    public let id: UInt64

    private let runtime: WebTransportNetworkUnidirectionalStream

    init(_ runtime: WebTransportNetworkUnidirectionalStream) {
        self.runtime = runtime
        self.id = runtime.streamID
    }

    public func receive(maximumBytes: Int = 64 * 1024) async throws -> Data {
        try await runtime.receive(maximumBytes: maximumBytes)
    }
}

/// Established WebTransport session backed by the production network runtime.
///
/// SAFETY: Public state is immutable after initialization. Mutable session
/// protocol state is isolated in the runtime session actor/queues; the stored
/// runtime handle wraps Network.framework objects that are used only through
/// async methods and explicit shutdown/close operations.
public final class WebTransportSession: @unchecked Sendable {
    public let id: UInt64
    public let localEndpoint: WebTransportEndpoint
    public let remoteEndpoint: WebTransportEndpoint
    public let selectedProtocol: String?
    /// Whether H3 DATAGRAM was negotiated with the peer.
    ///
    /// True when both endpoints advertised `SETTINGS_H3_DATAGRAM = 1`, which is
    /// the WebTransport datagram negotiation draft-17 requires. It is not a
    /// promise that the underlying QUIC DATAGRAM channel will carry a frame:
    /// Network.framework only confirms that on first use, so a datagram attempt
    /// can still fail and callers must handle it.
    public let datagramsAvailable: Bool

    private let runtime: WebTransportNetworkSession
    private let logger: WebTransportLogger

    init(_ runtime: WebTransportNetworkSession, logger: WebTransportLogger) {
        self.runtime = runtime
        self.logger = logger
        self.id = runtime.sessionID
        self.localEndpoint = WebTransportEndpoint(runtime.localEndpoint)
        self.remoteEndpoint = WebTransportEndpoint(runtime.remoteEndpoint)
        self.selectedProtocol = runtime.selectedProtocol
        self.datagramsAvailable = runtime.datagramsAvailable
    }

    public func openBidirectionalStream() async throws -> WebTransportBidirectionalStream {
        try await WebTransportBidirectionalStream(runtime.openBidirectionalStream())
    }

    public func acceptBidirectionalStream(maximumInitialBytes: Int = 64 * 1024) async throws -> WebTransportBidirectionalStream {
        try await WebTransportBidirectionalStream(runtime.acceptBidirectionalStream(maximumInitialBytes: maximumInitialBytes))
    }

    /// Accepts a peer-initiated unidirectional stream, which is receive-only.
    ///
    /// The runtime serves one session per connection, so a unidirectional stream
    /// whose prefix names another session is refused with the session-gone error
    /// rather than registered here. The peer must have been granted
    /// `initialMaxUnidirectionalStreams`; a stream beyond the runtime's
    /// per-direction inbound ceiling is refused with `WT_BUFFERED_STREAM_REJECTED`.
    public func acceptUnidirectionalStream(maximumInitialBytes: Int = 64 * 1024) async throws -> WebTransportUnidirectionalStream {
        try await WebTransportUnidirectionalStream(runtime.acceptUnidirectionalStream(maximumInitialBytes: maximumInitialBytes))
    }

    public func sendDatagram(_ data: Data) async throws {
        try await runtime.sendDatagram(data)
        logger.record(.datagramSent(byteCount: data.count))
    }

    public func receiveDatagram() async throws -> Data {
        let data = try await runtime.receiveDatagram()
        logger.record(.datagramReceived(byteCount: data.count))
        return data
    }

    /// Exports session-bound TLS keying material using the draft-17
    /// `EXPORTER-WebTransport` label and context construction.
    public func exportKeyingMaterial(
        applicationLabel: Data,
        applicationContext: Data = Data(),
        outputByteCount: Int
    ) throws -> Data {
        try runtime.exportKeyingMaterial(
            applicationLabel: applicationLabel,
            applicationContext: applicationContext,
            outputByteCount: outputByteCount
        )
    }

    public func drain() async throws {
        try await runtime.drain()
    }

    public func close(applicationErrorCode: UInt32 = 0, reason: String = "") async throws {
        try await runtime.close(applicationErrorCode: applicationErrorCode, reason: reason)
        logger.record(
            .sessionClosed(
                applicationErrorCode: applicationErrorCode,
                reasonByteCount: Data(reason.utf8).count
            ))
    }
}

/// Client API backed by the Network.framework QUIC/TLS/HTTP/3 WebTransport runtime.
public actor WebTransportClient {
    public let configuration: WebTransportClientConfiguration
    private let logger: WebTransportLogger

    public init(configuration: WebTransportClientConfiguration, logger: WebTransportLogger = .disabled) {
        self.configuration = configuration
        self.logger = logger
    }

    /// Establishes a real WebTransport session to a network endpoint.
    public func connect(
        to endpoint: WebTransportEndpoint
    ) async throws -> WebTransportSession {
        guard configuration.transport == .packet else {
            throw WebTransportNetworkRuntimeError.invalidTransport(
                "WebTransport client currently supports packet transport only"
            )
        }
        let session = try await WebTransportQUICClient(
            trustPolicy: configuration.trustPolicy
        ).connectSession(
            to: endpoint.networkEndpoint,
            authority: configuration.authority,
            path: configuration.path,
            origin: configuration.origin,
            protocols: configuration.availableProtocols,
            optimisticCapsules: configuration.optimisticCapsules,
            settingsValidation: configuration.settingsValidation,
            timeoutMilliseconds: configuration.timeoutMilliseconds
        )
        logger.record(.sessionEstablished(role: "client"))
        return WebTransportSession(session, logger: logger)
    }

    /// Compatibility helper that establishes a session and performs one echo exchange.
    public func echo(
        to endpoint: WebTransportEndpoint,
        message: String
    ) async throws -> WebTransportConnectionResult {
        let session = try await connect(to: endpoint)
        let response: Data
        if session.datagramsAvailable {
            try await session.sendDatagram(Data(message.utf8))
            response = try await session.receiveDatagram()
        } else {
            let stream = try await session.openBidirectionalStream()
            try await stream.sendChunked(Data(message.utf8), endOfStream: true)
            response = try await stream.receiveAll()
        }
        guard let responseMessage = String(data: response, encoding: .utf8) else {
            throw WebTransportNetworkRuntimeError.invalidPayload
        }
        try await session.close()
        return WebTransportConnectionResult(
            localEndpoint: session.localEndpoint,
            remoteEndpoint: session.remoteEndpoint,
            message: responseMessage,
            transport: .packet,
            sessionEstablished: true
        )
    }
}

/// Server factory backed by the Network.framework QUIC/TLS/HTTP/3 WebTransport runtime.
public actor WebTransportServer {
    public let configuration: WebTransportServerConfiguration
    private let logger: WebTransportLogger

    public init(configuration: WebTransportServerConfiguration, logger: WebTransportLogger = .disabled) {
        self.configuration = configuration
        self.logger = logger
    }

    /// Starts a network listener. The returned server owns the underlying
    /// listener and can serve accepted WebTransport sessions.
    ///
    /// `maxConcurrentConnections` is a legacy override of
    /// ``WebTransportServerConfiguration/admission``. Pass `nil` (the default) to
    /// let the configured policy decide, or a positive value to override it.
    public func listen(
        on endpoint: WebTransportEndpoint,
        maxConcurrentConnections: Int? = nil
    ) async throws -> WebTransportListeningServer {
        let server = try WebTransportQUICServer(
            endpoint: endpoint.networkEndpoint,
            maxConcurrentConnections: maxConcurrentConnections,
            authority: configuration.authority,
            path: configuration.path,
            allowedOrigin: configuration.origin,
            protocols: configuration.supportedProtocols,
            settingsValidation: configuration.settingsValidation,
            localOnly: configuration.localOnly,
            identity: configuration.identity,
            admission: configuration.admission,
            transportLimits: configuration.transportLimits
        )
        let local = try await server.waitForListening(timeoutMilliseconds: configuration.timeoutMilliseconds)
        logger.record(.serverControlAccepted)
        return WebTransportListeningServer(
            runtime: server,
            localEndpoint: WebTransportEndpoint(local),
            logger: logger,
            timeoutMilliseconds: configuration.timeoutMilliseconds
        )
    }

    /// Replaces a running listener with one presenting a new TLS identity.
    ///
    /// Network.framework fixes the identity in the listener's parameters when
    /// the listener is constructed — the parameters are built once per listener,
    /// not once per connection — so a certificate cannot be swapped on a live
    /// listener. Rotation is therefore a handover: the old listener is drained
    /// and stopped, then a new one binds with the new identity.
    ///
    /// The old listener is drained *first*, so its peers are told the server is
    /// going away rather than being cut off. That ordering also means the port
    /// is unbound for a short window, and connections arriving in it are
    /// refused. A deployment that cannot tolerate that gap should rotate behind
    /// a load balancer instead, taking one instance out at a time.
    ///
    /// The returned listener replaces the old one; the caller must not keep
    /// using the previous value.
    public func rotateIdentity(
        of existing: WebTransportListeningServer,
        to identity: WebTransportServerIdentity,
        on endpoint: WebTransportEndpoint,
        gracePeriodMilliseconds: Int32 = 5_000
    ) async throws -> WebTransportListeningServer {
        await existing.shutdown(gracePeriodMilliseconds: gracePeriodMilliseconds)

        var rotated = configuration
        rotated.identity = identity
        let replacement = WebTransportServer(configuration: rotated, logger: logger)
        return try await replacement.listen(
            on: endpoint,
            maxConcurrentConnections: rotated.admission.maxConcurrentConnections
        )
    }
}

/// Active network WebTransport listener returned by `WebTransportServer.listen`.
///
/// SAFETY: The listener object is immutable after initialization except for the
/// underlying runtime listener, whose mutable accept queue is actor-isolated.
/// `shutdown()` is idempotent and only cancels the listener task.
public final class WebTransportListeningServer: @unchecked Sendable {
    public let localEndpoint: WebTransportEndpoint
    public let certificateSHA256: Data

    /// Expiry of the certificate this listener presents, when it could be read.
    ///
    /// The TLS identity is fixed in the listener's parameters when the listener
    /// is created — Network.framework builds those once per listener, not once
    /// per connection — so a renewed certificate cannot be swapped in on a live
    /// listener. Rotation means replacing the listener, which is what
    /// ``WebTransportServer/rotateIdentity(of:to:on:gracePeriodMilliseconds:)``
    /// does. Schedule against this date: with a 90-day certificate renewed at 60
    /// days, a rebind is due roughly every two months.
    public let certificateNotAfter: Date?

    /// True when the listener presents the ephemeral development certificate.
    ///
    /// In that mode ``certificateSHA256`` changes on every restart, so it cannot
    /// be used as a stable pin.
    public let usesDevelopmentCertificate: Bool

    private let runtime: WebTransportQUICServer
    private let logger: WebTransportLogger
    private let timeoutMilliseconds: Int32

    init(
        runtime: WebTransportQUICServer,
        localEndpoint: WebTransportEndpoint,
        logger: WebTransportLogger,
        timeoutMilliseconds: Int32
    ) {
        self.runtime = runtime
        self.localEndpoint = localEndpoint
        self.certificateSHA256 = runtime.certificateSHA256
        self.certificateNotAfter = runtime.certificateNotAfter
        self.usesDevelopmentCertificate = runtime.usesDevelopmentCertificate
        self.logger = logger
        self.timeoutMilliseconds = timeoutMilliseconds
    }

    @discardableResult
    public func serveOne() async throws -> WebTransportConnectionResult {
        let result = try await runtime.serveOne(timeoutMilliseconds: timeoutMilliseconds)
        logger.record(.sessionEstablished(role: "server"))
        return WebTransportConnectionResult(result)
    }

    public func acceptSession() async throws -> WebTransportSession {
        let session = try await runtime.acceptSession(timeoutMilliseconds: timeoutMilliseconds)
        logger.record(.sessionEstablished(role: "server"))
        return WebTransportSession(session, logger: logger)
    }

    /// Stops the listener immediately without signalling live peers.
    ///
    /// Prefer ``shutdown(gracePeriodMilliseconds:)`` when restarting or
    /// deploying: this severs nothing cleanly and peers only notice on timeout.
    public func shutdown() {
        runtime.shutdown()
    }

    /// Stops accepting, sends HTTP/3 GOAWAY and WT_DRAIN_SESSION to every live
    /// session, and returns once they are signalled or the grace period expires.
    ///
    /// Acceptance closes before any peer is signalled, so no session can be
    /// established in the gap. Signalling is best effort: an unreachable peer is
    /// skipped rather than blocking the rest.
    public func shutdown(gracePeriodMilliseconds: Int32) async {
        await runtime.shutdown(gracePeriodMilliseconds: gracePeriodMilliseconds)
    }
}

extension WebTransportConnectionResult {
    init(
        localEndpoint: WebTransportEndpoint,
        remoteEndpoint: WebTransportEndpoint,
        message: String,
        transport: WebTransportNetworkTransport,
        sessionEstablished: Bool
    ) {
        self.localEndpoint = localEndpoint
        self.remoteEndpoint = remoteEndpoint
        self.message = message
        self.transport = transport
        self.sessionEstablished = sessionEstablished
    }
}
