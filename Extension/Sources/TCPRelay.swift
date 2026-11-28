import Foundation
import Network
// NetworkExtension predates Sendable; its callbacks are safe to capture here.
@preconcurrency import NetworkExtension
import SafeRoomCore

/// One client TCP connection's DNS traffic.
///
/// DNS over TCP carries each message after a 2-byte length. The relay frames
/// the byte stream into messages in both directions, so every query and every
/// answer gets the same checks as over UDP. Clients fall back to TCP for large
/// answers, and a TCP path that skipped the checks would be a bypass.
///
/// Backpressure: each side is read again only after everything from its last
/// read was written to the other side. A client that writes fast to a stalled
/// upstream, or reads slowly, therefore holds at most one read's worth of
/// data in this process, instead of an unbounded queue.
///
/// Same threading rule as `UDPRelay`: all state on `queue`.
final class TCPRelay: @unchecked Sendable {
    private let flow: NEAppProxyTCPFlow
    private let filter: DNSFilter
    private let events: EventBuffer
    private let app: String
    private let queue = DispatchQueue(label: "saferoom.tcp")
    private var upstream: NWConnection?
    private var fromClient = DNSTCPFramer()
    private var fromUpstream = DNSTCPFramer()
    private var closed = false

    init(flow: NEAppProxyTCPFlow, filter: DNSFilter, events: EventBuffer) {
        self.flow = flow
        self.filter = filter
        self.events = events
        self.app = flow.metaData.sourceAppSigningIdentifier
    }

    func start() {
        flow.open(withLocalFlowEndpoint: nil) { [self] error in
            queue.async { [self] in
                if let error {
                    Log.flow.error("tcp open failed: \(error.localizedDescription, privacy: .public)")
                    return close()
                }
                let connection = NWConnection(to: flow.remoteFlowEndpoint, using: .tcp)
                connection.stateUpdateHandler = { [self] state in
                    switch state {
                    case .failed(let error):
                        Log.flow.error("tcp upstream failed: \(error.localizedDescription, privacy: .public)")
                        close()
                    case .waiting(let error):
                        // An upstream that cannot connect would otherwise hold
                        // the client's queries forever.
                        Log.flow.error("tcp upstream waiting: \(error.localizedDescription, privacy: .public)")
                        close()
                    case .cancelled:
                        close()
                    default:
                        break
                    }
                }
                upstream = connection
                connection.start(queue: queue)
                readFromClient()
                readFromUpstream()
            }
        }
    }

    private func readFromClient() {
        flow.readData { [self] data, error in
            queue.async { [self] in
                guard !closed, error == nil, let data, !data.isEmpty else { return close() }
                let pending = DispatchGroup()
                for message in fromClient.push(data) {
                    switch filter.decide(query: message) {
                    case .block(let reply, let name, let type, let rule):
                        Log.blockedQuery(name: name, type: type, rule: rule, app: app, transport: "tcp")
                        events.add(.init(query: name, type: type, rule: rule, app: app, transport: "tcp"))
                        writeToClient(reply, pending)
                    case .deny(let reply, let name, let type):
                        if filter.reportsDenials {
                            Log.denied(name: name, type: type, monitoring: false, app: app, transport: "tcp")
                            events.add(.init(denied: name, type: type, app: app, transport: "tcp"))
                        }
                        writeToClient(reply, pending)
                    case .forward:
                        guard let framed = DNSTCPFramer.frame(message), let upstream else { continue }
                        pending.enter()
                        upstream.send(content: Data(framed), completion: .contentProcessed { _ in pending.leave() })
                    }
                }
                pending.notify(queue: queue) { [self] in readFromClient() }
            }
        }
    }

    private func readFromUpstream() {
        upstream?.receive(minimumIncompleteLength: 1, maximumLength: 65_537) { [self] data, _, isComplete, error in
            guard !closed else { return }
            let pending = DispatchGroup()
            if let data, !data.isEmpty {
                for message in fromUpstream.push(data) {
                    switch filter.decide(response: message) {
                    case .pass:
                        if filter.reportsAllQueries,
                           let event = BlockEvent(allowed: message, app: app, transport: "tcp") {
                            events.add(event)
                        }
                        writeToClient(message, pending)
                    case .block(let reply, let name, let reason):
                        Log.blockedResponse(name: name, reason: reason, app: app, transport: "tcp")
                        events.add(.init(answer: name, reason: reason, app: app, transport: "tcp"))
                        writeToClient(reply, pending)
                    case .monitor(let name, let type, let reason):
                        Log.wouldBlock(name: name, reason: reason, app: app, transport: "tcp")
                        events.add(.init(wouldBlock: name, type: type, reason: reason, app: app, transport: "tcp"))
                        writeToClient(message, pending)
                    case .deny(let reply, let name, let type):
                        if filter.reportsDenials {
                            Log.denied(name: name, type: type, monitoring: false, app: app, transport: "tcp")
                            events.add(.init(denied: name, type: type, app: app, transport: "tcp"))
                        }
                        writeToClient(reply, pending)
                    case .monitorDeny(let name, let type):
                        Log.denied(name: name, type: type, monitoring: true, app: app, transport: "tcp")
                        events.add(.init(denied: name, type: type, monitoring: true, app: app, transport: "tcp"))
                        writeToClient(message, pending)
                    }
                }
            }
            // Close only after the answers above reach the client: the
            // upstream often sends its last answer and its FIN together.
            if isComplete || error != nil {
                pending.notify(queue: queue) { [self] in close() }
                return
            }
            pending.notify(queue: queue) { [self] in readFromUpstream() }
        }
    }

    private func writeToClient(_ message: [UInt8], _ pending: DispatchGroup) {
        guard let framed = DNSTCPFramer.frame(message) else { return }
        pending.enter()
        flow.write(Data(framed)) { error in
            if let error { Log.flow.error("tcp write failed: \(error.localizedDescription, privacy: .public)") }
            pending.leave()
        }
    }

    private func close() {
        guard !closed else { return }
        closed = true
        upstream?.cancel()
        upstream = nil
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
    }
}
