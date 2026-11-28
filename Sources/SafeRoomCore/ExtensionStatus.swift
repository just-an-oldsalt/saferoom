import Foundation
import Synchronization

/// What the extension reports over XPC, to the app window and to `--status`.
/// JSON, so a Jamf extension attribute or a script can read it too.
public struct ExtensionStatus: Codable, Sendable, Equatable {
    public var version: String
    public var startedAt: Date
    public var policy: PolicySummary
    public var list: ListSummary?
    public var lastAttempt: Attempt?
    /// Time of the last download or file read that ended with a current list
    /// (accepted or unchanged). Health is measured from here.
    public var lastSuccessAt: Date?
    public var nextRefreshAt: Date?
    public var consecutiveFailures: Int
    public var counters: CounterValues
    /// Nil when the policy has no event URL. Event failures do not change
    /// `health()`, which is about the list.
    public var events: EventSummary?
    /// The permit list from a URL or a file. Nil when the policy has neither.
    public var permitFeed: FeedStatus?

    public init(
        version: String, startedAt: Date, policy: PolicySummary, list: ListSummary?,
        lastAttempt: Attempt?, lastSuccessAt: Date?, nextRefreshAt: Date?,
        consecutiveFailures: Int, counters: CounterValues, events: EventSummary? = nil,
        permitFeed: FeedStatus? = nil
    ) {
        self.permitFeed = permitFeed
        self.version = version
        self.startedAt = startedAt
        self.policy = policy
        self.list = list
        self.lastAttempt = lastAttempt
        self.lastSuccessAt = lastSuccessAt
        self.nextRefreshAt = nextRefreshAt
        self.consecutiveFailures = consecutiveFailures
        self.counters = counters
        self.events = events
    }

    public struct PolicySummary: Codable, Sendable, Equatable {
        /// With the query string and any user info removed, which can hold
        /// secrets.
        public var listURL: String?
        public var listPath: String
        public var sha256Check: Bool
        public var auth: String
        public var refreshSeconds: Int
        public var maxChangePercent: Int
        public var allowListCount: Int
        public var neverBlockHostCount: Int
        /// Optional, so a status from an older extension still decodes.
        public var eventURL: String?
        public var eventAuth: String?
        /// The number of usable `EventServerPins`. Nil when the key is absent.
        public var eventServerPins: Int?
        /// "app" when the SafeRoom app wrote the policy, nil for MDM.
        public var configuredBy: String?
        /// True in monitor mode: nothing is blocked. Nil otherwise.
        public var monitorOnly: Bool?
        /// True when every answered lookup goes to the event URL. Nil otherwise.
        public var eventAllQueries: Bool?
        /// The number of `PermitList` entries when `PermitOnly` is on. Nil
        /// otherwise.
        public var permitListCount: Int?
        /// The permit list URL, redacted like `listURL`. Nil when not set.
        public var permitListURL: String?
        /// The permit list file. Nil when not set.
        public var permitListPath: String?
        /// True with `PermitFailOpen`. Nil otherwise.
        public var permitFailOpen: Bool?
        /// False with `PermitDenyEvents` off. Nil otherwise.
        public var permitDenyEvents: Bool?

        /// True when a permit list comes from a URL or a file.
        public var hasPermitFeed: Bool { permitListURL != nil || permitListPath != nil }
    }

    /// The state of one downloaded list besides the threat list.
    public struct FeedStatus: Codable, Sendable, Equatable {
        public var list: ListSummary?
        public var lastAttempt: Attempt?
        public var lastSuccessAt: Date?
        public var nextRefreshAt: Date?
        public var consecutiveFailures: Int

        public init(
            list: ListSummary?, lastAttempt: Attempt?, lastSuccessAt: Date?, nextRefreshAt: Date?,
            consecutiveFailures: Int
        ) {
            self.list = list
            self.lastAttempt = lastAttempt
            self.lastSuccessAt = lastSuccessAt
            self.nextRefreshAt = nextRefreshAt
            self.consecutiveFailures = consecutiveFailures
        }
    }

    public struct ListSummary: Codable, Sendable, Equatable {
        public var source: String
        public var loadedAt: Date
        public var domainRules: Int
        public var v4Ranges: Int
        public var v6Ranges: Int
        public var invalidLines: Int
        public var memoryBytes: Int
        /// First 16 hex characters of the source's SHA-256.
        public var sha256Prefix: String
    }

    public struct Attempt: Codable, Sendable, Equatable {
        public enum Result: String, Codable, Sendable {
            case accepted, unchanged, rejected, failed
        }

        public var at: Date
        public var source: String
        public var result: Result
        public var detail: String?

        public init(at: Date, source: String, result: Result, detail: String? = nil) {
            self.at = at
            self.source = source
            self.result = result
            self.detail = detail
        }
    }

    public struct CounterValues: Codable, Sendable, Equatable {
        public var queries = 0
        public var blockedQueries = 0
        public var blockedAnswers = 0
        public var learnedBlocks = 0
        /// Lookups that monitor mode let through but would have blocked.
        /// Optional, so a status from an older extension still decodes.
        public var wouldBlock: Int?
        /// `PermitOnly`: lookups of names not on the permit list, denied or,
        /// in monitor mode, let through.
        public var notPermitted: Int?

        public init() {}
    }
}

extension ExtensionStatus.PolicySummary {
    public init(_ policy: ProviderPolicy) {
        self.init(
            listURL: policy.listURL.map(Self.redacted),
            listPath: policy.listPath,
            sha256Check: policy.listSHA256URL != nil,
            auth: policy.auth.description,
            refreshSeconds: Int(policy.refreshInterval.components.seconds),
            maxChangePercent: policy.maxChangePercent,
            allowListCount: policy.allowList.count,
            neverBlockHostCount: policy.neverBlockHosts.count,
            eventURL: policy.eventURL.map(Self.redacted),
            eventAuth: policy.eventURL != nil ? policy.eventAuth.description : nil,
            eventServerPins: policy.eventURL != nil ? policy.eventServerPins?.count : nil,
            configuredBy: policy.configuredByApp ? ProviderPolicy.configuredByApp : nil,
            monitorOnly: policy.monitorOnly ? true : nil,
            eventAllQueries: policy.eventURL != nil && policy.eventAllQueries ? true : nil,
            permitListCount: policy.permitOnly ? policy.permitList.count : nil,
            permitListURL: policy.permitListURL.map(Self.redacted),
            permitListPath: policy.permitListPath,
            permitFailOpen: policy.permitFailOpen && policy.permitFeedPolicy != nil ? true : nil,
            permitDenyEvents: policy.permitOnly && !policy.permitDenyEvents ? false : nil)
    }

    public static func redacted(_ url: URL) -> String {
        guard var parts = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return "?" }
        parts.query = nil
        parts.fragment = nil
        parts.user = nil
        parts.password = nil
        return parts.string ?? "?"
    }
}

extension ExtensionStatus {
    /// A source for display: URLs lose their query string and user info,
    /// which can hold secrets. Paths are returned as they are.
    public static func redact(_ source: String) -> String {
        guard source.contains("://"), let url = URL(string: source) else { return source }
        return PolicySummary.redacted(url)
    }
}

extension ExtensionStatus.ListSummary {
    public init(_ list: CompiledList, source: String, loadedAt: Date) {
        self.init(
            source: ExtensionStatus.redact(source), loadedAt: loadedAt,
            domainRules: list.stats.domainRules, v4Ranges: list.stats.v4Ranges, v6Ranges: list.stats.v6Ranges,
            invalidLines: list.stats.invalidCount, memoryBytes: list.byteSize,
            sha256Prefix: list.sourceSHA256.prefix(8).map { String(format: "%02x", $0) }.joined())
    }
}

// MARK: - Health

extension ExtensionStatus {
    public enum Health: String, Sendable {
        /// A list is loaded and the last check succeeded recently.
        case ok = "OK"
        /// The last attempts failed, but the list is not stale yet.
        case degraded = "DEGRADED"
        /// No successful check for three refresh intervals.
        case stale = "STALE"
        /// No list is loaded. Every query passes (fail-open).
        case noList = "NO LIST"

        fileprivate var severity: Int {
            switch self {
            case .ok: 0
            case .noList: 1
            case .degraded: 2
            case .stale: 3
            }
        }
    }

    public func health(now: Date = Date()) -> Health {
        let threat = threatHealth(now: now)
        guard policy.hasPermitFeed else { return threat }
        // The worse of the two lists decides, so a Mac whose permit list
        // never arrived does not report OK.
        let permit = permitHealth(now: now)
        return threat.severity >= permit.severity ? threat : permit
    }

    private func threatHealth(now: Date) -> Health {
        guard let list, list.domainRules + list.v4Ranges + list.v6Ranges > 0 else { return .noList }
        let staleAfter = TimeInterval(policy.refreshSeconds * 3)
        // Right after a start, the cached list is in use and the first check
        // is still running. Count the start as the reference until then.
        let reference = lastSuccessAt ?? startedAt
        if now.timeIntervalSince(reference) > staleAfter { return .stale }
        return consecutiveFailures > 0 ? .degraded : .ok
    }

    private func permitHealth(now: Date) -> Health {
        // Not loaded is DEGRADED, not NO LIST: that word means that every
        // query passes, and with the default `PermitFailOpen` off the
        // opposite is true.
        guard let feed = permitFeed, feed.list != nil else { return .degraded }
        let staleAfter = TimeInterval(policy.refreshSeconds * 3)
        if now.timeIntervalSince(feed.lastSuccessAt ?? startedAt) > staleAfter { return .stale }
        return feed.consecutiveFailures > 0 ? .degraded : .ok
    }

    /// One line for a Jamf extension attribute or a monitoring check.
    public func healthLine(now: Date = Date()) -> String {
        let health = health(now: now)
        var parts: [String] = []
        if let list { parts.append("\(list.domainRules) domains, \(list.v4Ranges + list.v6Ranges) ranges") }
        if let permit = policy.permitListCount {
            if policy.hasPermitFeed {
                if let feed = permitFeed?.list {
                    parts.append("permit only (\(permit + feed.domainRules) names)")
                } else {
                    let mode = policy.permitFailOpen == true ? "nothing denied until it loads" : "denying until it loads"
                    parts.append("permit only (permit list not loaded, \(mode))")
                }
            } else {
                parts.append("permit only (\(permit) names)")
            }
        }
        if policy.permitDenyEvents == false { parts.append("denials not reported") }
        if let lastSuccessAt { parts.append("list checked \(Self.stamp(lastSuccessAt))") }
        if consecutiveFailures > 0, let lastAttempt {
            parts.append("\(consecutiveFailures) failed: \(lastAttempt.detail ?? lastAttempt.result.rawValue)")
        }
        if let feed = permitFeed, feed.consecutiveFailures > 0, let attempt = feed.lastAttempt {
            parts.append("permit list \(feed.consecutiveFailures) failed: \(attempt.detail ?? attempt.result.rawValue)")
        }
        parts.append("version \(version)")
        // A Mac that blocks nothing must not land in the OK smart group. A
        // list problem keeps its own word: it is the one to fix first.
        let state = policy.monitorOnly == true && health == .ok ? "MONITOR" : health.rawValue
        if policy.monitorOnly == true, health != .ok { parts.insert("MONITOR ONLY", at: 0) }
        return "\(state): \(parts.joined(separator: ", "))"
    }

    static func stamp(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f.string(from: date)
    }

    public static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return e
    }()

    public static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()
}

/// Per-process counts, updated from every flow without a lock.
public final class FilterCounters: Sendable {
    let queries = Atomic<Int>(0)
    let blockedQueries = Atomic<Int>(0)
    let blockedAnswers = Atomic<Int>(0)
    let learnedBlocks = Atomic<Int>(0)
    let wouldBlock = Atomic<Int>(0)
    let notPermitted = Atomic<Int>(0)

    public init() {}

    public var values: ExtensionStatus.CounterValues {
        var v = ExtensionStatus.CounterValues()
        v.queries = queries.load(ordering: .relaxed)
        v.blockedQueries = blockedQueries.load(ordering: .relaxed)
        v.blockedAnswers = blockedAnswers.load(ordering: .relaxed)
        v.learnedBlocks = learnedBlocks.load(ordering: .relaxed)
        let would = wouldBlock.load(ordering: .relaxed)
        v.wouldBlock = would > 0 ? would : nil
        let denied = notPermitted.load(ordering: .relaxed)
        v.notPermitted = denied > 0 ? denied : nil
        return v
    }
}
