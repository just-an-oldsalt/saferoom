import CryptoKit
import Foundation

/// Decides what to do with a download. Pure, so every rejection path has a
/// test. The fetcher only does the network part.
///
/// Every failure keeps the current list. A bad download can cost freshness,
/// never protection, and it can never install a list that cuts Macs off.
public enum ListUpdate {
    public enum Outcome: Sendable, Equatable {
        /// 304, or a body identical to the current list. Nothing to do.
        case unchanged
        case accept(CompiledList, invalid: [InvalidLine])
        case reject(Rejection)
    }

    public enum Rejection: Sendable, Equatable, CustomStringConvertible {
        case httpStatus(Int)
        case tooLarge(bytes: Int, limit: Int)
        case hashMismatch(expected: String, actual: String)
        case badHashFile
        /// A list with no valid entries, replacing one that had entries.
        case empty
        case changeTooLarge(previous: Int, new: Int, limitPercent: Int)
        /// A permit list with no domain entry. Installing it would deny
        /// every name, so a feed that failed and served an empty page must
        /// not do that.
        case noDomains
        /// A permit list over `PermitFeed.maxEntries`. Its names are kept as
        /// strings, so the size is bounded.
        case tooManyEntries(count: Int, limit: Int)

        public var description: String {
            switch self {
            case .httpStatus(let code): "HTTP status \(code)"
            case .tooLarge(let bytes, let limit): "list is \(bytes) bytes, over the \(limit)-byte limit"
            case .hashMismatch(let expected, let actual): "SHA-256 is \(actual), expected \(expected)"
            case .badHashFile: "the SHA-256 file does not start with 64 hex characters"
            case .empty: "the new list has no valid entries"
            case .changeTooLarge(let previous, let new, let limit):
                "entry count would change from \(previous) to \(new), more than \(limit)%"
            case .noDomains: "the permit list has no domain entries"
            case .tooManyEntries(let count, let limit): "the permit list has \(count) names, over the limit of \(limit)"
            }
        }
    }

    /// - Parameters:
    ///   - status: HTTP status, or 200 for a local file.
    ///   - expectedSHA256: the hash file's content, when the policy has one.
    ///   - current: the list in use now, or nil when none has loaded.
    ///   - sameSource: false when `current` came from another source, for
    ///     example the old ListURL. The `MaxChangePercent` check compares a
    ///     feed with itself only; across a source change it would reject the
    ///     new feed forever.
    public static func evaluate(
        status: Int, body: Data, expectedSHA256: String?,
        current: CompiledList?, policy: ProviderPolicy, sameSource: Bool = true, permitFeed: Bool = false
    ) -> Outcome {
        // Conditional headers are sent only with a list loaded and no new
        // hash, so a 304 otherwise is wrong. Treating it as success would
        // skip the local-file fallback, or keep the old list as current.
        if status == 304 { return current == nil || expectedSHA256 != nil ? .reject(.httpStatus(304)) : .unchanged }
        guard status == 200 else { return .reject(.httpStatus(status)) }
        guard body.count <= policy.maxListBytes else {
            return .reject(.tooLarge(bytes: body.count, limit: policy.maxListBytes))
        }

        let sha = Array(SHA256.hash(data: body))
        if let expectedSHA256 {
            guard let expected = parseHash(expectedSHA256) else { return .reject(.badHashFile) }
            guard expected == sha else {
                return .reject(.hashMismatch(expected: hex(expected), actual: hex(sha)))
            }
        }
        if let current, current.sourceSHA256 == sha { return .unchanged }

        let (list, invalid) = CompiledList.compile(body)
        if permitFeed {
            if list.stats.domainRules == 0 { return .reject(.noDomains) }
            if list.stats.domainRules > PermitFeed.maxEntries {
                return .reject(.tooManyEntries(count: list.stats.domainRules, limit: PermitFeed.maxEntries))
            }
        }
        let limit = sameSource ? policy.maxChangePercent : 0
        if let rejection = sanityCheck(new: list, current: current, maxChangePercent: limit) {
            return .reject(rejection)
        }
        return .accept(list, invalid: invalid)
    }

    public enum HashCheck: Sendable, Equatable {
        /// The hash file names the list in use. No download is needed.
        case upToDate
        /// No list is loaded, or the hash file names another list.
        case download
        case badHashFile
    }

    /// Decides from the small hash file alone whether the list must be
    /// downloaded. A wrong hash file can only cause a missed update or a
    /// rejected download, never an installed list: `evaluate` still checks
    /// the downloaded bytes against the hash.
    public static func checkHash(_ hashFile: String, current: CompiledList?) -> HashCheck {
        guard let expected = parseHash(hashFile) else { return .badHashFile }
        guard let current, current.sourceSHA256 == expected else { return .download }
        return .upToDate
    }

    /// Lists under this size skip the percentage check: going from 10 entries
    /// to 20 is a 100% change and is normal for a small list.
    public static let percentCheckMinimum = 100

    static func sanityCheck(new: CompiledList, current: CompiledList?, maxChangePercent: Int) -> Rejection? {
        let newCount = new.entryCount
        let oldCount = current?.entryCount ?? 0
        if newCount == 0, oldCount > 0 { return .empty }
        guard maxChangePercent > 0, oldCount >= percentCheckMinimum else { return nil }
        let change = abs(newCount - oldCount) * 100
        guard change <= oldCount * maxChangePercent else {
            return .changeTooLarge(previous: oldCount, new: newCount, limitPercent: maxChangePercent)
        }
        return nil
    }

    /// The first 64 hex characters, so both a bare hash and the
    /// `<hash>  <filename>` output of `shasum -a 256` work.
    static func parseHash(_ text: String) -> [UInt8]? {
        let hexText = text.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64)
        guard hexText.count == 64 else { return nil }
        var out: [UInt8] = []
        var index = hexText.startIndex
        while index < hexText.endIndex {
            let next = hexText.index(index, offsetBy: 2)
            guard let byte = UInt8(hexText[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        return out
    }

    static func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}

extension CompiledList {
    /// Domain rules plus address ranges, the number the sanity check compares.
    public var entryCount: Int { stats.domainRules + stats.v4Ranges + stats.v6Ranges }
}

/// What the fetcher remembers between runs, so an unchanged list costs a 304.
///
/// The dates survive restarts, so health reports the list's real age: a Mac
/// that boots after a week offline shows a week-old check, not a fresh one.
/// Every field is optional, so an older file still decodes.
public struct FetchState: Codable, Sendable, Equatable {
    public var url: String?
    public var etag: String?
    public var lastModified: String?
    /// The last check that ended with a current list (accepted or unchanged).
    public var lastSuccessAt: Date?
    /// When the list now in the cache was installed.
    public var listInstalledAt: Date?
    /// Hex SHA-256 of the list that `url` served and that the validators
    /// belong to. The list in use can differ: a local-file fallback, or a
    /// cache write that failed. Then the validators must not be sent, or a
    /// 304 would keep that other list as current.
    public var listSHA256: String?

    /// True when `list` is the one `url` last served.
    public func servedByURL(_ list: CompiledList?) -> Bool {
        guard let list, let listSHA256 else { return false }
        return listSHA256 == list.sourceSHA256.map { String(format: "%02x", $0) }.joined()
    }

    public mutating func markServed(_ list: CompiledList) {
        listSHA256 = list.sourceSHA256.map { String(format: "%02x", $0) }.joined()
    }

    public init(url: String? = nil, etag: String? = nil, lastModified: String? = nil) {
        self.url = url
        self.etag = etag
        self.lastModified = lastModified
    }

    /// Points the state at another URL. The validators belong to the old
    /// URL; the dates still describe the list in use.
    public mutating func retarget(_ url: String) {
        guard self.url != url else { return }
        self.url = url
        etag = nil
        lastModified = nil
        listSHA256 = nil
    }
}

/// Wait before retrying after a failure: 1, 2, 4, 8... minutes, never longer
/// than the normal refresh interval.
public func retryDelay(afterFailures failures: Int, refresh: Duration) -> Duration {
    let minutes = 1 << min(max(failures - 1, 0), 10)
    return min(.seconds(60 * minutes), refresh)
}

/// Spreads a delay by up to `fraction` either way. After an outage, every Mac
/// fails at the same moment; without this, they all retry in step too.
/// `unit` is a random number in 0...1, a parameter for the tests.
public func jittered(_ delay: Duration, by fraction: Double = 0.25, unit: Double = .random(in: 0...1)) -> Duration {
    delay * (1 + fraction * (2 * unit - 1))
}


/// The downloaded permit list. It uses the blocklist's line format, but its
/// names are kept as strings (`NameSet`), not as 64-bit hashes. A collision in
/// the threat list can only block a name. In a permit list it would permit one,
/// and a 64-bit non-cryptographic hash is cheap enough to collide on purpose.
public enum PermitFeed {
    /// The most names that SafeRoom accepts. Strings cost about 100 bytes
    /// each in memory.
    public static let maxEntries = 200_000

    public struct Names: Sendable, Equatable {
        public let set: NameSet
        /// Lines that parsed but SafeRoom does not use: a rule on a single
        /// label, such as `com`, would permit a whole top-level domain.
        public let ignoredTopLevel: Int
    }

    public static func names(from body: some Collection<UInt8>) -> Names {
        let parsed = ListParser.parse(body)
        var kept: [DomainRule] = []
        kept.reserveCapacity(parsed.domains.count)
        var ignored = 0
        for rule in parsed.domains {
            if rule.name.contains(".") { kept.append(rule) } else { ignored += 1 }
        }
        return Names(set: NameSet(kept), ignoredTopLevel: ignored)
    }
}
