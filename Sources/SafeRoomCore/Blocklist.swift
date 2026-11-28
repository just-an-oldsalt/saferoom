/// What the proxy asks for every query: the compiled feed plus the allowlist.
///
/// Immutable and `Sendable`. A reload builds a new one and swaps it in, so a
/// lookup never sees a half-built list.
public struct Blocklist: Sendable {
    public let list: CompiledList
    /// Policy allowlist plus the built-in never-block set. Checked first, and
    /// a match here always wins over the blocklist, whatever is more specific.
    public let allow: NameSet
    /// Rules on a single label (`*.zip`) block a whole top-level domain.
    /// Off unless the policy turns it on, so a bad feed cannot block `*.com`.
    public let allowTopLevelBlocks: Bool
    /// `PermitOnly`: the names that may resolve, from the policy's
    /// `PermitList`. Nil when the mode is off. Checked after the blocklist,
    /// so a permitted name on the threat list is still blocked.
    public let permit: NameSet?
    /// `PermitOnly`: the names from the downloaded permit list. Nil until a
    /// list has loaded. These are exact strings, not hashes: a hash
    /// collision here would permit a name, so unlike the threat list this
    /// set cannot use `DomainSet`.
    public let permitFeed: NameSet?
    /// True when the policy has a `PermitListURL`.
    public let permitFeedExpected: Bool
    /// `PermitFailOpen`: while `permitFeedExpected` and no list has loaded,
    /// the permit check is off.
    public let permitFailOpen: Bool

    public init(
        list: CompiledList, allow: [DomainRule] = [], neverBlock: [String] = NeverBlock.builtIn,
        allowTopLevelBlocks: Bool = false, permit: [DomainRule]? = nil,
        permitFeedExpected: Bool = false, permitFailOpen: Bool = false
    ) {
        self.init(
            list: list, allow: NameSet(allow + neverBlock.map { DomainRule(name: $0, match: .subtree) }),
            allowTopLevelBlocks: allowTopLevelBlocks, permit: permit.map { NameSet($0) }, permitFeed: nil,
            permitFeedExpected: permitFeedExpected, permitFailOpen: permitFailOpen)
    }

    private init(
        list: CompiledList, allow: NameSet, allowTopLevelBlocks: Bool, permit: NameSet?, permitFeed: NameSet?,
        permitFeedExpected: Bool, permitFailOpen: Bool
    ) {
        self.list = list
        self.allow = allow
        self.allowTopLevelBlocks = allowTopLevelBlocks
        self.permit = permit
        self.permitFeed = permitFeed
        self.permitFeedExpected = permitFeedExpected
        self.permitFailOpen = permitFailOpen
    }

    /// The same policy with a new threat list.
    public func replacing(list: CompiledList) -> Blocklist {
        Blocklist(
            list: list, allow: allow, allowTopLevelBlocks: allowTopLevelBlocks, permit: permit,
            permitFeed: permitFeed, permitFeedExpected: permitFeedExpected, permitFailOpen: permitFailOpen)
    }

    /// The same policy with a new downloaded permit list.
    public func replacing(permitFeed: NameSet?) -> Blocklist {
        Blocklist(
            list: list, allow: allow, allowTopLevelBlocks: allowTopLevelBlocks, permit: permit,
            permitFeed: permitFeed, permitFeedExpected: permitFeedExpected, permitFailOpen: permitFailOpen)
    }

    /// True when a name outside the permit sets is denied. False when the
    /// mode is off, and also while a downloaded list is expected but has not
    /// loaded, with `PermitFailOpen`.
    public var permitEnforced: Bool {
        guard permit != nil else { return false }
        return !(permitFeedExpected && permitFeed == nil && permitFailOpen)
    }

    public static let empty = Blocklist(list: .empty)

    public enum Verdict: Sendable, Equatable {
        case pass
        /// An allow rule matched. `rule` is the matching suffix of the query.
        case allowed(rule: String)
        /// A block rule matched. `rule` is the matching suffix of the query.
        case blocked(rule: String)
        /// `PermitOnly`: no allow, block, or permit rule matched.
        case notPermitted
    }

    /// `name` in any case, with or without a trailing dot.
    public func verdict(for name: String) -> Verdict {
        var bytes = Array(name.utf8)
        DomainKey.normalize(&bytes)
        return verdict(normalized: bytes)
    }

    /// `name` already lowercase with no trailing dot (from the DNS codec).
    public func verdict(normalized name: [UInt8]) -> Verdict {
        name.withUnsafeBufferPointer { buffer in
            func suffix(_ length: Int) -> String {
                String(decoding: buffer[(buffer.count - length)...], as: UTF8.self)
            }
            if let length = allow.matchedSuffixLength(buffer) { return .allowed(rule: suffix(length)) }
            if let length = list.domains.matchedSuffixLength(buffer, skipTopLevel: !allowTopLevelBlocks) {
                return .blocked(rule: suffix(length))
            }
            if permitEnforced, let permit {
                if permit.matchedSuffixLength(buffer) != nil { return .pass }
                if let permitFeed, permitFeed.matchedSuffixLength(buffer) != nil { return .pass }
                return .notPermitted
            }
            return .pass
        }
    }

    public func isBlocked(_ address: IPAddress) -> Bool {
        switch address {
        case .v4(let a): list.v4.contains(a)
        case .v6(let a): list.v6.contains(a)
        }
    }
}

/// Domains SafeRoom never blocks, whatever the list says. A bad feed that
/// lists one of these would cut Macs off from the services that are needed to
/// push a fixed list: Apple for system services, the MDM, the identity
/// provider. Policy adds its own hosts (the MDM server, the list URL host).
public enum NeverBlock {
    public static let builtIn: [String] = [
        "apple.com", "icloud.com", "mzstatic.com", "apple-cloudkit.com", "cdn-apple.com",
        "jamf.com", "jamfcloud.com",
        "okta.com", "oktacdn.com", "okta-emea.com", "oktapreview.com",
    ]
}
