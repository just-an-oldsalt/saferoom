import Foundation
import Testing
@testable import SafeRoomCore

private let body = Array("# contractor permit list\nwork.com\n=exact.org\n*.cdn.example\n*.com\n198.51.100.0/24\n".utf8)

private func policy(_ extra: [String: Any] = [:]) -> ProviderPolicy {
    var config: [String: Any] = [
        "PermitOnly": true, "PermitListURL": "https://permit.example.com/permit.txt",
    ]
    config.merge(extra) { _, new in new }
    return ProviderPolicy(config)
}

private func feed(_ text: [UInt8] = body) -> NameSet { PermitFeed.names(from: text).set }

// MARK: - Policy

@Test func permitListURLNeedsNoInlineList() {
    let p = policy()
    #expect(p.permitOnly)
    #expect(p.permitList.isEmpty)
    #expect(p.permitListURL?.absoluteString == "https://permit.example.com/permit.txt")
    #expect(p.ignored.isEmpty)
    #expect(p.permitFeedPolicy?.listURL == p.permitListURL)
}

@Test func permitOnlyWithNothingIsStillIgnored() {
    let p = ProviderPolicy(["PermitOnly": true])
    #expect(!p.permitOnly)
    #expect(p.ignored.count == 1)
}

@Test func permitListURLNeedsPermitOnly() {
    let p = ProviderPolicy(["PermitListURL": "https://permit.example.com/permit.txt", "PermitListSHA256URL": "https://permit.example.com/p.sha256"])
    #expect(p.permitListURL == nil)
    #expect(p.permitListSHA256URL == nil)
    #expect(p.permitFeedPolicy == nil)
    #expect(p.ignored.contains { $0.hasPrefix("PermitListURL") })
}

@Test func permitListURLMustBeHTTPS() {
    let p = policy(["PermitListURL": "http://permit.example.com/permit.txt", "PermitList": ["work.com"]])
    #expect(p.permitListURL == nil)
    #expect(p.permitOnly)
    #expect(p.ignored.contains { $0.hasPrefix("PermitListURL") })
}

@Test func permitFeedPolicyCarriesItsOwnToken() {
    let p = policy([
        "Auth": ["Type": "bearer", "Token": "threat-token"],
        "PermitListAuth": ["Type": "bearer", "Token": "permit-token"],
        "PermitListSHA256URL": "https://permit.example.com/permit.txt.sha256",
        "RefreshSeconds": 600, "MaxChangePercent": 50,
    ])
    let feed = p.permitFeedPolicy
    #expect(feed?.auth == .bearer(token: "permit-token"))
    #expect(p.auth == .bearer(token: "threat-token"))
    #expect(feed?.listSHA256URL != nil)
    #expect(feed?.refreshInterval == .seconds(600))
    #expect(feed?.maxChangePercent == 50)
}

@Test func permitSwitchesDefaultAndParse() {
    let d = policy()
    #expect(!d.permitFailOpen && d.permitDenyEvents)
    let p = policy(["PermitFailOpen": true, "PermitDenyEvents": false])
    #expect(p.permitFailOpen && !p.permitDenyEvents)
    let bad = policy(["PermitFailOpen": "yes", "PermitDenyEvents": "no"])
    #expect(!bad.permitFailOpen && bad.permitDenyEvents)
    #expect(bad.ignored.count == 2)
}

@Test func permitListHostsAreAlwaysAllowed() {
    let p = policy(["PermitListSHA256URL": "https://hash.example.net/p.sha256"])
    let b = p.blocklist(CompiledList(source: Array("example.com\nexample.net".utf8)))
    #expect(b.verdict(for: "permit.example.com") == .allowed(rule: "permit.example.com"))
    #expect(b.verdict(for: "hash.example.net") == .allowed(rule: "hash.example.net"))
    #expect(b.verdict(for: "www.example.com") == .blocked(rule: "example.com"))
}

// MARK: - Local file

private let permitPath = ProviderPolicy.listFolder + "permit.txt"

@Test func localPermitListNeedsNoURLOrInlineList() {
    let p = ProviderPolicy(["PermitOnly": true, "PermitListPath": permitPath])
    #expect(p.permitOnly && p.ignored.isEmpty)
    #expect(p.permitFeedPolicy?.listURL == nil)
    #expect(p.permitFeedPolicy?.listPath == permitPath)
    // Closed until the file loads, like a URL.
    #expect(p.blocklist(.empty).verdict(for: "www.work.com") == .notPermitted)
    let summary = ExtensionStatus.PolicySummary(p)
    #expect(summary.hasPermitFeed && summary.permitListPath == permitPath)
}

@Test(arguments: ["/tmp/permit.txt", "/Library/Application Support/SafeRoom/../permit.txt", "permit.txt"])
func permitListPathOutsideFolderIgnored(_ path: String) {
    let p = ProviderPolicy(["PermitOnly": true, "PermitListPath": path, "PermitList": ["work.com"]])
    #expect(p.permitListPath == nil)
    #expect(p.permitFeedPolicy == nil)
    #expect(p.ignored.contains { $0.hasPrefix("PermitListPath") })
}

@Test func permitListPathNeedsPermitOnly() {
    let p = ProviderPolicy(["PermitListPath": permitPath])
    #expect(p.permitListPath == nil)
    #expect(p.ignored.contains { $0.hasPrefix("PermitListPath") })
}

@Test func urlAloneReadsNoFile() {
    // Never the threat list's default file.
    #expect(policy().permitFeedPolicy?.listPath == "")
    let both = policy(["PermitListPath": permitPath])
    #expect(both.permitFeedPolicy?.listPath == permitPath)
    #expect(both.permitFeedPolicy?.listURL != nil)
}

// MARK: - Names

@Test func feedNamesFollowTheListFormat() {
    let names = PermitFeed.names(from: body)
    #expect(names.set.count == 3)
    #expect(names.ignoredTopLevel == 1)
    func matches(_ name: String) -> Bool {
        Array(name.utf8).withUnsafeBufferPointer { names.set.matchedSuffixLength($0) != nil }
    }
    #expect(matches("work.com") && matches("www.work.com"))
    #expect(matches("exact.org") && !matches("www.exact.org"))
    #expect(matches("a.cdn.example") && !matches("cdn.example"))
    // A single-label rule must not permit a whole top-level domain.
    #expect(!matches("other.com"))
}

// MARK: - Verdicts

@Test func closedUntilTheListLoads() {
    let b = policy().blocklist(CompiledList(source: Array("evil.com".utf8)))
    #expect(b.permitEnforced)
    #expect(b.verdict(for: "www.work.com") == .notPermitted)
    // The never-block set and the list host still resolve.
    #expect(b.verdict(for: "swscan.apple.com") == .allowed(rule: "apple.com"))
    #expect(b.verdict(for: "permit.example.com") == .allowed(rule: "permit.example.com"))
    // The threat list still applies.
    #expect(b.verdict(for: "evil.com") == .blocked(rule: "evil.com"))
}

@Test func failOpenUntilTheListLoads() {
    let b = policy(["PermitFailOpen": true]).blocklist(CompiledList(source: Array("evil.com".utf8)))
    #expect(!b.permitEnforced)
    #expect(b.verdict(for: "www.work.com") == .pass)
    #expect(b.verdict(for: "evil.com") == .blocked(rule: "evil.com"))
    let loaded = b.replacing(permitFeed: feed())
    #expect(loaded.permitEnforced)
    #expect(loaded.verdict(for: "www.work.com") == .pass)
    #expect(loaded.verdict(for: "www.other.com") == .notPermitted)
}

@Test func loadedListPermitsItsNamesAndInlineNames() {
    let p = policy(["PermitList": ["inline.net"]])
    let b = p.blocklist(.empty).replacing(permitFeed: feed())
    #expect(b.verdict(for: "www.work.com") == .pass)
    #expect(b.verdict(for: "inline.net") == .pass)
    #expect(b.verdict(for: "exact.org") == .pass)
    #expect(b.verdict(for: "www.exact.org") == .notPermitted)
    #expect(b.verdict(for: "other.com") == .notPermitted)
}

@Test func threatListOutranksTheDownloadedPermitList() {
    let b = policy().blocklist(CompiledList(source: Array("work.com".utf8))).replacing(permitFeed: feed())
    #expect(b.verdict(for: "www.work.com") == .blocked(rule: "work.com"))
}

@Test func storeUpdatesOnePartAtATime() {
    let store = BlocklistStore()
    let p = policy()
    store.replace(p.blocklist(.empty))
    store.update { $0.replacing(permitFeed: feed()) }
    store.update { $0.replacing(list: CompiledList(source: Array("evil.com".utf8))) }
    let b = store.current
    #expect(b.verdict(for: "evil.com") == .blocked(rule: "evil.com"))
    #expect(b.verdict(for: "www.work.com") == .pass)
    // A newer threat list kept the permit list, and the policy flags.
    #expect(b.permitFeedExpected && !b.permitFailOpen)
}

// MARK: - Download checks

private func evaluate(_ text: [UInt8], current: CompiledList? = nil) -> ListUpdate.Outcome {
    ListUpdate.evaluate(
        status: 200, body: Data(text), expectedSHA256: nil, current: current,
        policy: ProviderPolicy(), permitFeed: true)
}

@Test func emptyPermitListIsRejectedEvenOnTheFirstLoad() {
    #expect(evaluate(Array("# nothing here\n".utf8)) == .reject(.noDomains))
    #expect(evaluate([]) == .reject(.noDomains))
    // Address ranges are not names.
    #expect(evaluate(Array("198.51.100.0/24\n".utf8)) == .reject(.noDomains))
}

@Test func goodPermitListIsAccepted() {
    guard case .accept(let list, _) = evaluate(body) else { Issue.record("not accepted"); return }
    #expect(list.stats.domainRules == 4)
}

@Test func hugePermitListIsRejected() {
    let big = (0...PermitFeed.maxEntries).map { "d\($0).example" }.joined(separator: "\n")
    guard case .reject(.tooManyEntries(let count, let limit)) = evaluate(Array(big.utf8)) else {
        Issue.record("not rejected"); return
    }
    #expect(count == PermitFeed.maxEntries + 1 && limit == PermitFeed.maxEntries)
}

@Test func threatListMayStillBeEmpty() {
    let outcome = ListUpdate.evaluate(
        status: 200, body: Data("# empty\n".utf8), expectedSHA256: nil, current: nil, policy: ProviderPolicy())
    guard case .accept = outcome else { Issue.record("threat list rejected"); return }
}

// MARK: - Denial reporting

private func query(_ name: String) -> [UInt8] {
    var packet: [UInt8] = [0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in name.split(separator: ".") { packet += [UInt8(label.utf8.count)] + Array(label.utf8) }
    return packet + [0, 0, 1, 0, 1]
}

@Test func denialsAreReportedUnlessSwitchedOff() {
    let store = BlocklistStore()
    store.replace(policy().blocklist(.empty).replacing(permitFeed: feed()))
    let filter = DNSFilter(store: store)
    #expect(filter.reportsDenials)
    filter.configure(monitorOnly: false, reportAllQueries: false, reportDenials: false)
    #expect(!filter.reportsDenials)
    // The answer is the same, and the counter still counts it.
    guard case .deny = filter.decide(query: query("other.com")) else { Issue.record("not denied"); return }
    #expect(filter.decide(query: query("www.work.com")) == .forward)
    #expect(filter.counters.values.notPermitted == 1)
}

// MARK: - Status

private func permitStatus(
    loaded: Bool, failures: Int = 0, lastSuccess: TimeInterval? = 0, failOpen: Bool = false
) -> ExtensionStatus {
    let p = policy(["PermitFailOpen": failOpen])
    let start = Date(timeIntervalSince1970: 1_800_000_000)
    let summary = ExtensionStatus.ListSummary(
        CompiledList(source: Array("work.com".utf8)), source: "test", loadedAt: start)
    let threat = ExtensionStatus.ListSummary(
        CompiledList(source: Array("evil.com".utf8)), source: "test", loadedAt: start)
    return ExtensionStatus(
        version: "1", startedAt: start, policy: .init(p), list: threat, lastAttempt: nil,
        lastSuccessAt: start, nextRefreshAt: nil, consecutiveFailures: 0, counters: .init(),
        permitFeed: .init(
            list: loaded ? summary : nil,
            lastAttempt: failures > 0 ? .init(at: start, source: "x", result: .failed, detail: "HTTP status 503") : nil,
            lastSuccessAt: lastSuccess.map { start.addingTimeInterval($0) }, nextRefreshAt: nil,
            consecutiveFailures: failures))
}

@Test func missingPermitListIsNotHealthy() {
    let now = Date(timeIntervalSince1970: 1_800_000_060)
    #expect(permitStatus(loaded: false, lastSuccess: nil).health(now: now) == .degraded)
    let line = permitStatus(loaded: false, lastSuccess: nil).healthLine(now: now)
    #expect(line.contains("permit list not loaded, denying until it loads"))
    #expect(permitStatus(loaded: false, lastSuccess: nil, failOpen: true).healthLine(now: now)
        .contains("nothing denied until it loads"))
}

@Test func permitListHealthFollowsTheList() {
    let now = Date(timeIntervalSince1970: 1_800_000_060)
    #expect(permitStatus(loaded: true).health(now: now) == .ok)
    #expect(permitStatus(loaded: true, failures: 2).health(now: now) == .degraded)
    #expect(permitStatus(loaded: true).health(now: now.addingTimeInterval(3 * 3600 + 1)) == .stale)
    #expect(permitStatus(loaded: true, failures: 1).healthLine(now: now).contains("permit list 1 failed: HTTP status 503"))
    #expect(permitStatus(loaded: true).healthLine(now: now).contains("permit only (1 names)"))
}

@Test func permitStatusRoundTrips() throws {
    let s = permitStatus(loaded: true)
    let data = try ExtensionStatus.encoder.encode(s)
    #expect(try ExtensionStatus.decoder.decode(ExtensionStatus.self, from: data) == s)
}
