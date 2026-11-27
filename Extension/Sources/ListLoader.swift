import Foundation
import SafeRoomCore

/// Keeps the store's list current.
///
/// Start-up: the cached compiled list first, which takes under a millisecond,
/// so the proxy blocks from its first query. Then a refresh loop: download
/// (or read the local file), check with `ListUpdate`, install, write the
/// cache, sleep. Failures retry with backoff and keep the current list.
/// With no list at all, every query passes (fail-open), except that
/// `PermitOnly` still denies names that are not permitted.
///
/// One loader serves one list. `.permit` is the downloaded permit list: it
/// has its own URL, token, cache, and validators, and it fills only the
/// store's permit part.
actor ListLoader {
    enum Kind: Sendable {
        case threat, permit

        var cacheName: String { self == .threat ? "blocklist.cache" : "permit-list.txt" }
        var stateName: String { self == .threat ? "fetch-state.json" : "permit-fetch-state.json" }
        var label: String { self == .threat ? "list" : "permit list" }
    }

    let policy: ProviderPolicy
    let kind: Kind
    /// What the downloads read: the policy itself, or for the permit list a
    /// policy that carries the permit list's URL and token.
    private let source: ProviderPolicy
    let store: BlocklistStore
    private let fetcher: ListFetcher
    private var current: CompiledList?
    private var failures = 0
    private var loop: Task<Void, Never>?
    private var refreshing = false
    /// Set by stop(). A refresh still running then must not start a new loop
    /// for a policy that is no longer in force.
    private var stopped = false
    /// Set by start(). A manual refresh before it would race the cache load.
    private var started = false
    /// False after a failed cache write, until the next install.
    private var cacheWritten = true
    private var lastManualRefresh: ContinuousClock.Instant?
    /// Any user can ask for a refresh through the app, so a loop of requests
    /// must not turn into a loop of downloads.
    /// Same as the shortest policy refresh, so a user cannot make the
    /// extension poll faster than an admin may.
    static let manualRefreshInterval: Duration = .seconds(300)
    // Status, reported over XPC.
    private var listSummary: ExtensionStatus.ListSummary?
    private var lastAttempt: ExtensionStatus.Attempt?
    private var nextRefreshAt: Date?
    /// Validators and dates, kept on disk across restarts.
    private var state: FetchState

    /// Nil for `.permit` when the policy has no permit list.
    init?(policy: ProviderPolicy, store: BlocklistStore, kind: Kind = .threat) {
        self.policy = policy
        self.kind = kind
        self.store = store
        if kind == .permit {
            guard let feed = policy.permitFeedPolicy else { return nil }
            source = feed
        } else {
            source = policy
        }
        self.fetcher = ListFetcher(policy: source)
        self.state = ListLoader.loadFetchState(kind)
    }

    /// The caller sets the store's starting policy (`ProviderPolicy.blocklist`)
    /// before it starts a loader: two loaders share the store.
    func start() {
        switch kind {
        case .threat:
            if let cached = Self.loadCache(kind) {
                // The cached list is as old as its install, not as this start.
                install(cached, invalid: [], from: "cache", at: state.listInstalledAt)
            }
        case .permit:
            if let text = Self.loadText(kind) {
                // Compiled again, not cached compiled: the names are strings.
                let (list, invalid) = CompiledList.compile(text)
                if installPermit(list, body: text, invalid: invalid, from: "cache", at: state.listInstalledAt) == false {
                    Log.list.error("ignoring the cached permit list: it has no usable names")
                }
            }
        }
        started = true
        loop = Task { await run() }
    }

    func stop() {
        stopped = true
        loop?.cancel()
    }

    private func run() async {
        while !Task.isCancelled, !stopped {
            let delay = await cycle()
            try? await Task.sleep(for: delay)
        }
    }

    /// One refresh with its bookkeeping. Returns the wait until the next one.
    private func cycle() async -> Duration {
        refreshing = true
        let ok = await refresh()
        refreshing = false
        failures = ok ? 0 : failures + 1
        if ok {
            state.lastSuccessAt = Date()
            Self.saveFetchState(state, kind)
        }
        let delay = ok ? source.refreshInterval : jittered(retryDelay(afterFailures: failures, refresh: source.refreshInterval))
        if !ok { Log.list.notice("\(self.kind.label, privacy: .public): retrying in \(delay.components.seconds)s (failure \(self.failures))") }
        nextRefreshAt = Date().addingTimeInterval(TimeInterval(delay.components.seconds))
        return delay
    }

    /// Refreshes at once and restarts the timer from now. A refresh already
    /// running is not doubled. Returns false at once when the request was
    /// refused (too soon, already running, not started, or stopped).
    @discardableResult
    func refreshNow() async -> Bool {
        let now = ContinuousClock.now
        if let last = lastManualRefresh, now - last < Self.manualRefreshInterval { return false }
        guard started, !refreshing, !stopped else { return false }
        lastManualRefresh = now
        loop?.cancel()
        let delay = await cycle()
        guard !stopped else { return true }
        loop = Task {
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            await run()
        }
        return true
    }

    func status() -> (list: ExtensionStatus.ListSummary?, attempt: ExtensionStatus.Attempt?, lastSuccessAt: Date?, nextRefreshAt: Date?, failures: Int) {
        (listSummary, lastAttempt, state.lastSuccessAt, nextRefreshAt, failures)
    }

    /// True when the current list is the newest one available, even if that
    /// means nothing changed.
    private func refresh() async -> Bool {
        guard let url = source.listURL else { return loadFile() }
        if await fetch(url) { return true }
        // A permit list has no local file to fall back to.
        guard kind == .threat else { return false }
        // The URL failed. With nothing loaded at all, the local file is better
        // than an empty list. With a list loaded, keep it: it is newer.
        if current == nil, FileManager.default.fileExists(atPath: policy.listPath) {
            Log.list.notice("falling back to \(self.policy.listPath, privacy: .public)")
            _ = loadFile()
        }
        return false
    }

    private func fetch(_ url: URL) async -> Bool {
        state.retarget(url.absoluteString)
        do {
            // With a hash file, the small hash file comes first, and the list
            // is downloaded only when the hash names a list not in use.
            var expected: String?
            if let hashURL = source.listSHA256URL {
                let hash = try await fetcher.fetch(hashURL, state: nil)
                guard hash.status == 200 else {
                    Log.list.error("SHA-256 download failed: HTTP status \(hash.status)")
                    record(hashURL.absoluteString, .failed, "SHA-256 file: HTTP status \(hash.status)")
                    return false
                }
                let text = String(decoding: hash.body, as: UTF8.self)
                switch ListUpdate.checkHash(text, current: current) {
                case .upToDate:
                    return apply(.unchanged, source: url.absoluteString, body: nil)
                case .badHashFile:
                    return apply(.reject(.badHashFile), source: hashURL.absoluteString, body: nil)
                case .download:
                    expected = text
                }
            }
            // Conditional headers only when a list is loaded and no hash file
            // said it changed. A 304 with no list in memory would leave the
            // proxy with nothing to install, and a 304 after a new hash would
            // count as a success with the old list.
            // The validators also must belong to the list in use, not to a
            // list this URL served before a fallback to the local file.
            let sameSource = state.servedByURL(current)
            let conditional = current != nil && expected == nil && sameSource
            let response = try await fetcher.fetch(url, state: conditional ? state : nil)
            let accepted = apply(
                ListUpdate.evaluate(
                    status: response.status, body: response.body, expectedSHA256: expected,
                    current: current, policy: source, sameSource: sameSource, permitFeed: kind == .permit),
                source: url.absoluteString, body: response.body)
            if accepted, response.status == 200, !stopped, cacheWritten, let current {
                state.etag = response.etag
                state.lastModified = response.lastModified
                state.markServed(current)
                Self.saveFetchState(state, kind)
            }
            return accepted
        } catch {
            // URLError's full description is a page of nested user-info.
            let text = (error as? URLError).map { "\($0.localizedDescription) (URLError \($0.code.rawValue))" }
                ?? String(describing: error)
            Log.list.error("download failed: \(text, privacy: .public)")
            record(url.absoluteString, .failed, text)
            return false
        }
    }

    private func loadFile() -> Bool {
        let path = policy.listPath
        do {
            // Only root may be able to change the list: a file that a user
            // could write would let that user decide what is blocked.
            let attributes = try FileManager.default.attributesOfItem(atPath: path)
            let owner = (attributes[.ownerAccountID] as? NSNumber)?.intValue ?? -1
            let mode = (attributes[.posixPermissions] as? NSNumber)?.intValue ?? 0o777
            guard owner == 0, mode & 0o022 == 0 else {
                Log.list.error("refusing \(path, privacy: .public): it must be owned by root and not writable by others (owner \(owner), mode \(String(mode, radix: 8), privacy: .public))")
                record(path, .failed, "not owned by root, or writable by others")
                return false
            }
            let body = try Data(contentsOf: URL(fileURLWithPath: path))
            return apply(
                ListUpdate.evaluate(status: 200, body: body, expectedSHA256: nil, current: current, policy: policy),
                source: path, body: body)
        } catch {
            Log.list.error("cannot read \(path, privacy: .public): \(error.localizedDescription, privacy: .public)")
            record(path, .failed, error.localizedDescription)
            return false
        }
    }

    /// True unless the update was rejected.
    private func apply(_ outcome: ListUpdate.Outcome, source rawSource: String, body: Data?) -> Bool {
        // A refresh can finish after stop(), for example a manual one. Its
        // policy is no longer in force, so it must not install or cache.
        guard !stopped else { return false }
        let source = ExtensionStatus.redact(rawSource)
        switch outcome {
        case .unchanged:
            Log.list.info("\(source, privacy: .public) unchanged")
            record(source, .unchanged)
            return true
        case .accept(let list, let invalid):
            switch kind {
            case .threat:
                install(list, invalid: invalid, from: source)
                cacheWritten = Self.writeCache(list)
            case .permit:
                guard let body, installPermit(list, body: body, invalid: invalid, from: source, at: nil) else {
                    record(source, .rejected, ListUpdate.Rejection.noDomains.description)
                    Log.list.error("rejected \(source, privacy: .public): \(ListUpdate.Rejection.noDomains.description, privacy: .public); keeping the current permit list")
                    return false
                }
                cacheWritten = Self.writeText(body, kind)
            }
            // If the cache write fails, the next start loads an older list.
            // Forget which list the validators belong to, so that a 304 then
            // cannot make that older list current.
            if !cacheWritten { state.listSHA256 = nil }
            state.listInstalledAt = Date()
            Self.saveFetchState(state, kind)
            record(source, .accepted)
            return true
        case .reject(let reason):
            record(source, .rejected, reason.description)
            Log.list.error("rejected \(source, privacy: .public): \(reason.description, privacy: .public); keeping the current \(self.kind.label, privacy: .public)")
            return false
        }
    }

    private func record(_ source: String, _ result: ExtensionStatus.Attempt.Result, _ detail: String? = nil) {
        lastAttempt = .init(at: Date(), source: ExtensionStatus.redact(source), result: result, detail: detail)
    }

    private func install(_ list: CompiledList, invalid: [InvalidLine], from source: String, at installedAt: Date? = nil) {
        current = list
        listSummary = .init(list, source: source, loadedAt: installedAt ?? Date())
        store.update { $0.replacing(list: list) }
        let s = list.stats
        Log.list.notice(
            "loaded from \(source, privacy: .public): \(s.domainRules) domains, \(s.v4Ranges) v4 ranges, \(s.v6Ranges) v6 ranges, \(s.invalidCount) invalid lines, \(list.byteSize / 1024) KiB")
        for sample in invalid.prefix(10) {
            Log.list.error("line \(sample.line): \(sample.reason, privacy: .public): \(Log.clean(sample.text), privacy: .public)")
        }
    }

    /// Installs a downloaded permit list. False, with nothing installed, when
    /// the text holds no usable name.
    private func installPermit(
        _ list: CompiledList, body: Data, invalid: [InvalidLine], from source: String, at installedAt: Date?
    ) -> Bool {
        let names = PermitFeed.names(from: body)
        guard names.set.count > 0 else { return false }
        current = list
        listSummary = .init(list, source: source, loadedAt: installedAt ?? Date())
        store.update { $0.replacing(permitFeed: names.set) }
        Log.list.notice(
            "permit list loaded from \(source, privacy: .public): \(names.set.count) names, \(names.ignoredTopLevel) single-label rules ignored, \(list.stats.invalidCount) invalid lines")
        for sample in invalid.prefix(10) {
            Log.list.error("permit list line \(sample.line): \(sample.reason, privacy: .public): \(Log.clean(sample.text), privacy: .public)")
        }
        return true
    }

    // MARK: - Files in the app group container

    private static var container: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: SafeRoom.appGroup)
    }

    private static func loadText(_ kind: Kind) -> Data? {
        guard let url = container?.appendingPathComponent(kind.cacheName) else { return nil }
        return try? Data(contentsOf: url)
    }

    @discardableResult
    private static func writeText(_ body: Data, _ kind: Kind) -> Bool {
        write(body, to: kind.cacheName)
    }

    private static func loadCache(_ kind: Kind) -> CompiledList? {
        guard let url = container?.appendingPathComponent(kind.cacheName),
              let data = try? Data(contentsOf: url)
        else { return nil }
        do {
            return try CompiledList(cache: data)
        } catch {
            Log.list.error("ignoring cache: \(String(describing: error), privacy: .public)")
            return nil
        }
    }

    @discardableResult
    private static func writeCache(_ list: CompiledList) -> Bool {
        write(list.serialized(), to: "blocklist.cache")
    }

    static func loadFetchState(_ kind: Kind) -> FetchState {
        guard let url = container?.appendingPathComponent(kind.stateName),
              let data = try? Data(contentsOf: url),
              let state = try? JSONDecoder().decode(FetchState.self, from: data)
        else { return FetchState() }
        return state
    }

    static func saveFetchState(_ state: FetchState, _ kind: Kind) {
        if let data = try? JSONEncoder().encode(state) { write(data, to: kind.stateName) }
    }

    @discardableResult
    private static func write(_ data: Data, to name: String) -> Bool {
        guard let url = container?.appendingPathComponent(name) else { return false }
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url, options: .atomic)
            return true
        } catch {
            Log.list.error("cannot write \(name, privacy: .public): \(error.localizedDescription, privacy: .public)")
            return false
        }
    }
}
