# Changelog

All notable changes are recorded here. This project follows
[Semantic Versioning](https://semver.org/).

## [1.7.4] - 2026-12-22

### Fixed

- The `web` extra accepts signin-window 1.x beside 0.13 and later.

### Upgrade

- Action required: None.
- Rollback: compatible with 1.7.3 for applications that stay on signin-window below 0.22.

## [1.7.3] - 2026-12-12

### Fixed

- Open the application directly through ordinary single sign-on and keep it signed out after local logout until the user starts sign-in again.

### Upgrade

- Action required: None.
- Rollback: compatible with 1.7.2. Restore the preceding application and its locked dependencies together.

## [1.7.2] - 2026-11-29

### Fixed

- Widen `web` and `dev` optional dependencies to allow `signin-window[oidc]>=0.13.0,<0.18` (12-hour browser sessions and OIDC Back-Channel Logout) and update `test_web.py` for per-state pending login tracking.

### Upgrade

- Action required: None.
- Rollback: compatible with 1.7.1.

## [1.7.1] - 2026-11-27

### Changed

- Widen the optional `web` extra dependency on `signin-window[oidc]` to `>=0.13.0,<0.16` so applications can install `account-connections[web]` alongside `signin-window` 0.14.x and 0.15.x.

### Upgrade

- Action required: none.
- Rollback: compatible with `1.7.0`.

## [1.7.0] - 2026-11-27

### Added

- Add optional `home_path` keyword parameter to `account_connections.web.routes()` (defaulting to `prefix + "/"`) so dedicated browser origins can serve the management home page at `/` while keeping POST mutations and logout under `/connections/`.
- Add `308` redirects from legacy `/connections` and `/connections/` paths to `home_path`, thread `home_url` through `management.share_form()` and `failure()`, and reject invalid or colliding paths.

### Upgrade

- Action required: none. Existing callers keep `<prefix>/` by default.
- Rollback: compatible with `1.6.0`; no storage or wire-format changes.

## [1.6.0] - 2026-11-27

### Added

- The signed-in management home page ends with a "Sign out" form (`POST <prefix>/logout`) and a note that signing out keeps saved connections, whenever the configured `auth` object exposes a callable `logout` handler such as `signin_window.oidc.BrowserAuth`. Nothing is rendered when it does not.

### Upgrade

- Action required: none. Callers with tests asserting the exact home-page markup may see one additional panel.
- Rollback: compatible with 1.5.0; no storage, route, or wire-format changes.

## [1.5.0] - 2026-11-27

### Changed

- Restyle the generic management home and error pages with the `signin-window` 0.13.0 component kit: a top `.hero` summary card with status badge, `dl.facts` for account selection and permissions, `.actions` button groups, `.callout` notices, and `ul.rows` with avatars for outgoing and incoming shares. All routes, forms, hidden fields, status codes, sharing/selection rules, and CSP guarantees are unchanged.

### Added

- Support `signin-window` 0.13.x (`signin-window[oidc]>=0.13.0,<0.14`) in the optional `web` extra.
- Add optional `title`, `intro`, and `suite` (`signin_window.connections.Suite` or per-request callable such as `BrowserAuth.suite`) keyword parameters to `account_connections.web.routes()` so host applications can brand the shared top bar, show the Apps switcher, and expose the optional assistant-address row. When `suite` is omitted, `BrowserAuth.suite(request)` is forwarded automatically if configured.

### Upgrade

- Action required: none for existing callers (all new `web.routes()` parameters are optional). Callers with tests asserting exact legacy HTML markup (`<p>Granted permissions: ...</p>`, `Signed in to Connections as ...`, or `Your account · Owner: you`) should update those markup assertions.
- Rollback: compatible with 1.4.3; no storage, route, or wire-format changes.

## [1.4.3] - 2026-11-24

### Changed

- Also exclude `tests/test_ci_reporting.py` (which imports `scripts/ci-check.py`) from the public mirror export via `.gitattributes`.

### Upgrade

- Action required: none.
- Rollback: compatible with 1.4.2; no runtime, state, API, or configuration changes.

[1.4.3]: https://github.com/benjamin-di/account-connections/releases/tag/v1.4.3

## [1.4.2] - 2026-11-24

### Changed

- Exclude the private Jenkins check runner (`scripts/ci-check.py`) from the public mirror export via `.gitattributes`.

### Upgrade

- Action required: none.
- Rollback: compatible with 1.4.1; no runtime, state, API, or configuration formats changed.

[1.4.2]: https://github.com/benjamin-di/account-connections/releases/tag/v1.4.2

## [1.4.1] - 2026-11-24

### Changed

- Allow `signin-window[oidc]` up to `<0.11` in the `[web]` extra so applications using `account-connections` can upgrade to `signin-window` 0.10.0.

### Upgrade

- Action required: none.
- Rollback: compatible with 1.4.0; no state, API, or configuration formats changed.

[1.4.1]: https://github.com/benjamin-di/account-connections/releases/tag/v1.4.1

## [1.4.0] - 2026-11-15

### Changed

- Use ordinary valid app sessions for every generic Connections management action, including sharing and provider actions, while retaining real expiry, identity binding, admission, exact Origin and grant/provider fences.
- Show one account overview and one complete share/edit form with an explicit eligible person, actual permissions and a summary beside submit. Preserve narrower/empty grants, explicit incoming selection, reselection after edits and removal on leave.

- Known limitation: after an overlapping people refresh and recoverable write refusal, Refresh can stay disabled until the page is reloaded; choices remain intact and no grant is created by the refused write.

### Fixed

- Keep provider Connect, Continue sign-in and account-review actions directly visible, with existing provider confirmation contracts and readiness-sensitive disconnect consequences.
- Preserve sharing choices and revision fences through lookup failures, policy renewal, refresh races and refused writes, including native forms without JavaScript.

### Upgrade

- Action required: none for generic-route callers. Custom management adapters must separately adopt the ordinary-session policy and their own capability labels. No state/configuration migration or session-lifetime change is introduced.
- Rollback: compatible with 1.3.0; retain authority records, selections, grants and provider journals. Rolling back restores the previous generic UI and five-minute management freshness gate.

[1.4.0]: https://github.com/benjamin-di/account-connections/releases/tag/v1.4.0

## [1.3.0] - 2026-11-14

### Added

- Resolve verified immutable issuer/subject identities to retained or newly isolated application people, with explicit complete installed-owner migration and durable interrupted-publication recovery (#14).
- Look up existing subject bindings without enrolling an unknown or denied identity; preserve namespace controls, selections, sharing and departure barriers (#14).

### Upgrade

- Action required: none for existing callers. To opt in, first quiesce writers, back up complete authority/provider state, and initialize the subject index using independently verified bindings for every retained owner. Hosts still own identity verification, current admission, provider-state census and explicit readmission. See docs/SUBJECTS.md.
- Rollback: compatible with 1.2.2 for existing callers. Consumers using Subjects must retain 1.3.0 until their subject entrypoints and routing are deliberately reverted; preserve the subject index, initialization markers, canonical controls and provider state together. Never regenerate missing authority from a login or reassign retained credentials.

## [1.2.2] - 2026-11-12

### Fixed

- Accept signin-window 0.8 in the `web` extra, so applications can pass a host build identity to the shared Connections renderer (#13)

### Upgrade

- Action required: none.
- Rollback: compatible with 1.2.1.

[1.2.2]: https://github.com/benjamin-di/account-connections/releases/tag/v1.2.2

## [1.2.1] - 2026-11-12

_Version 1.2.0 was not published to PyPI or as a public release; 1.2.1 is the same package and ships 1.2.0's changes._

### Upgrade

- Action required: none.
- Rollback: compatible with 1.2.0.

[1.2.1]: https://github.com/benjamin-di/account-connections/releases/tag/v1.2.1

## [1.2.0] - 2026-11-11

### Added

- Forward an optional host build identity to the shared Connections renderer on home, unavailable-controls and form-failure pages; supplying it requires a renderer with an `identity` argument, and existing callers may omit it (#13)

### Fixed

- Render generic form errors in the same accessible page shell, preserving their HTTP status, response security policy and local login path (#13)

### Upgrade

- Action required: none.
- Rollback: compatible with 1.1.2 for callers that do not pass a build identity; authority records, authentication and account actions are unchanged.

[1.2.0]: https://github.com/benjamin-di/account-connections/releases/tag/v1.2.0

## [1.1.2] - 2026-11-03

### Fixed

- Render generic `/connections/` pages in the common responsive Connections shell, with labeled status cards, clear empty sharing states and consistent signed-in identity text (#10).
- Permit the shared stylesheet and exact fixed script under the restrictive page policy while preserving exact-Origin form checks and read-only step-up states (#10).

### Upgrade

- Action required: none.
- Rollback: compatible with 1.1.1; authority records, authentication and account actions are unchanged.

[1.1.2]: https://github.com/benjamin-di/account-connections/releases/tag/v1.1.2

## [1.1.1] - 2026-11-02

### Fixed

- Preserve the configured Origin on browser form submissions while withholding page referrers from cross-origin destinations. Exact-Origin and fresh-authentication checks remain enforced.

### Upgrade

- Action required: none.
- Rollback: compatible with 1.1.0; authority formats are unchanged, but 1.1.0 retains the browser form-submission defect.

## [1.1.0] - 2026-11-02

### Added

- Add an optional exact-subject HTTPS directory transport with strict issuer and response validation, bounded caller latency and worker capacity, and safe failures without cached admission.
- Separate private authority storage and process locks behind one qualified platform backend; optional module imports no longer load unsupported POSIX primitives.

### Fixed

- Reject ambiguous HTTP body framing and unsupported transfer encodings before interpreting directory admission responses.

### Upgrade

- Action required: none. Directory integration remains opt-in and requires a restricted client policy and independently scoped key. Canonical authority remains POSIX-only; unsupported platforms refuse before creating state.
- Rollback: compatible with 1.0.1 when the optional directory transport is unused; remove that integration before reverting. Authority record formats are unchanged.

## [1.0.1] - 2026-11-02

### Fixed

- Declare the public migration API identifiers and exact synthetic rejected-credential fixture in export checks so the unchanged runtime can be published.

### Upgrade

- Action required: none.
- Rollback: compatible with 1.0.0; application state and runtime behavior are unchanged.

## [1.0.0] - 2026-11-02

### Added

- Add private, namespace-aware people records with pinned immutable identities.
- Enroll admitted people on contact, render distinct display-name labels and retain inactive/forgotten authority with an optional exact-subject directory lookup.
- Add durable connection controls, staged attempts, fenced credential writers and draining disconnects.
- Capture immutable per-call admission and sign account-context tokens bound to current authority.
- Add optional management routes with fresh authentication and exact-Origin protection.
- Gate sharing on local provider readiness and isolate unavailable owners in the management page.
- Display granted and withheld permissions with optional escaped labels; keep stale-session pages read-only with confirmation before mutation controls.
- Add resumable native control migrations with private source snapshots and a reusable conformance suite.
- Preserve the existing pure sharing-rules and form-rendering interfaces.

### Upgrade

- Action required: integrate and qualify the application adapter with its conformance suite before adopting v3 state; install the `web` extra and signin-window 0.7 for management routes, labels and verified sign-in callbacks. Canonical storage and controls require POSIX; portable applications retain native authority in unsupported modes behind an explicit import boundary.
- Rollback: after a native control migration, earlier application versions are incompatible; fix forward while retaining v3 records and snapshots.

## [0.1.1] - 2026-10-31

_No changes to the published package._

### Upgrade

- Action required: none.
- Rollback: no application state changes from 0.1.0.

## [0.1.0] - 2026-10-31

### Added

- Add explicit offers, owned/shared selection, capability checks, revocation and leave transitions (#1)
- Add escaped native forms and selected-connection controls (#1)
- Document host identity, transaction, lifecycle and saved-content boundaries (#1)

### Upgrade

- Action required: applications must supply identity, eligibility, native storage transactions and credential barriers.
- Rollback: initial release; remove only before adopting application sharing state.

[0.1.0]: https://github.com/benjamin-di/account-connections/releases/tag/v0.1.0

[0.1.1]: https://github.com/benjamin-di/account-connections/releases/tag/v0.1.1

[1.0.0]: https://github.com/benjamin-di/account-connections/releases/tag/v1.0.0

[1.0.1]: https://github.com/benjamin-di/account-connections/releases/tag/v1.0.1

[1.1.0]: https://github.com/benjamin-di/account-connections/releases/tag/v1.1.0
