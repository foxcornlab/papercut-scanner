# `papercut-scanner`

Detection-only per-`CVE` triage for the `PaperCut NG/MF` exploited chain fixed `28 Dec 2026` in `26.0.8` / `25.0.15`: seven flaws, two rated `CVSS 4.0 9.2` by `PaperCut`, chained up to four at a time to remote code execution on the `Application Server`. `PaperCut` confirms a small number of targeted attacks on internet-reachable servers and has not established that every listed flaw was used, so this grades each `CVE` on its own scope and preconditions instead of merging them into one verdict. It also grades the distinct `10 Dec` flaw `CVE-2026-94182` (`9.3`) separately, because that one is not closed by version alone. Correction `31 Dec 2026`: four of these flaws entered `CISA KEV` on `30 Dec 2026` (catalog `2026.12.30`) - `CVE-2026-94182` and `CVE-2026-160619` due `2 Jan 2027` with forensic triage required, `CVE-2026-160616` and `CVE-2026-160618` due `13 Jan 2027`. The grading table is unchanged: `26.0.8` / `25.0.15` fix all four, and the earlier statement that none was in `KEV` was true as of catalog `2026.12.28` and is out of date since `30 Dec`. `PaperCut` warns fixes get reverse-engineered into working exploits within `24-48` hours, and these fixes went public `28 Dec 2026 23:00 UTC`. Nothing here requests a `Release Station` token, enumerates users, or touches a chain endpoint: grading is operator-supplied version plus posture, an optional single plain `GET` of the exact `URL` you give it, and a local log hunt.

## `What it checks`

| `CVE` | `Product` | `CVSS 4.0` | `Flaw` |
| --- | --- | --- | --- |
| `CVE-2026-160619` | `MF` | `9.2` | Device integration deserializes untrusted `Java` data (`CWE-502`), code execution as the `Application Server`; no login, crafted file must land in a sensitive location |
| `CVE-2026-160620` | `NG`/`MF` | `9.2` | Access rights from a normalized username (`CWE-176`), a registered lookalike name can take administrator rights |
| `CVE-2026-160621` | `MF` | `7.5` | Legacy card-number conversion scripts from before `22.1.1` could run without explicit allowlisting (`CWE-453`) |
| `CVE-2026-160616` | `NG`/`MF` | `7.1` | External `API` let a non-privileged user change restricted config and remove security controls (`CWE-1220`) |
| `CVE-2026-160617` | `MF` | `7.1` | Incomplete external `API` deny list exposed sensitive config values (`CWE-184`) |
| `CVE-2026-150054` | `NG`/`MF` | `6.3` | Weak `Release Station` token generation (`CWE-341`), unauthenticated token obtainable |
| `CVE-2026-160618` | `MF` | `5.9` | Scan-to-folder destination validation (`CWE-73`), privileged file write |
| `CVE-2026-94182` | `NG`/`MF` | `9.3` | `10 Dec` companion, graded separately: unauthenticated `Release Station XML-RPC` token theft where `auth.release-station.allowed-addresses` is still `*` (`CWE-1390`) |

Fixed: `26.0.8` (`26.x`) and `25.0.15` (`25.x`) for the seven; `26.0.7` / `25.0.14` plus two config changes for `CVE-2026-94182`. Affected: all `NG`/`MF` versions before the fixed ones on `Windows`, `Linux` and `macOS`. Not affected: `Hive`, `Pocket`, `Mobility Print`, `Print Deploy`, and this scanner refuses to grade them as vulnerable. `MF`-only flaws never grade an `NG` install, and an unstated product grades `MF`-only flaws `POSSIBLE`, never clean.

## `Usage`

```bash
python3 papercut_scanner.py --version 26.0.7 --product mf --internet yes --device-integration yes
python3 papercut_scanner.py --version 25.0.15 --product ng --os linux --print-provider yes
python3 papercut_scanner.py --version 26.0.8 --product mf --os windows --internet no \
  --release-station-addresses restricted --legacy-auth disabled --review done
python3 papercut_scanner.py --version 24.1.10 --product mf   # no backport, move to 26.0.8
python3 papercut_scanner.py --url https://print.example.com:9192/app   # one plain GET only
python3 papercut_scanner.py --version 26.0.8 --product mf --logs server.log
python3 papercut_scanner.py --inventory-json fleet.example.json --json
python3 papercut_scanner.py --list
```

Exit codes: `0` patched or not affected, `1` vulnerable or log hit, `2` possible/mitigated/review-required/unknown (never read as clean), `3` usage error.

## `Traps`

* The `December` trap. `26.0.7` and `25.0.14` are the `10 Dec` builds and do **not** contain the `28 Dec` fixes. "Fully patched as of last week" still grades vulnerable here, and the scanner says why.
* The `24.x` trap. Version `24` and earlier gets no backport. A `24.x` version must never grade patched; move to `26.0.8` and keep it off the internet until then.
* The `25.0.15` trap. It does not include the `Linux`/`macOS Print Provider` fixes from the `10 Dec` bulletin, so `25.0.15` on `Linux`/`macOS` with `Print Providers` grades `REVIEW_REQUIRED` with `26.0.8` as the clean target. On `Windows` it grades clean.
* The two-token trap. `CVE-2026-150054` (weak token generation, `28 Dec`) and `CVE-2026-94182` (`XML-RPC` token theft, `10 Dec`) are different flaws with different fixed versions. `26.0.7` closes the second and not the first. This scanner never merges them.
* The config trap. `CVE-2026-94182` needs version **plus** restricting `auth.release-station.allowed-addresses` to real `Release Stations` (or `127.0.0.1` if none, and having none still counts as affected) **plus** `security.release-station.legacy-authentication-enabled=N`. A fixed version with wildcard or unconfirmed config grades `REVIEW_REQUIRED`, never clean. Restricting addresses on an old version grades `MITIGATED`, never patched.
* The precondition trap. A missing precondition (`--device-integration no`, `--legacy-card-scripts no`, `--release-station no`, `--scan-to-folder no`) grades that `CVE` `NOT_EXPOSED`, never `PATCHED`, and the split is per-`CVE`: no device integration can still leave `CVE-2026-160620` vulnerable. Blocking inbound internet grades `MITIGATED`, never patched; reverse proxy, load balancer and port forward all count as internet-reachable, and internal servers carry lower risk that is not zero.
* The upgraded trap. Upgrading does not remove an attacker. A patched version without `--review done` grades `PATCHED_REVIEW_REQUIRED`. `--logs` hunts the three log messages `PaperCut` names (`created a new scan action: "Scan to Archive"`, `server "pcsite" (pcsite.local)`, `New internal user account created via card self-registration`) plus outbound connections to `89.124.117.240`. Also check by hand: unknown or lookalike admin accounts, unknown `.jar` files under `server/lib-ext`, missing or altered `server.log`, unexplained restarts. Suspected compromise means wipe and rebuild per `PaperCut`, not patch and hope. Upgrade the `Application Server` and all `Site Servers` together.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`25` tests: `MF`/`NG` scope split, the `26.0.7` trap, `24.x` no-fix, `25.0.15` on `Windows` clean versus `Linux` `Print Provider` review, patched-without-review, wildcard and unknown config never clean, companion mitigated versus vulnerable, missing precondition `NOT_EXPOSED`, unknown precondition and unknown product `POSSIBLE`, unaffected products, blocked-is-mitigated, the two `Release Station` flaws graded distinctly, log hunt, a mock-server probe asserting exactly one plain `GET` with no query added, `CLI` exit codes, and inventory mode.

## `Sources`

* `PaperCut` `NG/MF` security bulletin (`29 Dec 2026` `AEDT`, released `28 Dec 2026 23:00 UTC`) and advance notice (`24 Dec 2026`): seven `CVE`s, vendor `CVSS 4.0` scores, fixed builds, `IoC`s, `24-48` hour reverse-engineering warning
* `PaperCut` `NG/MF` security bulletin (`10 Dec 2026`): `CVE-2026-94182`, fixed `26.0.7` / `25.0.14`, the two `Release Station` config changes, `Linux`/`macOS Print Provider` gap on `25.x`
* `Patronum`, `Cydentify`, `The Hacker News` (`28-29 Dec 2026`): corroboration of the chain, product scope, patch order and indicators
* `Ostorlab` and `HOL` (`Dec 2026`): `CVE-2026-94182` mechanics, default-`*` precondition, no exploitation known to `PaperCut`
* `CISA KEV` catalog `2026.12.30` (checked `31 Dec 2026`): `CVE-2026-94182` and `CVE-2026-160619` added `30 Dec 2026`, due `2 Jan 2027`, forensic triage required; `CVE-2026-160616` and `CVE-2026-160618` added `30 Dec 2026`, due `13 Jan 2027`. As of catalog `2026.12.28` none was listed, which is what the first version of this `README` said

Where sources disagree, this scanner says so: one brief still cites `KEV` catalog `2026.12.23` for the not-listed claim while another checked `2026.12.28`, so the newer catalog is followed; and the bulletin is dated `29 Dec` in `AEDT` and `28 Dec` in `UTC` for the same release, so both dates are given rather than picking one silently. Scores are `PaperCut`'s own `CVSS 4.0` ratings.

## `Related work`

No `nuclei` template for `CVE-2026-160619` or `CVE-2026-160620` was found on `29 Dec 2026` (code search `0`), and no prior `foxcornlab` `PaperCut` coverage existed. If a template lands upstream, this stays the standalone counterpart: per-`CVE` grading plus posture, without ever requesting a token.

## `Thanks to`

* `PaperCut` security team — for the advance notice, the on-schedule bulletin and the named indicators
* `Patronum` and `Cydentify` — for the patch-order and trap tracking

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `PaperCut NG/MF` anywhere reachable, block inbound internet access, install `26.0.8` (or `25.0.15` on `Windows` `25.x`), apply the `Release Station` config changes, then check every server for the indicators above, including the ones you already upgraded.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
