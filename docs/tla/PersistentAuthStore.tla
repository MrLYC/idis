----------------------- MODULE PersistentAuthStore -----------------------
(*
  Formal TLA+ model of `PersistentAuthStore` (`src/web/auth_store.rs`):
  persistent HMAC-SHA256 signed Admin login cookies (`idis_admin`) that survive
  process restarts and on-demand socket-activation wakeups while strictly
  enforcing password binding, TTL shortening, single-session logout revocation,
  bounded longest-lived revocation retention, forged-revocation immunity, and
  global `revoke_all` secret rotation.

  Code correspondence (`src/web/auth_store.rs`):
    - `load_or_create()`      -> ProcessRestart (rotates ephemeral auto boot token;
                                 preserves persisted `secret_epoch`, `revoked_before`,
                                 and unexpired `revoked_ids`)
    - `derive_signing_key()`  -> binds `(secret_epoch, auth_mode)` where `"auto"`
                                 ignores ephemeral boot tokens while `"explicit_*"`
                                 binds the configured password
    - `issue_admin_cookie()`  -> IssueCookie
    - `verify_admin_cookie()` -> VerifyCookie(c)
    - `revoke_cookie()`       -> LogoutValidCookie / AttemptForgedLogout
                                 (verifies HMAC signature BEFORE inserting into
                                 `revoked_ids`, then truncates to `MaxRevoked`
                                 keeping the longest-lived `exp` entries)
    - `revoke_all()`          -> RevokeAll (rotates `secret_epoch`, sets
                                 `revoked_before = now`, clears `revoked_ids`)

  Guards Invariants:
    AUTH-1 (ForgedCookieNeverVerifies)       : Unsigned/forged cookies never verify
    AUTH-2 (RevokedCookieNeverVerifies)      : Any cookie in `revoked_ids` or before
                                               `revoked_before` or old `secret_epoch`
                                               never verifies
    AUTH-3 (ExpiredOrOverTtlNeverVerifies)   : Expired cookies or cookies exceeding
                                               shortened `max_ttl` immediately fail
    AUTH-4 (AuthModeBindingStrict)           : Changing explicit password or switching
                                               auto <-> explicit invalidates old cookies
    AUTH-5 (AutoCookieSurvivesRestart)       : Valid unrevoked/unexpired auto-mode cookie
                                               remains valid after ephemeral boot token rotation
    AUTH-6 (RevokedListBoundedAndProtected)  : |revoked_ids| <= MaxRevoked, forged logouts
                                               never pollute `revoked_ids`, and overflow
                                               truncation keeps longest-lived expirations
*)

EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxTime,            \* Discrete time horizon (e.g. 3)
    MaxSecretEpoch,     \* Maximum secret rotation count (e.g. 2)
    MaxRevoked          \* Scaled MAX_REVOKED_IDS capacity (1 in model, 512 in Rust)

Cookies == {1, 2}
AuthModes == {"auto", "explicit_a", "explicit_b"}
TtlOptions == {1, 2}
CookieKinds == {"unused", "issued", "forged"}

VARIABLES
    now,                \* Current wall-clock time (0..MaxTime)
    auth_mode,          \* Current server auth mode ("auto" | "explicit_a" | "explicit_b")
    max_ttl,            \* Current configured admin cookie max TTL (1..2)
    boot_token_bit,     \* Ephemeral auto-generated token identity (flips on process restart)
    secret_epoch,       \* Persisted signing secret generation in `idis.auth.key`
    revoked_before,     \* Persisted `revoked_before` timestamp
    revoked_ids,        \* Persisted set of revoked cookie IDs (bounded by MaxRevoked)
    evicted_max_exp,    \* Highest `exp` ever evicted by MaxRevoked truncation (ghost variable)
    cookie_kind,        \* [Cookies -> CookieKinds]
    cookie_iat,         \* [Cookies -> 0..MaxTime]
    cookie_exp,         \* [Cookies -> 0..(MaxTime + 2)]
    cookie_epoch,       \* [Cookies -> 0..MaxSecretEpoch]
    cookie_mode         \* [Cookies -> AuthModes]

vars == <<
    now, auth_mode, max_ttl, boot_token_bit, secret_epoch, revoked_before,
    revoked_ids, evicted_max_exp,
    cookie_kind, cookie_iat, cookie_exp, cookie_epoch, cookie_mode
>>

Min(a, b) == IF a <= b THEN a ELSE b

\* Exact HMAC signature validity (matches `derive_signing_key` + `hmac_sha256`).
\* Notice `boot_token_bit` is intentionally NOT part of the derived key in `"auto"` mode.
SignatureMatches(c) ==
    /\ cookie_kind[c] = "issued"
    /\ cookie_epoch[c] = secret_epoch
    /\ cookie_mode[c] = auth_mode

\* Exact `PersistentAuthStore::verify_admin_cookie()` predicate.
VerifyCookie(c) ==
    /\ cookie_kind[c] /= "unused"
    /\ cookie_exp[c] > cookie_iat[c]
    /\ cookie_iat[c] <= now
    /\ LET effective_exp == Min(cookie_exp[c], cookie_iat[c] + max_ttl) IN
       now < effective_exp
    /\ cookie_iat[c] >= revoked_before
    /\ c \notin revoked_ids
    /\ SignatureMatches(c)

TypeOK ==
    /\ now \in 0..MaxTime
    /\ auth_mode \in AuthModes
    /\ max_ttl \in TtlOptions
    /\ boot_token_bit \in BOOLEAN
    /\ secret_epoch \in 0..MaxSecretEpoch
    /\ revoked_before \in 0..MaxTime
    /\ revoked_ids \subseteq Cookies
    /\ evicted_max_exp \in 0..(MaxTime + 2)
    /\ cookie_kind \in [Cookies -> CookieKinds]
    /\ cookie_iat \in [Cookies -> 0..MaxTime]
    /\ cookie_exp \in [Cookies -> 0..(MaxTime + 2)]
    /\ cookie_epoch \in [Cookies -> 0..MaxSecretEpoch]
    /\ cookie_mode \in [Cookies -> AuthModes]

Init ==
    /\ now = 0
    /\ auth_mode \in {"auto", "explicit_a"}
    /\ max_ttl = 2
    /\ boot_token_bit = FALSE
    /\ secret_epoch = 0
    /\ revoked_before = 0
    /\ revoked_ids = {}
    /\ evicted_max_exp = 0
    /\ cookie_kind = [c \in Cookies |-> "unused"]
    /\ cookie_iat = [c \in Cookies |-> 0]
    /\ cookie_exp = [c \in Cookies |-> 0]
    /\ cookie_epoch = [c \in Cookies |-> 0]
    /\ cookie_mode = [c \in Cookies |-> "auto"]

\* 1. Admin logs in and receives a freshly signed persistent cookie.
IssueCookie(c) ==
    /\ cookie_kind[c] = "unused"
    /\ cookie_kind' = [cookie_kind EXCEPT ![c] = "issued"]
    /\ cookie_iat' = [cookie_iat EXCEPT ![c] = now]
    /\ cookie_exp' = [cookie_exp EXCEPT ![c] = now + max_ttl]
    /\ cookie_epoch' = [cookie_epoch EXCEPT ![c] = secret_epoch]
    /\ cookie_mode' = [cookie_mode EXCEPT ![c] = auth_mode]
    /\ UNCHANGED <<now, auth_mode, max_ttl, boot_token_bit, secret_epoch,
                   revoked_before, revoked_ids, evicted_max_exp>>

\* 2. Attacker crafts an unsigned/forged cookie (even with far-future `exp`).
CraftForgedCookie(c) ==
    /\ cookie_kind[c] = "unused"
    /\ cookie_kind' = [cookie_kind EXCEPT ![c] = "forged"]
    /\ cookie_iat' = [cookie_iat EXCEPT ![c] = now]
    /\ cookie_exp' = [cookie_exp EXCEPT ![c] = MaxTime + 2]
    /\ cookie_epoch' = [cookie_epoch EXCEPT ![c] = secret_epoch]
    /\ cookie_mode' = [cookie_mode EXCEPT ![c] = auth_mode]
    /\ UNCHANGED <<now, auth_mode, max_ttl, boot_token_bit, secret_epoch,
                   revoked_before, revoked_ids, evicted_max_exp>>

\* 3. Process restarts (e.g. idle exit + launchd/systemd socket wakeup):
\*    ephemeral auto-generated token rotates (`boot_token_bit' = ~boot_token_bit`),
\*    persisted `secret_epoch` and `revoked_before` reload from disk, and expired
\*    revocations are pruned (`e.exp > now`).
ProcessRestart ==
    /\ boot_token_bit' = ~boot_token_bit
    /\ revoked_ids' = {r \in revoked_ids : cookie_exp[r] > now}
    /\ evicted_max_exp' = IF {r \in revoked_ids : cookie_exp[r] > now} = {} THEN 0 ELSE evicted_max_exp
    /\ UNCHANGED <<now, auth_mode, max_ttl, secret_epoch, revoked_before,
                   cookie_kind, cookie_iat, cookie_exp, cookie_epoch, cookie_mode>>

\* 4. Admin switches auth mode or rotates explicit password (`--web-admin-token`).
ChangeAuthMode(nextMode) ==
    /\ nextMode /= auth_mode
    /\ auth_mode' = nextMode
    /\ UNCHANGED <<now, max_ttl, boot_token_bit, secret_epoch, revoked_before,
                   revoked_ids, evicted_max_exp,
                   cookie_kind, cookie_iat, cookie_exp, cookie_epoch, cookie_mode>>

\* 5. Admin changes `admin_cookie_ttl_hours` (shortening immediately invalidates older cookies).
ChangeMaxTtl(nextTtl) ==
    /\ nextTtl /= max_ttl
    /\ max_ttl' = nextTtl
    /\ UNCHANGED <<now, auth_mode, boot_token_bit, secret_epoch, revoked_before,
                   revoked_ids, evicted_max_exp,
                   cookie_kind, cookie_iat, cookie_exp, cookie_epoch, cookie_mode>>

\* 6. Single-cookie logout (`revoke_cookie`):
\*    First verifies HMAC signature (rejecting forged/wrong-mode/wrong-epoch cookies),
\*    prunes expired revocations, inserts `c` if unexpired, and if size > MaxRevoked
\*    retains the `MaxRevoked` longest-lived entries (by largest `cookie_exp`).
LogoutCookie(c) ==
    /\ cookie_kind[c] /= "unused"
    /\ IF ~SignatureMatches(c) THEN
           \* Security gate: forged / invalid signature MUST NOT modify `revoked_ids`.
           UNCHANGED <<revoked_ids, evicted_max_exp>>
       ELSE
           LET live == {r \in revoked_ids : cookie_exp[r] > now}
           IN IF cookie_exp[c] <= now \/ c \in live THEN
                  /\ revoked_ids' = live
                  /\ evicted_max_exp' = IF live = {} THEN 0 ELSE evicted_max_exp
              ELSE
                  LET expanded == live \cup {c} IN
                  IF Cardinality(expanded) <= MaxRevoked THEN
                      /\ revoked_ids' = expanded
                      /\ UNCHANGED evicted_max_exp
                  ELSE
                      \* Keep longest-lived entries (deterministic tie-break by smaller id).
                      LET kept == {x \in expanded :
                              Cardinality({y \in expanded :
                                  cookie_exp[y] > cookie_exp[x]
                                  \/ (cookie_exp[y] = cookie_exp[x] /\ y < x)}) < MaxRevoked}
                          dropped == expanded \ kept
                          maxDroppedExp == CHOOSE e \in {cookie_exp[d] : d \in dropped} :
                              \A d \in dropped : e >= cookie_exp[d]
                      IN
                      /\ revoked_ids' = kept
                      /\ evicted_max_exp' = IF maxDroppedExp > evicted_max_exp
                                            THEN maxDroppedExp ELSE evicted_max_exp
    /\ UNCHANGED <<now, auth_mode, max_ttl, boot_token_bit, secret_epoch, revoked_before,
                   cookie_kind, cookie_iat, cookie_exp, cookie_epoch, cookie_mode>>

\* 7. Global logout / key rotation (`revoke_all`):
\*    Rotates `secret_epoch`, advances `revoked_before = now`, clears `revoked_ids`.
RevokeAll ==
    /\ secret_epoch < MaxSecretEpoch
    /\ secret_epoch' = secret_epoch + 1
    /\ revoked_before' = now
    /\ revoked_ids' = {}
    /\ evicted_max_exp' = 0
    /\ UNCHANGED <<now, auth_mode, max_ttl, boot_token_bit,
                   cookie_kind, cookie_iat, cookie_exp, cookie_epoch, cookie_mode>>

\* 8. Wall clock advances by 1 tick.
AdvanceTime ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<auth_mode, max_ttl, boot_token_bit, secret_epoch, revoked_before,
                   revoked_ids, evicted_max_exp,
                   cookie_kind, cookie_iat, cookie_exp, cookie_epoch, cookie_mode>>

Next ==
    \/ \E c \in Cookies : IssueCookie(c)
    \/ \E c \in Cookies : CraftForgedCookie(c)
    \/ ProcessRestart
    \/ \E m \in AuthModes : ChangeAuthMode(m)
    \/ \E t \in TtlOptions : ChangeMaxTtl(t)
    \/ \E c \in Cookies : LogoutCookie(c)
    \/ RevokeAll
    \/ AdvanceTime

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* AUTH-1: A forged / unsigned cookie NEVER verifies.
ForgedCookieNeverVerifies ==
    \A c \in Cookies :
        cookie_kind[c] = "forged" => ~VerifyCookie(c)

\* AUTH-2: Revoked cookies (single-revoked, pre-revoked_before, or prior secret_epoch) NEVER verify.
RevokedCookieNeverVerifies ==
    \A c \in Cookies :
        (c \in revoked_ids \/ cookie_iat[c] < revoked_before \/ cookie_epoch[c] < secret_epoch)
            => ~VerifyCookie(c)

\* AUTH-3: Expired cookies or cookies exceeding a shortened `max_ttl` NEVER verify.
ExpiredOrOverTtlNeverVerifies ==
    \A c \in Cookies :
        (cookie_kind[c] /= "unused" /\ (now >= cookie_exp[c] \/ now >= cookie_iat[c] + max_ttl))
            => ~VerifyCookie(c)

\* AUTH-4: Switching auth mode or changing the explicit admin password immediately invalidates old cookies.
AuthModeBindingStrict ==
    \A c \in Cookies :
        (cookie_kind[c] /= "unused" /\ cookie_mode[c] /= auth_mode) => ~VerifyCookie(c)

\* AUTH-5: An unexpired, unrevoked `"auto"`-mode cookie under the current host secret ALWAYS
\*         verifies regardless of ephemeral boot token rotation (`boot_token_bit`).
AutoCookieSurvivesRestart ==
    \A c \in Cookies :
        ( /\ cookie_kind[c] = "issued"
          /\ cookie_mode[c] = "auto"
          /\ auth_mode = "auto"
          /\ cookie_epoch[c] = secret_epoch
          /\ cookie_iat[c] >= revoked_before
          /\ c \notin revoked_ids
          /\ cookie_iat[c] <= now
          /\ now < Min(cookie_exp[c], cookie_iat[c] + max_ttl)
        ) => VerifyCookie(c)

\* AUTH-6: Revocation set stays strictly within `MaxRevoked`, NEVER contains forged cookies,
\*         and retains longest-lived expirations on overflow truncation.
RevokedListBoundedAndProtected ==
    /\ Cardinality(revoked_ids) <= MaxRevoked
    /\ \A r \in revoked_ids :
         /\ cookie_kind[r] = "issued"
         /\ cookie_exp[r] >= evicted_max_exp

=============================================================================
