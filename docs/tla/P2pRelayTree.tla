-------------------------- MODULE P2pRelayTree --------------------------
(*
  Formal TLA+ model of the Web Viewer P2P WebRTC relay tree (`src/web/p2p.rs`).

  Models `P2pRelayHub` multi-node relay tree management:
    - Viewer join & capability negotiation (`none` / `leaf` / `mobile` / `desktop`)
    - Priority-aware root selection (`MAX_DIRECT_ROOTS`) and parent assignment
      with fanout caps (`MAX_P2P_FANOUT`, `MOBILE_P2P_FANOUT`), depth cap
      (`MAX_P2P_DEPTH`), subtree height headroom, and cycle prevention
    - Two-phase signaling admission (parent `p2p_add_child` + child
      `p2p_assign_parent`) with atomic rollback & parent cooldown on saturation
    - `on_p2p_active` (pauses server direct WS video ONLY after child confirms
      live P2P frames from its assigned parent)
    - `on_p2p_fallback` (immediately resumes direct WS video, detaches child,
      records per-child `avoid_parents`, and triggers 2-strike parent cooldown)
    - `on_caps_update_with_priority` (e.g. background tab -> priority 0 or
      desktop -> mobile fanout shrink, releasing excess children safely)
    - `unregister` / viewer leave (cascade parent loss -> immediate WS resume
      for all direct children and clean depth recomputation)
    - `set_enabled(FALSE/TRUE)` runtime toggle

  Guards Invariants:
    P2P-1 (ParentChildSymmetric)        : parent[c] = p <=> c \in children[p]
    P2P-2 (NoCycles)                    : Relay graph is strictly acyclic (forest)
    P2P-3 (DepthWithinMaxAndExact)      : depth[n] <= MaxDepth and matches parent chain
    P2P-4 (FanoutWithinCap)             : |children[p]| <= MaxFanout(cap[p])
    P2P-5 (DirectWsSafety)              : ws_direct_paused[n] <=> p2p_active[n],
                                          and parent[n] = 0 => ~ws_direct_paused[n]
    P2P-6 (DisabledHubForcesAllDirect)  : ~hub_enabled => all nodes direct & unpaused
    P2P-7 (NoRelayForIncapableNodes)    : unsupported/priority-0 nodes hold 0 children
*)

EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxDirectRoots,     \* Scaled MAX_DIRECT_ROOTS (1 in model, 2 in Rust)
    MaxDepth,           \* Scaled MAX_P2P_DEPTH (2 in model, 4 in Rust)
    MaxFanoutDesktop,   \* Scaled MAX_P2P_FANOUT (2 in model, 3 in Rust)
    MaxFanoutMobile     \* Scaled MOBILE_P2P_FANOUT (1 in model, 1 in Rust)

Nodes == {1, 2, 3}
NodeOrNone == {0} \cup Nodes
Caps == {"none", "leaf", "mobile", "desktop"}

VARIABLES
    hub_enabled,        \* Global P2P relay hub toggle
    joined,             \* [Nodes -> BOOLEAN]
    cap,                \* [Nodes -> Caps] ("none" = unsupported, "leaf" = prio 0, "mobile" = prio 1, "desktop" = prio 2)
    parent,             \* [Nodes -> NodeOrNone] (0 = direct root / unassigned)
    children,           \* [Nodes -> SUBSET Nodes]
    depth,              \* [Nodes -> 0..MaxDepth]
    p2p_active,         \* [Nodes -> BOOLEAN]
    ws_direct_paused,   \* [Nodes -> BOOLEAN]
    parent_strikes,     \* [Nodes -> 0..2] (0=healthy, 1=one recent child fallback, 2=in parent cooldown)
    avoid               \* [Nodes -> SUBSET Nodes] (parents temporarily avoided by this child)

vars == <<
    hub_enabled, joined, cap, parent, children, depth,
    p2p_active, ws_direct_paused, parent_strikes, avoid
>>

InCooldown(n) == parent_strikes[n] = 2

Supported(c) == c /= "none"

PriorityOf(c) ==
    CASE c = "desktop" -> 2
      [] c = "mobile"  -> 1
      [] OTHER         -> 0

MaxFanoutOf(c) ==
    CASE c = "desktop" -> MaxFanoutDesktop
      [] c = "mobile"  -> MaxFanoutMobile
      [] OTHER         -> 0

CanRelay(n) ==
    joined[n] /\ Supported(cap[n]) /\ PriorityOf(cap[n]) > 0

\* Bounded ancestor check (graph has at most |Nodes| = 3 vertices).
RECURSIVE IsAncestorRec(_, _, _, _)
IsAncestorRec(cand, cur, parFn, fuel) ==
    IF fuel = 0 \/ cur = 0 THEN FALSE
    ELSE LET p == parFn[cur] IN
         IF p = 0 THEN FALSE
         ELSE IF p = cand THEN TRUE
         ELSE IsAncestorRec(cand, p, parFn, fuel - 1)

IsAncestor(cand, cur, parFn) ==
    IsAncestorRec(cand, cur, parFn, Cardinality(Nodes) + 1)

\* Compute exact distance to root for node n under parFn.
RECURSIVE ChainDepthRec(_, _, _)
ChainDepthRec(cur, parFn, fuel) ==
    IF fuel = 0 \/ cur = 0 \/ parFn[cur] = 0 THEN 0
    ELSE 1 + ChainDepthRec(parFn[cur], parFn, fuel - 1)

ChainDepth(n, parFn) ==
    ChainDepthRec(n, parFn, Cardinality(Nodes) + 1)

\* Compute subtree height below node n under childFn.
RECURSIVE SubtreeHeightRec(_, _, _)
SubtreeHeightRec(n, childFn, fuel) ==
    IF fuel = 0 \/ childFn[n] = {} THEN 0
    ELSE LET heights == {1 + SubtreeHeightRec(c, childFn, fuel - 1) : c \in childFn[n]} IN
         CHOOSE h \in heights : \A h2 \in heights : h >= h2

SubtreeHeight(n, childFn) ==
    SubtreeHeightRec(n, childFn, Cardinality(Nodes) + 1)

RecomputeDepths(parFn) ==
    [n \in Nodes |-> IF joined[n] THEN ChainDepth(n, parFn) ELSE 0]

\* Direct-root set (at most MaxDirectRoots highest-priority relay-capable roots not in cooldown;
\* ties broken by smallest viewer id / oldest join order).
BetterRoot(a, b) ==
    \/ PriorityOf(cap[a]) > PriorityOf(cap[b])
    \/ (PriorityOf(cap[a]) = PriorityOf(cap[b]) /\ a < b)

EligibleDirectRoots ==
    {n \in Nodes : joined[n] /\ parent[n] = 0 /\ CanRelay(n) /\ ~InCooldown(n)}

SelectedDirectRoots ==
    {n \in EligibleDirectRoots :
        Cardinality({m \in EligibleDirectRoots : BetterRoot(m, n)}) < MaxDirectRoots}

TypeOK ==
    /\ hub_enabled \in BOOLEAN
    /\ joined \in [Nodes -> BOOLEAN]
    /\ cap \in [Nodes -> Caps]
    /\ parent \in [Nodes -> NodeOrNone]
    /\ children \in [Nodes -> SUBSET Nodes]
    /\ depth \in [Nodes -> 0..MaxDepth]
    /\ p2p_active \in [Nodes -> BOOLEAN]
    /\ ws_direct_paused \in [Nodes -> BOOLEAN]
    /\ parent_strikes \in [Nodes -> 0..2]
    /\ avoid \in [Nodes -> SUBSET Nodes]

Init ==
    /\ hub_enabled = TRUE
    /\ joined = [n \in Nodes |-> FALSE]
    /\ cap = [n \in Nodes |-> "none"]
    /\ parent = [n \in Nodes |-> 0]
    /\ children = [n \in Nodes |-> {}]
    /\ depth = [n \in Nodes |-> 0]
    /\ p2p_active = [n \in Nodes |-> FALSE]
    /\ ws_direct_paused = [n \in Nodes |-> FALSE]
    /\ parent_strikes = [n \in Nodes |-> 0]
    /\ avoid = [n \in Nodes |-> {}]

\* 1. Viewer joins the hub (initially unsupported until p2p_hello).
Join(n) ==
    /\ ~joined[n]
    /\ joined' = [joined EXCEPT ![n] = TRUE]
    /\ cap' = [cap EXCEPT ![n] = "none"]
    /\ parent' = [parent EXCEPT ![n] = 0]
    /\ children' = [children EXCEPT ![n] = {}]
    /\ depth' = [depth EXCEPT ![n] = 0]
    /\ p2p_active' = [p2p_active EXCEPT ![n] = FALSE]
    /\ ws_direct_paused' = [ws_direct_paused EXCEPT ![n] = FALSE]
    /\ parent_strikes' = [parent_strikes EXCEPT ![n] = 0]
    /\ avoid' = [avoid EXCEPT ![n] = {}]
    /\ UNCHANGED hub_enabled

\* 2. Viewer announces or updates WebRTC / relay capability (`on_hello_with_priority` / `on_caps_update_with_priority`).
UpdateCaps(n, nextCap) ==
    /\ joined[n]
    /\ cap[n] /= nextCap
    /\ LET allowed == MaxFanoutOf(nextCap)
           curKids == children[n]
           \* Release excess children if fanout shrank (deterministic: keep smallest IDs up to allowed).
           keptKids == IF Cardinality(curKids) <= allowed THEN curKids
                       ELSE {c \in curKids : Cardinality({k \in curKids : k < c}) < allowed}
           releasedKids == curKids \ keptKids
           detachSelf == ~Supported(nextCap) /\ parent[n] /= 0
           oldPar == parent[n]
           nextParent == [x \in Nodes |->
               IF x = n /\ detachSelf THEN 0
               ELSE IF x \in releasedKids THEN 0
               ELSE parent[x]]
           nextChildren == [x \in Nodes |->
               IF x = n THEN keptKids
               ELSE IF detachSelf /\ x = oldPar THEN children[x] \ {n}
               ELSE children[x]]
       IN
       /\ cap' = [cap EXCEPT ![n] = nextCap]
       /\ parent' = nextParent
       /\ children' = nextChildren
       /\ p2p_active' = [x \in Nodes |->
            IF (x = n /\ detachSelf) \/ (x \in releasedKids) THEN FALSE ELSE p2p_active[x]]
       /\ ws_direct_paused' = [x \in Nodes |->
            IF (x = n /\ detachSelf) \/ (x \in releasedKids) THEN FALSE ELSE ws_direct_paused[x]]
       /\ depth' = RecomputeDepths(nextParent)
    /\ UNCHANGED <<hub_enabled, joined, parent_strikes, avoid>>

\* 3. Rebalance step: attach one unassigned supported viewer `cid` to a valid live parent `pid`.
\*    Models both successful two-phase signaling and signaling saturation rollback.
AttachCandidate(cid, pid) ==
    /\ hub_enabled
    /\ joined[cid]
    /\ joined[pid]
    /\ cid /= pid
    /\ Supported(cap[cid])
    /\ parent[cid] = 0
    /\ cid \notin SelectedDirectRoots
    /\ CanRelay(pid)
    /\ ~InCooldown(pid)
    /\ Cardinality(children[pid]) < MaxFanoutOf(cap[pid])
    /\ depth[pid] + 1 + SubtreeHeight(cid, children) <= MaxDepth
    /\ pid \notin avoid[cid]
    /\ (parent[pid] = 0 \/ p2p_active[pid])
    /\ ~IsAncestor(cid, pid, parent)

RebalanceAttachSuccess(cid, pid) ==
    /\ AttachCandidate(cid, pid)
    /\ LET nextParent == [parent EXCEPT ![cid] = pid]
           nextChildren == [children EXCEPT ![pid] = @ \cup {cid}]
       IN
       /\ parent' = nextParent
       /\ children' = nextChildren
       /\ p2p_active' = [p2p_active EXCEPT ![cid] = FALSE]
       /\ ws_direct_paused' = [ws_direct_paused EXCEPT ![cid] = FALSE]
       /\ depth' = RecomputeDepths(nextParent)
    /\ UNCHANGED <<hub_enabled, joined, cap, parent_strikes, avoid>>

\* Parent signaling queue saturated during `p2p_add_child`: parent enters cooldown, graph untouched.
RebalanceParentSigSaturated(cid, pid) ==
    /\ AttachCandidate(cid, pid)
    /\ parent_strikes' = [parent_strikes EXCEPT ![pid] = 2]
    /\ UNCHANGED <<hub_enabled, joined, cap, parent, children, depth,
                   p2p_active, ws_direct_paused, avoid>>

\* 4. Child confirms first live P2P frame (`on_p2p_active`): pauses direct WS video.
ConfirmP2pActive(cid) ==
    /\ hub_enabled
    /\ joined[cid]
    /\ parent[cid] /= 0
    /\ joined[parent[cid]]
    /\ ~p2p_active[cid]
    /\ p2p_active' = [p2p_active EXCEPT ![cid] = TRUE]
    /\ ws_direct_paused' = [ws_direct_paused EXCEPT ![cid] = TRUE]
    /\ UNCHANGED <<hub_enabled, joined, cap, parent, children, depth, parent_strikes, avoid>>

\* 5. Child falls back to direct WS (`on_p2p_fallback`): immediately unpauses WS, detaches,
\*    adds old parent to `avoid[cid]`, and increments parent's strike counter (cooldown at 2).
FallbackToWsDirect(cid) ==
    /\ joined[cid]
    /\ parent[cid] /= 0
    /\ LET pid == parent[cid]
           nextStrikes == IF parent_strikes[pid] < 2 THEN parent_strikes[pid] + 1 ELSE 2
           nextParent == [parent EXCEPT ![cid] = 0]
           nextChildren == [children EXCEPT ![pid] = @ \ {cid}]
       IN
       /\ parent' = nextParent
       /\ children' = nextChildren
       /\ p2p_active' = [p2p_active EXCEPT ![cid] = FALSE]
       /\ ws_direct_paused' = [ws_direct_paused EXCEPT ![cid] = FALSE]
       /\ avoid' = [avoid EXCEPT ![cid] = @ \cup {pid}]
       /\ parent_strikes' = [parent_strikes EXCEPT ![pid] = nextStrikes]
       /\ depth' = RecomputeDepths(nextParent)
    /\ UNCHANGED <<hub_enabled, joined, cap>>

\* 6. Cooldown / avoid TTL expires over time.
ExpireBackoff(n) ==
    /\ joined[n]
    /\ (parent_strikes[n] > 0 \/ avoid[n] /= {})
    /\ parent_strikes' = [parent_strikes EXCEPT ![n] = 0]
    /\ avoid' = [avoid EXCEPT ![n] = {}]
    /\ UNCHANGED <<hub_enabled, joined, cap, parent, children, depth, p2p_active, ws_direct_paused>>

\* 7. Viewer disconnects (`unregister`): detaches from parent, releases all children back to direct WS,
\*    scrubs stale `avoid` references, and recomputes depths.
Leave(n) ==
    /\ joined[n]
    /\ LET oldPar == parent[n]
           orphans == children[n]
           nextJoined == [joined EXCEPT ![n] = FALSE]
           nextParent == [x \in Nodes |->
               IF x = n \/ x \in orphans THEN 0 ELSE parent[x]]
           nextChildren == [x \in Nodes |->
               IF x = n THEN {}
               ELSE IF x = oldPar THEN children[x] \ {n}
               ELSE children[x]]
       IN
       /\ joined' = nextJoined
       /\ cap' = [cap EXCEPT ![n] = "none"]
       /\ parent' = nextParent
       /\ children' = nextChildren
       /\ p2p_active' = [x \in Nodes |->
            IF x = n \/ x \in orphans THEN FALSE ELSE p2p_active[x]]
       /\ ws_direct_paused' = [x \in Nodes |->
            IF x = n \/ x \in orphans THEN FALSE ELSE ws_direct_paused[x]]
       /\ parent_strikes' = [parent_strikes EXCEPT ![n] = 0]
       /\ avoid' = [x \in Nodes |-> IF x = n THEN {} ELSE avoid[x] \ {n}]
       /\ depth' = [x \in Nodes |-> IF nextJoined[x] THEN ChainDepth(x, nextParent) ELSE 0]
    /\ UNCHANGED hub_enabled

\* 8. Admin disables or re-enables P2P relay hub (`set_enabled`).
DisableHub ==
    /\ hub_enabled
    /\ hub_enabled' = FALSE
    /\ parent' = [n \in Nodes |-> 0]
    /\ children' = [n \in Nodes |-> {}]
    /\ depth' = [n \in Nodes |-> 0]
    /\ p2p_active' = [n \in Nodes |-> FALSE]
    /\ ws_direct_paused' = [n \in Nodes |-> FALSE]
    /\ parent_strikes' = [n \in Nodes |-> 0]
    /\ avoid' = [n \in Nodes |-> {}]
    /\ UNCHANGED <<joined, cap>>

EnableHub ==
    /\ ~hub_enabled
    /\ hub_enabled' = TRUE
    /\ UNCHANGED <<joined, cap, parent, children, depth, p2p_active, ws_direct_paused, parent_strikes, avoid>>

Next ==
    \/ \E n \in Nodes : Join(n)
    \/ \E n \in Nodes, c \in Caps : UpdateCaps(n, c)
    \/ \E cid \in Nodes, pid \in Nodes : RebalanceAttachSuccess(cid, pid)
    \/ \E cid \in Nodes, pid \in Nodes : RebalanceParentSigSaturated(cid, pid)
    \/ \E cid \in Nodes : ConfirmP2pActive(cid)
    \/ \E cid \in Nodes : FallbackToWsDirect(cid)
    \/ \E n \in Nodes : ExpireBackoff(n)
    \/ \E n \in Nodes : Leave(n)
    \/ DisableHub
    \/ EnableHub

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* P2P-1: Parent and child links are strictly symmetric and never reference unjoined nodes.
ParentChildSymmetric ==
    \A n \in Nodes :
        /\ (~joined[n] => parent[n] = 0 /\ children[n] = {} /\ ~p2p_active[n] /\ ~ws_direct_paused[n])
        /\ (parent[n] /= 0 =>
              /\ joined[n]
              /\ joined[parent[n]]
              /\ parent[n] /= n
              /\ n \in children[parent[n]])
        /\ (\A c \in children[n] : joined[c] /\ parent[c] = n)

\* P2P-2: Relay topology is strictly acyclic (a forest).
NoCycles ==
    \A n \in Nodes :
        parent[n] /= 0 => ~IsAncestor(n, parent[n], parent)

\* P2P-3: Depth never exceeds MaxDepth and always equals exact chain length to root.
DepthWithinMaxAndExact ==
    \A n \in Nodes :
        /\ depth[n] <= MaxDepth
        /\ (joined[n] => depth[n] = ChainDepth(n, parent))
        /\ (parent[n] /= 0 => depth[n] = depth[parent[n]] + 1)

\* P2P-4: Every node respects its capability-derived fanout cap.
FanoutWithinCap ==
    \A n \in Nodes :
        Cardinality(children[n]) <= MaxFanoutOf(cap[n])

\* P2P-5: Direct WS video is paused IF AND ONLY IF P2P is confirmed active,
\*        and a direct root / detached viewer NEVER has WS video paused.
DirectWsSafety ==
    \A n \in Nodes :
        /\ (ws_direct_paused[n] <=> p2p_active[n])
        /\ (parent[n] = 0 => ~ws_direct_paused[n])

\* P2P-6: Disabling the P2P hub leaves every viewer on direct WS with zero relay edges.
DisabledHubForcesAllDirect ==
    ~hub_enabled =>
        \A n \in Nodes :
            parent[n] = 0 /\ children[n] = {} /\ depth[n] = 0 /\ ~p2p_active[n] /\ ~ws_direct_paused[n]

\* P2P-7: Unsupported or priority-0 ("leaf") nodes NEVER hold relay children,
\*        and unsupported nodes NEVER hold a P2P parent.
NoRelayForIncapableNodes ==
    \A n \in Nodes :
        /\ (~CanRelay(n) => children[n] = {})
        /\ (~Supported(cap[n]) => parent[n] = 0)

=============================================================================
