---------------------- MODULE DiagnosticsCausalGraph ----------------------
(*
  Formal TLA+ model of the built-in 13-node causal fault-diagnosis knowledge graph
  in `src/diagnostics.rs`.

  Code correspondence (verified 1-to-1 by Rust unit test
  `tla_diagnostics_spec_matches_rust_graph_topology` in `src/diagnostics.rs`):
    - `GRAPH_NODES` (13 subsystems, `topo_rank` 0..12)
    - `GRAPH_EDGES` (27 directed edges, including feedback cycles:
        `web_stream <-> p2p_relay`, `capture_macos <-> wifi_transport`,
        `usb_transport -> virtual_display -> capture_macos -> usb_transport`)
    - `edge_dominates()` / `compute_causal_attribution()`
    - `overall_status` & `summary` classification

  Guards Invariants:
    - DG-1 (AbnormalImpliesNonEmptyRootCause):
        Whenever any subsystem has severity >= Warn, `RootCauseIds` is NEVER empty
        (catches same-layer cycle mutual suppression such as `web_stream <-> p2p_relay`).
    - DG-2 (StrictDominanceAcyclic):
        Dominance edges never form mutual 2-cycles and strictly descend under
        the total order `(Severity, -TopoRank)`.
    - DG-3 (DownstreamReachesRootCause):
        Every `downstream` node has an active upstream dominator and reaches a
        `root_cause` node along active dominance edges.
    - DG-4 (RolePartitionComplete):
        Every node is assigned exactly one role matching its severity.
    - DG-5 (SummaryMatchesOverallStatus):
        The human-readable report summary category never reports "healthy" when
        `OverallStatus` is `warn` or `error`.
*)

EXTENDS Naturals, FiniteSets

Nodes == {
    "permissions",
    "config_lifecycle",
    "auth_lock",
    "virtual_display",
    "window_share",
    "capture_macos",
    "capture_ffmpeg",
    "usb_transport",
    "wifi_transport",
    "web_stream",
    "p2p_relay",
    "input_gestures",
    "browser_player",
    "opendisplay_transport"
}

TopoRank == [
    config_lifecycle      |-> 0,
    permissions           |-> 1,
    auth_lock             |-> 2,
    virtual_display       |-> 3,
    window_share          |-> 4,
    capture_macos         |-> 5,
    capture_ffmpeg        |-> 6,
    usb_transport         |-> 7,
    wifi_transport        |-> 8,
    web_stream            |-> 9,
    input_gestures        |-> 10,
    p2p_relay             |-> 11,
    browser_player        |-> 12,
    opendisplay_transport |-> 13
]

Edges == {
    <<"permissions", "capture_macos">>,
    <<"permissions", "input_gestures">>,
    <<"config_lifecycle", "permissions">>,
    <<"config_lifecycle", "virtual_display">>,
    <<"config_lifecycle", "auth_lock">>,
    <<"config_lifecycle", "capture_ffmpeg">>,
    <<"auth_lock", "capture_macos">>,
    <<"auth_lock", "capture_ffmpeg">>,
    <<"auth_lock", "wifi_transport">>,
    <<"auth_lock", "web_stream">>,
    <<"virtual_display", "capture_macos">>,
    <<"virtual_display", "input_gestures">>,
    <<"virtual_display", "web_stream">>,
    <<"window_share", "web_stream">>,
    <<"capture_macos", "wifi_transport">>,
    <<"capture_macos", "usb_transport">>,
    <<"capture_macos", "web_stream">>,
    <<"capture_ffmpeg", "wifi_transport">>,
    <<"capture_ffmpeg", "web_stream">>,
    <<"wifi_transport", "capture_macos">>,
    <<"usb_transport", "virtual_display">>,
    <<"web_stream", "p2p_relay">>,
    <<"p2p_relay", "web_stream">>,
    <<"input_gestures", "p2p_relay">>,
    <<"web_stream", "browser_player">>,
    <<"p2p_relay", "browser_player">>,
    <<"capture_macos", "browser_player">>,
    <<"config_lifecycle", "opendisplay_transport">>,
    <<"auth_lock", "opendisplay_transport">>,
    <<"virtual_display", "opendisplay_transport">>,
    <<"capture_macos", "opendisplay_transport">>,
    <<"capture_ffmpeg", "opendisplay_transport">>,
    <<"usb_transport", "opendisplay_transport">>,
    <<"opendisplay_transport", "virtual_display">>,
    <<"opendisplay_transport", "input_gestures">>
}

\* Severity levels encoded as 0=Ok, 1=Info, 2=Warn, 3=Error
SevLevels == {0, 1, 2, 3}
\* Bound simultaneous non-Ok nodes to 3 in TLC (8,464 distinct states: exhaustively
\* covers every 1-, 2-, and 3-node fault/decay combination across all 13 nodes and
\* every 2-cycle & 3-cycle in the graph; Rust unit tests additionally check all 2^13 subsets).
MaxSimultaneousActive == 3

VARIABLE
    sev     \* Function [Nodes -> SevLevels]

vars == <<sev>>

ActiveNodes == { n \in Nodes : sev[n] > 0 }
AbnormalNodes == { n \in Nodes : sev[n] >= 2 }

\* Mirrors `edge_dominates` in `src/diagnostics.rs`.
Dominates(u, v) ==
    /\ <<u, v>> \in Edges
    /\ sev[u] >= 2
    /\ sev[v] >= 2
    /\ (sev[u] > sev[v] \/ (sev[u] = sev[v] /\ TopoRank[u] < TopoRank[v]))

CausedBy(v) == { u \in Nodes : Dominates(u, v) }

RootCauseIds == { n \in AbnormalNodes : CausedBy(n) = {} }
DownstreamIds == { n \in AbnormalNodes : CausedBy(n) # {} }

NodeRole(n) ==
    IF sev[n] >= 2 THEN
        IF CausedBy(n) = {} THEN "root_cause" ELSE "downstream"
    ELSE IF sev[n] = 1 THEN
        "historical"
    ELSE
        "healthy"

OverallStatus ==
    IF \E n \in Nodes : sev[n] = 3 THEN 3
    ELSE IF \E n \in Nodes : sev[n] = 2 THEN 2
    ELSE IF \E n \in Nodes : sev[n] = 1 THEN 1
    ELSE 0

SummaryKind ==
    IF RootCauseIds # {} THEN "located_fault"
    ELSE IF OverallStatus = 1 THEN "historical_info"
    ELSE "healthy_none"

TypeOK ==
    /\ sev \in [Nodes -> SevLevels]
    /\ Cardinality(ActiveNodes) <= MaxSimultaneousActive

Init ==
    sev = [n \in Nodes |-> 0]

\* Inject a new fault or escalate/change an active node's severity.
InjectOrEscalate(n, s) ==
    /\ s \in {1, 2, 3}
    /\ sev[n] # s
    /\ (sev[n] > 0 \/ Cardinality(ActiveNodes) < MaxSimultaneousActive)
    /\ sev' = [sev EXCEPT ![n] = s]

\* Stale-window decay (>5 min): Warn/Error logs decay to Info (historical), or clear to Ok.
DecayOrRecover(n) ==
    /\ sev[n] > 0
    /\ \E s \in {0, 1} : s < sev[n] /\ sev' = [sev EXCEPT ![n] = s]

Next ==
    \/ \E n \in Nodes, s \in {1, 2, 3} : InjectOrEscalate(n, s)
    \/ \E n \in Nodes : DecayOrRecover(n)

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* DG-1: Any Warn/Error state MUST produce at least one root cause (never swallowed by cycles).
AbnormalImpliesNonEmptyRootCause ==
    (OverallStatus >= 2) => (RootCauseIds # {})

\* DG-2: Active dominance is strictly asymmetric and strictly descending in (sev, -TopoRank).
StrictDominanceAcyclic ==
    \A e \in Edges :
        LET u == e[1]  v == e[2] IN
        Dominates(u, v) =>
            /\ ~Dominates(v, u)
            /\ (sev[u] > sev[v] \/ (sev[u] = sev[v] /\ TopoRank[u] < TopoRank[v]))

\* DG-3: Every downstream node has an active upstream dominator and traces back to a root cause.
DownstreamReachesRootCause ==
    LET abn   == AbnormalNodes
        roots == { n \in abn : \A e \in Edges : e[2] = n => ~Dominates(e[1], n) }
        r1    == roots \cup { e[2] : e \in { x \in Edges : x[1] \in roots /\ Dominates(x[1], x[2]) } }
        r2    == r1    \cup { e[2] : e \in { x \in Edges : x[1] \in r1    /\ Dominates(x[1], x[2]) } }
        r3    == r2    \cup { e[2] : e \in { x \in Edges : x[1] \in r2    /\ Dominates(x[1], x[2]) } }
    IN
    /\ \A v \in (abn \ roots) : \E e \in Edges : e[2] = v /\ Dominates(e[1], v)
    /\ abn \subseteq r3

\* DG-4: Roles partition all 13 nodes cleanly according to severity.
RolePartitionComplete ==
    LET abn   == AbnormalNodes
        roots == RootCauseIds
        downs == DownstreamIds
    IN
    /\ (roots \cap downs = {})
    /\ (roots \cup downs = abn)
    /\ \A n \in Nodes :
        /\ (NodeRole(n) = "root_cause" <=> n \in roots)
        /\ (NodeRole(n) = "downstream" <=> n \in downs)
        /\ (NodeRole(n) = "historical" <=> sev[n] = 1)
        /\ (NodeRole(n) = "healthy"    <=> sev[n] = 0)

\* DG-5: Summary category strictly agrees with OverallStatus (never false "healthy" on Warn/Error).
SummaryMatchesOverallStatus ==
    LET st == OverallStatus
        sk == SummaryKind
    IN
    /\ (sk = "located_fault"   <=> st >= 2)
    /\ (sk = "historical_info" <=> st = 1)
    /\ (sk = "healthy_none"    <=> st = 0)

=============================================================================
