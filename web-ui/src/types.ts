export interface AuthStatus {
  admin_logged_in: boolean;
  admin_auth_required: boolean;
  viewer_logged_in?: boolean;
  viewer_enabled?: boolean;
  viewer_is_preview?: boolean;
  max_web_viewers?: number;
  web_screen_mode?: WebScreenMode;
  supports_independent_web_screen?: boolean;
  debug_enabled?: boolean;
  debug_logging_enabled?: boolean;
  debug_trace_active?: boolean;
}

export type WebScreenMode = 'follow_ipad' | 'independent' | 'main';
export type IpadScreenMode = 'extend' | 'main';
export type LockAction = 'pause' | 'disconnect' | 'keep';
export type AbrSensitivity = 'conservative' | 'balanced' | 'aggressive';
export type GestureActionKind =
  | 'none'
  | 'toggle_pause'
  | 'disconnect'
  | 'toggle_input'
  | 'toggle_low_power'
  | 'cycle_preset'
  | 'apply_preset'
  | 'request_keyframe'
  | 'screenshot'
  | 'toggle_auto_screenshot'
  | 'lock_host'
  | 'close_web_sharing'
  | 'toggle_annotation'
  | 'clear_annotations'
  | 'toggle_privacy_blur'
  | 'identify_displays'
  | 'hotkey'
  | 'right_click'
  | 'scroll';

export interface GestureSlotConfig {
  kind: GestureActionKind;
  keys?: string;
  move_cursor_to_ipad?: boolean;
  preset?: string;
  use_ipad_screen?: boolean;
  delta?: number;
}

export interface GesturesConfig {
  enabled: boolean;
  edge_zone_pct: number;
  min_swipe_pct: number;
  move_cursor_on_hotkey: boolean;
  left_top_swipe_right: GestureSlotConfig;
  left_top_swipe_right_up?: GestureSlotConfig;
  left_top_swipe_right_down?: GestureSlotConfig;
  left_bottom_swipe_right: GestureSlotConfig;
  left_bottom_swipe_right_up?: GestureSlotConfig;
  left_bottom_swipe_right_down?: GestureSlotConfig;
  right_top_swipe_left: GestureSlotConfig;
  right_top_swipe_left_up?: GestureSlotConfig;
  right_top_swipe_left_down?: GestureSlotConfig;
  right_bottom_swipe_left: GestureSlotConfig;
  right_bottom_swipe_left_up?: GestureSlotConfig;
  right_bottom_swipe_left_down?: GestureSlotConfig;
}

export interface LastGestureInfo {
  slot: string;
  slot_label?: string;
  action: string;
  peer?: string;
  detail?: string;
  blocked_reason?: string;
  triggered_at_unix_ms?: number;
  ts_unix?: number;
  ok?: boolean;
}

export interface HostCapabilities {
  screen_recording_permission_required?: boolean;
  screen_recording_granted?: boolean;
  accessibility_permission_required?: boolean;
  accessibility_granted?: boolean;
  virtual_display?: boolean;
  live_abr_quality?: boolean;
  hidpi?: boolean;
  secure_desktop_capture?: boolean;
  windows_service_mode?: boolean;
  screen_lock_detection?: boolean;
  input_injection?: boolean;
  input_injection_backend?: string;
  input_injection_note?: string;
  ffmpeg_available?: boolean;
  ffmpeg_resolved_path?: string;
  sidecar_touch?: boolean;
  [key: string]: unknown;
}

export interface CaptureErrorInfo {
  code?: string;
  message?: string;
  ts_unix?: number;
}

export interface HostInfo {
  host_name?: string;
  os: string;
  arch: string;
  version: string;
  mode?: string;
  fps?: number;
  bitrate_mbps?: number;
  wifi?: boolean;
  usb?: boolean;
  idle_exit_secs?: number;
  uptime_secs: number;
  config_path?: string | null;
  trusted_store?: string | null;
  trust_path?: string | null;
  executable_path?: string | null;
  config_corrupt?: boolean;
  config_parse_error?: string | null;
  debug_enabled?: boolean;
  debug_logging_enabled?: boolean;
  debug_trace_active?: boolean;
  supports_hidpi?: boolean;
  supports_virtual_display?: boolean;
  supports_independent_web_screen?: boolean;
  supports_window_capture?: boolean;
  capabilities?: HostCapabilities;
  last_capture_error?: CaptureErrorInfo | null;
}

export interface ConnectionInfo {
  lan_ips?: string[];
  primary_ip?: string | null;
  wifi_enabled?: boolean;
  wifi_telemetry_port?: number;
  wifi_data_port?: number;
  wifi_tcp_port?: number;
  wifi_udp_port?: number;
  wifi_endpoints?: string[];
  wifi_qr_svg?: string | null;
  web_bind?: string;
  web_localhost_only?: boolean;
  web_admin_urls?: string[];
  web_viewer_bind?: string | null;
  web_viewer_port?: number | null;
  viewer_port?: number | null;
  web_viewer_listening?: boolean;
  viewer_listener_active?: boolean;
  web_viewer_urls?: string[];
  web_urls?: string[];
  web_viewer_qr_svg?: string | null;
  web_viewer_token_urls?: string[];
  web_viewer_token_qr_svg?: string | null;
  port_idle_close_secs?: number;
  dynamic_port_min?: number;
  dynamic_port_max?: number;
  wifi_idle_remaining_secs?: number | null;
  web_viewer_idle_remaining_secs?: number | null;
  tls_enabled?: boolean;
  tls_mode?: 'none' | 'custom' | 'tailscale' | string;
  tls_dns_name?: string | null;
}

export interface VideoSettings {
  width: number;
  height: number;
  fps: number;
  bitrate_mbps: number;
  hidpi: number;
  max_pixel_edge: number;
  integer_scale: boolean;
  adaptive_quality: boolean;
  abr_sensitivity: AbrSensitivity;
  half_fps_when_unfocused: boolean;
  web_width: number;
  web_height: number;
  web_fps: number;
  web_bitrate_mbps: number;
  web_hidpi: number;
  web_max_pixel_edge: number;
}

export type PowerSourceKind = 'ac_power' | 'battery' | 'unknown';

export interface PowerPolicyConfig {
  enabled: boolean;
  toggle_ipad_wifi: boolean;
  toggle_web_sharing: boolean;
  auto_low_power?: boolean;
}

export interface HostHudConfig {
  show_osd: boolean;
  show_share_badge: boolean;
  show_click_ripples: boolean;
}

export interface LowPowerConfig {
  pause_web_sharing: boolean;
  disable_p2p: boolean;
  pause_auto_screenshot: boolean;
  trusted_devices_only: boolean;
  allow_display_sleep: boolean;
  hardware_power_efficiency: boolean;
  idle_cursor_backoff: boolean;
  apply_low_power_polling: boolean;
  override_video: boolean;
  fps: number;
  bitrate_mbps: number;
  hidpi: number;
  max_pixel_edge: number;
  polling: PollingConfig;
}

export interface HostPowerStatusSnapshot {
  supported: boolean;
  has_battery: boolean;
  source: PowerSourceKind;
  is_charging: boolean;
  battery_percent?: number | null;
  last_action?: string | null;
  last_transition_unix?: number | null;
}

export interface PollingConfig {
  main_loop_ms: number;
  cursor_poll_ms: number;
  usb_retry_ms: number;
  admin_poll_ms: number;
}

export interface InputStats {
  received?: number;
  injected?: number;
  dropped_view_only?: number;
  dropped_locked?: number;
  dropped_no_permission?: number;
  decode_errors?: number;
  gestures_triggered?: number;
}

export interface WindowMaskTarget {
  app: string;
  title?: string | null;
}

export type WindowMaskStyle = 'frosted' | 'frosted_light' | 'frosted_heavy' | 'solid';

export interface WindowMaskGroup {
  id: string;
  name: string;
  enabled: boolean;
  label?: string | null;
  targets: WindowMaskTarget[];
}

export interface AdminSettings {
  allow_input: boolean;
  allow_annotations?: boolean;
  annotation_require_approval?: boolean;
  web_control_toggle_hotkey?: string;
  exit_annotation_hotkey?: string;
  hotkey_record_cancel_key?: string;
  global_hotkeys?: GlobalHotkeyEntry[];
  global_hotkeys_supported?: boolean;
  last_hotkey?: LastHotkeyInfo | null;
  client_cursor: boolean;
  sidecar_touch?: boolean;
  web_client_cursor?: boolean;
  input_stats?: InputStats;
  gestures?: GesturesConfig;
  screenshot_dir?: string;
  default_screenshot_dir?: string;
  last_gesture?: LastGestureInfo | null;
  wifi_enabled?: boolean;
  port_idle_close_secs: number;
  dynamic_port_min?: number;
  dynamic_port_max?: number;
  wifi_send_timeout_secs?: number;
  trust_ttl_hours: number;
  trust_cleanup_mins: number;
  admin_cookie_ttl_hours?: number;
  auth_fail_cooldown_secs?: number;
  auth_fail_max_attempts?: number;
  tls_allow_http?: boolean;
  max_extended_screens: number;
  active_extended_screens?: number;
  max_web_viewers: number;
  active_web_viewers?: number;
  auto_max_in_flight: boolean;
  max_in_flight: number;
  total_screen_connections?: number;
  view_token_enabled?: boolean;
  view_token?: string | null;
  web_independent_screen?: boolean;
  ipad_screen_mode?: IpadScreenMode;
  ipad_mirror_screen?: string;
  web_screen_mode?: WebScreenMode;
  web_mirror_screen?: string;
  web_require_approval?: boolean;
  lock_action_ipad?: LockAction;
  lock_action_web?: LockAction;
  lock_delay_secs?: number;
  auto_lock_on_disconnect_secs?: number;
  auto_lock_remaining_secs?: number | null;
  host_screen_locked?: boolean;
  host_lock_enforced?: boolean;
  host_lock_paused_ipad?: boolean;
  host_lock_paused_web?: boolean;
  p2p_relay_enabled?: boolean;
  low_power: boolean;
  host_hud?: HostHudConfig;
  privacy_blur_enabled?: boolean;
  privacy_blurred_windows?: number[];
  window_mask_label?: string;
  window_mask_style?: WindowMaskStyle;
  window_mask_color?: string;
  window_mask_groups?: WindowMaskGroup[];
  power_policy?: PowerPolicyConfig;
  low_power_policy?: LowPowerConfig;
  polling?: PollingConfig;
  ffmpeg_path?: string;
}

export interface WebScreenSnapshot {
  mode: WebScreenMode;
  independent: boolean;
  supported: boolean;
  active: boolean;
  source: string;
  width: number;
  height: number;
  logical_width: number;
  logical_height: number;
  hidpi: number;
}

export interface WebP2pSummary {
  enabled?: boolean;
  p2p_viewers?: number;
  direct_viewers?: number;
  total_viewers?: number;
  bandwidth_saved_pct?: number;
  mux_hits?: number;
  mux_misses?: number;
  inactive_reason?: string | null;
}

export interface ScreenOption {
  id: string;
  kind: string;
  name: string;
  width: number;
  height: number;
  x?: number;
  y?: number;
  display_id?: number;
  is_main?: boolean;
  device_fingerprint?: string | null;
}

export interface VirtualDisplayInfo {
  id: number;
  name: string;
  width: number;
  height: number;
  serial_num?: number;
  display_id: number;
  active?: boolean;
}

export interface ShareableWindowInfo {
  id: number;
  app: string;
  title: string;
  width: number;
  height: number;
  on_screen: boolean;
  privacy_blurred?: boolean;
}

export interface SessionInfo {
  id?: number;
  key: string;
  name?: string;
  model?: string;
  transport: string;
  fingerprint?: string | null;
  authorized: boolean;
  awaiting_confirm?: boolean;
  streaming: boolean;
  stream_paused?: boolean;
  paused?: boolean;
  width?: number;
  height?: number;
  logical_width?: number;
  logical_height?: number;
  native_width?: number;
  native_height?: number;
  hidpi?: number;
  is_pixel_exact?: boolean;
  in_flight?: number;
  max_in_flight?: number;
  dropped_frames?: number;
  auto_max_in_flight?: boolean;
  udp_cursor?: boolean;
  idle_secs?: number;
  rtt_ms?: number | null;
  actual_fps?: number;
  actual_bitrate_kbps?: number;
  target_screen?: string | null;
  screen_label?: string | null;
  annotation_color?: string | null;
  annotation_draw_mode?: boolean;
  annotation_strokes?: number;
  abr?: {
    enabled?: boolean;
    tier?: number;
    scale_pct?: number;
    target_fps?: number;
    target_bitrate_mbps?: number;
    rtt_ms?: number | null;
    unfocused_fps_halved?: boolean;
  };
  abr_tier?: number;
  abr_target_fps?: number;
  abr_target_bitrate_mbps?: number;
}

export interface WebViewerInfo {
  id: number;
  peer: string;
  fingerprint?: string | null;
  label?: string | null;
  annotation_color?: string | null;
  connected_secs: number;
  target_screen?: string | null;
  screen_label?: string | null;
  can_control?: boolean;
  can_annotate?: boolean;
  annotation_requested?: boolean;
  annotation_strokes?: number;
  is_preview_only?: boolean;
  p2p_active?: boolean;
  p2p_parent_id?: number | null;
  p2p_children?: number;
  p2p_supported?: boolean;
  p2p_can_relay?: boolean;
  p2p_fallback_reason?: string | null;
}

export interface PendingApproval {
  id: number;
  kind?: string;
  transport?: string;
  is_web?: boolean;
  is_usb?: boolean;
  peer?: string;
  addr?: string;
  name?: string;
  model?: string;
  fingerprint?: string;
  waiting_secs?: number;
  remaining_secs?: number;
}

export interface TrustedDevice {
  fingerprint: string;
  name: string;
  model: string;
  is_web?: boolean;
  auto_web_control?: boolean;
  connected?: boolean;
  active_connections?: number;
  trusted_at?: number;
  last_seen_at?: number;
  last_connected_at?: number;
  expires_at?: number | null;
  width?: number | null;
  height?: number | null;
  fps?: number | null;
  bitrate_mbps?: number | null;
  hidpi?: number | null;
  max_pixel_edge?: number | null;
  adaptive_quality?: boolean | null;
}

export interface ConfigPreset {
  name: string;
  ipad: {
    fps: number;
    bitrate_mbps: number;
    hidpi: number;
    width?: number;
    height?: number;
    max_pixel_edge?: number;
    adaptive_quality?: boolean;
  };
  max_web_viewers: number;
  polling: PollingConfig;
  low_power: boolean;
  allow_input: boolean;
  allow_annotations?: boolean;
  annotation_require_approval?: boolean;
  web_control_toggle_hotkey?: string;
  exit_annotation_hotkey?: string;
  global_hotkeys?: GlobalHotkeyEntry[];
  global_hotkeys_supported?: boolean;
  last_hotkey?: LastHotkeyInfo | null;
}

export interface AutoScreenshotStatus {
  running: boolean;
  mode: 'interval' | 'on_change';
  screen_id: string;
  interval_secs: number;
  min_change_percent?: number;
  last_change_percent?: number | null;
  duration_secs: number;
  max_count: number;
  stop_on_lock: boolean;
  stop_on_screen_gone: boolean;
  captured_count?: number;
  saved_count?: number;
  skipped_unchanged?: number;
  waiting_for_change?: boolean;
  started_unix?: number;
  started_at_unix?: number;
  remaining_secs?: number | null;
  stop_reason?: string | null;
  last_error?: string | null;
  last_saved_path?: string | null;
  last_file?: string | null;
  output_dir?: string;
}

export interface LogEntry {
  ts?: number;
  time?: string;
  level?: string;
  target?: string;
  event_id?: string;
  message?: string;
}

export interface CliConfigInfo {
  mode?: string;
  wifi?: boolean;
  no_usb?: boolean;
  no_bonjour?: boolean;
  bind_addr?: string;
  telemetry_port?: number;
  data_port?: number;
  host_name?: string;
  display_id?: number;
  client_cursor?: boolean;
  sidecar_touch?: boolean;
  web_client_cursor?: boolean;
  abr_sensitivity?: string;
  half_fps_when_unfocused?: boolean;
  web_screen_mode?: string;
  web_require_approval?: boolean;
  trust_ttl_hours?: number;
  trust_cleanup_mins?: number;
  admin_cookie_ttl_hours?: number;
  tls_allow_http?: boolean;
  ping_timeout_secs?: number;
  idle_exit_secs?: number;
  port_idle_close_secs?: number;
  dynamic_port_min?: number;
  dynamic_port_max?: number;
  wifi_send_timeout_secs?: number;
  require_usb_confirm?: boolean;
  low_power?: boolean;
  auto_accept?: boolean;
  no_confirm?: boolean;
  web_bind?: string;
  web_width?: number;
  web_height?: number;
  web_fps?: number;
  web_bitrate_mbps?: number;
  web_hidpi?: number;
  web_max_pixel_edge?: number;
  qr?: boolean;
  debug?: boolean;
  all_intra?: boolean;
  allow_ips?: string[];
  allow_fingerprints?: string[];
  use_system_proxy?: boolean;
  ffmpeg_path?: string;
  has_explicit_admin_token?: boolean;
}

export interface AnnotationHostDrawState {
  screen_id: string;
  display_id: number;
  color: string;
  width: number;
  laser: boolean;
}

export interface AnnotationScreenSummary {
  screen_id: string;
  stroke_count: number;
  laser_count: number;
}

export type GlobalHotkeyActionKind =
  | 'toggle_host_draw'
  | 'toggle_annotations_enabled'
  | 'clear_all_annotations'
  | 'toggle_pause'
  | 'disconnect'
  | 'toggle_input'
  | 'toggle_low_power'
  | 'cycle_preset'
  | 'apply_preset'
  | 'request_keyframe'
  | 'screenshot'
  | 'toggle_auto_screenshot'
  | 'lock_host'
  | 'close_web_sharing'
  | 'toggle_annotation'
  | 'clear_annotations'
  | 'toggle_privacy_blur'
  | 'identify_displays'
  | 'show_screen_status'
  | 'show_web_qr'
  | 'approve_pending_once'
  | 'deny_pending_request'
  | 'undo_last_annotation'
  | 'toggle_pause_web_viewers'
  | 'revoke_active_web_controller'
  | 'toggle_wifi_port'
  | 'claim_display'
  | 'switch_display_to_peer'
  | 'cycle_display_host'
  | 'hotkey'
  | 'right_click'
  | 'scroll';

export interface GlobalHotkeyAction {
  kind: GlobalHotkeyActionKind;
  preset?: string;
  use_ipad_screen?: boolean;
  keys?: string;
  move_cursor_to_ipad?: boolean;
  delta?: number;
  input_code?: number;
  peer_id?: string;
}

export interface GlobalHotkeyEntry {
  id: string;
  enabled: boolean;
  keys: string;
  action: GlobalHotkeyAction;
}

export interface LastHotkeyInfo {
  id: string;
  keys: string;
  action: string;
  detail?: string | null;
  blocked_reason?: string | null;
  triggered_at_unix_ms: number;
  ok: boolean;
}

export interface AnnotationAdminSnapshot {
  enabled: boolean;
  require_approval?: boolean;
  exit_hotkey?: string;
  native_overlay_supported: boolean;
  host_hotkeys_supported?: boolean;
  host_brush_color?: string;
  host_brush_laser?: boolean;
  host_draw?: AnnotationHostDrawState | null;
  screens: AnnotationScreenSummary[];
  total_strokes: number;
  palette: string[];
  palette_names?: string[];
}

export interface PhysicalMonitorInfo {
  index: number;
  id: string;
  name: string;
  ddc_supported: boolean;
  current_input?: number | null;
  current_input_label: string;
}

export interface DiscoveredPeer {
  node_id: string;
  name: string;
  os: string;
  version: string;
  endpoints: string[];
  ddc_supported: boolean;
  last_seen_unix: number;
}

export interface PendingPeerPairRequest {
  request_id: string;
  requester_node_id: string;
  requester_name: string;
  requester_os: string;
  requester_endpoints: string[];
  verify_code: string;
  remote_ip: string;
  created_at_unix: number;
}

export interface OutgoingPairAttempt {
  request_id: string;
  target_endpoint: string;
  target_name: string;
  verify_code: string;
  status: string;
  detail?: string | null;
  started_at_unix: number;
}

export interface PairedPeerInfo {
  node_id: string;
  name: string;
  os: string;
  endpoints: string[];
  input_code: number;
  input_label: string;
  paired_at_unix: number;
  online: boolean;
  last_seen_unix: number;
  host_locked: boolean;
  version: string;
  monitors: PhysicalMonitorInfo[];
  last_error?: string | null;
}

export interface PeerMessageRecord {
  id: number;
  from_node_id: string;
  from_name: string;
  title: string;
  message: string;
  received_at_unix: number;
}

export interface DisplaySwitchRecord {
  action: string;
  target: string;
  input_code: number;
  input_label: string;
  ok: boolean;
  detail: string;
  at_unix: number;
}

export interface ClusterState {
  enabled: boolean;
  node_id: string;
  discovery_enabled: boolean;
  allow_insecure_peer_tls: boolean;
  local_input_code: number;
  local_input_label: string;
  monitor_match: string;
  auto_claim_on_wake: boolean;
  auto_claim_on_unlock: boolean;
  auto_claim_peer_id: string;
  local_monitors: PhysicalMonitorInfo[];
  discovered_peers: DiscoveredPeer[];
  pending_pair_requests: PendingPeerPairRequest[];
  outgoing_pairs: OutgoingPairAttempt[];
  peers: PairedPeerInfo[];
  recent_messages: PeerMessageRecord[];
  last_display_switch?: DisplaySwitchRecord | null;
}

export interface AdminState {
  host: HostInfo;
  connection: ConnectionInfo;
  video: VideoSettings;
  settings: AdminSettings;
  power_status?: HostPowerStatusSnapshot;
  annotations?: AnnotationAdminSnapshot;
  polling: PollingConfig;
  web_screen: WebScreenSnapshot;
  web_p2p: WebP2pSummary;
  cli_config?: CliConfigInfo;
  sessions: SessionInfo[];
  web_viewers: WebViewerInfo[];
  pending_approvals: PendingApproval[];
  trusted_devices: TrustedDevice[];
  active_preset?: string | null;
  presets: ConfigPreset[];
  builtin_presets: ConfigPreset[];
  virtual_displays: VirtualDisplayInfo[];
  screens: ScreenOption[];
  windows: ShareableWindowInfo[];
  auto_screenshot: AutoScreenshotStatus;
  gestures?: GesturesConfig;
  cluster?: ClusterState;
  logs: (LogEntry | string)[];
}

export type DiagnosticSeverity = 'ok' | 'info' | 'warn' | 'error';

export type DiagnosticSymptom =
  | 'auto'
  | 'black_screen'
  | 'lag_stutter'
  | 'cannot_connect'
  | 'input_failed'
  | 'window_or_vd';

export interface ClientDiagnosticEvent {
  ts_ms: number;
  kind: string;
  summary: string;
  detail: string;
}

export interface DiagnosticEvidence {
  kind: 'live_state' | 'recent_log' | 'history_log' | 'trace_event' | 'client_event';
  severity: DiagnosticSeverity;
  event_id?: string;
  summary: string;
  detail: string;
  remediation: string;
  source_hint: string;
  count: number;
}

export interface ReleaseNoteEntry {
  version: string;
  tag: string;
  title: string;
  published_at: string;
  url: string;
  notes: string;
}

export interface SystemOpStatus {
  op_state: 'idle' | 'checking' | 'updating' | 'restarting' | 'done' | 'error';
  message: string;
  last_error?: string | null;
  current_version: string;
  latest_version?: string | null;
  update_available: boolean;
  release_url?: string | null;
  release_notes?: string | null;
  published_at?: string | null;
  recent_releases?: ReleaseNoteEntry[];
  mise_managed: boolean;
  mise_tool?: string | null;
  daemon_installed: boolean;
  daemon_manager: string;
  daemon_label: string;
  macos_tcc_stable?: boolean | null;
  macos_codesign_summary?: string | null;
  checked_at?: number | null;
  updated_at?: number;
}

export interface DiagnosticNodeResult {
  id: string;
  label: string;
  short_label: string;
  layer: number;
  status: DiagnosticSeverity;
  role: 'root_cause' | 'downstream' | 'historical' | 'healthy';
  score: number;
  symptom_relevant: boolean;
  caused_by: string[];
  source_files: string[];
  remediation: string;
  evidence: DiagnosticEvidence[];
}

export interface DiagnosticEdgeResult {
  from: string;
  to: string;
  reason: string;
  active: boolean;
}

export interface TuningChange {
  key: string;
  label: string;
  current: string;
  recommended: string;
  reason: string;
}

export interface TuningRecommendation {
  category: 'resolution_mismatch' | 'client_decode_slow' | 'network_congestion' | 'browser_decode_pressure' | string;
  title: string;
  summary: string;
  changes: TuningChange[];
  settings_patch: Record<string, unknown>;
}

export interface DiagnosticReport {
  generated_at: number;
  symptom: DiagnosticSymptom;
  symptom_label: string;
  overall_status: DiagnosticSeverity;
  summary: string;
  root_cause_ids: string[];
  downstream_ids: string[];
  nodes: DiagnosticNodeResult[];
  edges: DiagnosticEdgeResult[];
  analyzed_log_count: number;
  analyzed_event_count: number;
  analyzed_client_event_count?: number;
  has_crash_record?: boolean;
  recent_window_secs: number;
  recommended_tuning?: TuningRecommendation[];
  feedback_markdown: string;
  issue_title: string;
  issue_url: string;
}
