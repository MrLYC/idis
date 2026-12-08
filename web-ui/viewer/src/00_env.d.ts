// Ambient browser & viewer domain types for idis Viewer (`web-ui/viewer/src/*.ts`).

interface ViewerAuthStatus {
  admin_logged_in: boolean;
  viewer_logged_in: boolean;
  viewer_enabled: boolean;
  debug_enabled?: boolean;
  debug_trace_active?: boolean;
  debug_logging_enabled?: boolean;
  web_screen_mode?: string;
  web_independent_screen?: boolean;
  supports_independent_web_screen?: boolean;
  viewer_is_preview?: boolean;
  can_switch_screen?: boolean;
  viewer_target_screen?: string | null;
  viewer_screen_label?: string | null;
  web_require_approval?: boolean;
  viewer_approved?: boolean;
  viewer_label?: string;
  viewer_fingerprint?: string;
  host_lock_disconnect_blocked?: boolean;
  [key: string]: any;
}

interface DocumentPictureInPicture {
  requestWindow(options?: { width?: number; height?: number }): Promise<Window>;
  readonly window: Window | null;
}

interface Window {
  ManagedMediaSource?: typeof MediaSource;
  documentPictureInPicture?: DocumentPictureInPicture;
  webkitAudioContext?: typeof AudioContext;
}

interface Document {
  webkitFullscreenElement?: Element | null;
  webkitExitFullscreen?: () => Promise<void> | void;
  webkitFullscreenEnabled?: boolean;
}

interface HTMLElement {
  webkitRequestFullscreen?: () => Promise<void> | void;
  _panZoomBound?: boolean;
}

interface HTMLVideoElement {
  webkitPresentationMode?: 'inline' | 'picture-in-picture' | 'fullscreen';
  webkitSupportsPresentationMode?: (mode: string) => boolean;
  webkitSetPresentationMode?: (mode: string) => void;
  webkitEnterFullscreen?: () => void;
  disablePictureInPicture?: boolean;
  disableRemotePlayback?: boolean;
  _msUrl?: string | null;
}

interface RTCPeerConnection {
  _pendingCandidates?: RTCIceCandidateInit[];
  _connectDeadline?: number;
  _disconnectGrace?: ReturnType<typeof setTimeout> | null;
}
