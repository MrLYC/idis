// macOS native Objective-C bridge root compilation unit.
// Modularized by subsystem into `.inc.m` units while keeping a single translation unit
// for cross-subsystem Clang Static Analyzer checks and zero duplicate-symbol risk.

#include "bridge_bonjour_display.inc.m"
#include "bridge_capture.inc.m"
#include "bridge_windows_clipboard.inc.m"
#include "bridge_input_sidecar.inc.m"
#include "bridge_topology_power.inc.m"
#include "bridge_annotation.inc.m"
#include "bridge_ddc.inc.m"
