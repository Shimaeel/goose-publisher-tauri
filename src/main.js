/**
 * @fileoverview GOOSE Publisher Tauri Application - Legacy Main Module
 * 
 * @description
 * This module provides a simplified PCAP replay interface for the GOOSE Publisher
 * application. It serves as a legacy/fallback UI component that offers basic
 * PCAP file selection and transmission capabilities.
 * 
 * **Note:** For full functionality including GOOSE Publish mode with IEC 61850
 * retransmission timing, use the main UI in `index.html`.
 * 
 * ## Features
 * - Native file picker for PCAP selection
 * - PCAP replay with configurable iterations
 * - Timestamp mode selection (current/original)
 * - Inter-iteration delay configuration
 * 
 * ## Architecture
 * ```
 * [main.js] → [Tauri IPC] → [Rust Backend] → [pcap_sendqueue.exe] → [Network]
 * ```
 * 
 * ## Dependencies
 * - Tauri v2 runtime (`window.__TAURI__.core`)
 * - Rust backend commands: `pick_pcap`, `send_pcap`
 * 
 * @author GOOSE Publisher Team
 * @version 1.0.0
 * @license MIT
 * @see {@link index.html} For the full-featured UI
 */

/**
 * Tauri IPC invoke function for calling Rust backend commands.
 * 
 * @description
 * Destructured from `window.__TAURI__.core`. Used to call Rust-defined
 * commands that are exposed via the `#[tauri::command]` attribute.
 * 
 * @type {Function}
 * @constant
 * 
 * @example
 * // Call a Rust command with arguments
 * const result = await invoke("command_name", { arg1: "value1" });
 * 
 * @example
 * // Call a Rust command without arguments
 * const path = await invoke("pick_pcap");
 */
const { invoke } = window.__TAURI__.core;

/**
 * Reference to the "Pick PCAP" button element.
 * 
 * @description
 * Initialized on DOMContentLoaded. Clicking this button triggers the
 * native file picker dialog to select a PCAP file.
 * 
 * @type {HTMLButtonElement|null}
 * @see pickPcap
 */
let pickBtn;

/**
 * Reference to the "Send PCAP" button element.
 * 
 * @description
 * Initialized on DOMContentLoaded. Clicking this button transmits
 * the selected PCAP file to the network interface.
 * 
 * @type {HTMLButtonElement|null}
 * @see sendPcap
 */
let sendBtn;

/**
 * Reference to the element displaying the selected PCAP file path.
 * 
 * @description
 * Updated with the full file path after successful PCAP selection.
 * Shows the user which file is currently selected for transmission.
 * 
 * @type {HTMLElement|null}
 */
let pcapPathEl;

/**
 * Stores the absolute path of the currently selected PCAP file.
 * 
 * @description
 * Set by `pickPcap()` after successful file selection.
 * Must be non-null before `sendPcap()` can transmit packets.
 * 
 * @type {string|null}
 * @default null
 * 
 * @example
 * // After file selection
 * selectedPcapPath = "C:\\Users\\admin\\captures\\GOOSE1.pcap"
 */
let selectedPcapPath = null;

/**
 * Initializes the application when the DOM is fully loaded.
 * 
 * @description
 * This initialization handler:
 * 1. Queries DOM for button and display elements
 * 2. Attaches click event listeners
 * 3. Sets up the UI interaction flow
 * 
 * @listens DOMContentLoaded
 * 
 * @example
 * // Automatic initialization - no manual call needed
 * // The event listener fires when the page loads:
 * // window.addEventListener("DOMContentLoaded", () => { ... });
 */
window.addEventListener("DOMContentLoaded", () => {
  pickBtn = document.getElementById("pick-pcap");
  sendBtn = document.getElementById("send-pcap");
  pcapPathEl = document.getElementById("pcap-path");

  pickBtn.addEventListener("click", pickPcap);
  sendBtn.addEventListener("click", sendPcap);
});

/**
 * Opens a native file dialog to select a PCAP file.
 * 
 * @description
 * Invokes the Tauri backend command `pick_pcap` which displays a native
 * OS file picker dialog filtered for `.pcap` and `.pcapng` files.
 * 
 * ## Behavior
 * - On success: Updates `selectedPcapPath` and displays the path in UI
 * - On cancel: No changes (path remains null or previous value)
 * - On error: Shows alert with error message
 * 
 * ## Backend Command
 * The `pick_pcap` Rust command uses `tauri_plugin_dialog` to show the
 * native file picker and returns the selected file path as a string.
 * 
 * @async
 * @function pickPcap
 * @returns {Promise<void>} Resolves when file selection completes or is cancelled
 * @throws {Error} If the file picker fails (e.g., permission denied)
 * 
 * @example
 * // Programmatic file selection
 * await pickPcap();
 * console.log(selectedPcapPath); // "C:\\captures\\test.pcap"
 * 
 * @example
 * // Typical usage - button click handler
 * pickBtn.addEventListener("click", pickPcap);
 */
async function pickPcap() {
  try {
    const path = await invoke("pick_pcap");
    if (path) {
      selectedPcapPath = path;
      pcapPathEl.textContent = path;
    }
  } catch (err) {
    alert("Failed to pick PCAP: " + err);
  }
}

/**
 * Sends the selected PCAP file to the network interface for replay.
 * 
 * @description
 * Reads user configuration from the UI and invokes the Tauri backend
 * command `send_pcap` to transmit GOOSE packets from the PCAP file.
 * 
 * ## Configuration Options
 * | Option | Source Element | Description |
 * |--------|---------------|-------------|
 * | Timestamp Mode | `input[name="timestamp"]` | "current" or "original" |
 * | Iterations | `#replay-count` | Number of times to replay (≥1) |
 * | Delay | `#replay-delay` | Seconds between iterations |
 * 
 * ## Timestamp Modes
 * - **"current"**: Updates all packet timestamps to current system time.
 *   Use this for live testing where packets should appear as "just sent".
 * - **"original"**: Preserves original PCAP timestamps with relative timing.
 *   Use this for exact replay of captured traffic.
 * 
 * ## Backend Flow
 * ```
 * send_pcap → pcap_sendqueue.exe → Npcap → Network Interface
 * ```
 * 
 * @async
 * @function sendPcap
 * @returns {Promise<void>} Resolves when transmission completes
 * @throws {Error} If no file is selected or transmission fails
 * 
 * @example
 * // Basic usage after file selection
 * selectedPcapPath = "C:\\captures\\GOOSE1.pcap";
 * await sendPcap(); // Sends with default options
 * 
 * @example
 * // The function reads these UI elements:
 * // <input type="radio" name="timestamp" value="current" checked>
 * // <input type="number" id="replay-count" value="5">
 * // <input type="number" id="replay-delay" value="0.5">
 * await sendPcap(); // Sends 5 times with 0.5s delay, current timestamps
 */
async function sendPcap() {
  if (!selectedPcapPath) {
    alert("Please select a PCAP file first");
    return;
  }

  // Read time mode (OLD vs CURRENT)
  const timestampMode = document.querySelector(
    'input[name="timestamp"]:checked'
  )?.value || "current";

  /** @type {boolean} Whether to use current system time for packet timestamps */
  const useCurrentTime = timestampMode === "current";

  // Replay options
  /** @type {number} Number of times to replay the PCAP */
  const iterations = parseInt(
    document.getElementById("replay-count")?.value ?? "1",
    10
  );

  /** @type {number} Delay in seconds between replay iterations */
  const delay = parseFloat(
    document.getElementById("replay-delay")?.value ?? "0"
  );

  if (iterations < 1) {
    alert("Replay count must be at least 1");
    return;
  }

  try {
    const result = await invoke("send_pcap", {
      path: selectedPcapPath,
      useCurrentTime: useCurrentTime,
      iterations: iterations,
      delay: delay
    });

    alert(result || "PCAP sent successfully");
  } catch (err) {
    alert("Failed to send PCAP: " + err);
  }
}
