# GOOSE Publisher - Architecture Documentation

## Overview

GOOSE Publisher is a desktop application built with **Tauri** framework that allows users to send PCAP (Packet Capture) files containing GOOSE (Generic Object Oriented Substation Event) protocol messages over the network. This is commonly used in power substation automation and IEC 61850 testing scenarios.

---

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           GOOSE PUBLISHER APPLICATION                        │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │                         FRONTEND (WebView)                             │ │
│  │  ┌──────────────────────────────────────────────────────────────────┐  │ │
│  │  │                     index.html + main.js                         │  │ │
│  │  │  ┌─────────────────┐    ┌─────────────────┐                      │  │ │
│  │  │  │  Browse PCAP    │    │   Send PCAP     │                      │  │ │
│  │  │  │    Button       │    │    Button       │                      │  │ │
│  │  │  └────────┬────────┘    └────────┬────────┘                      │  │ │
│  │  │           │                      │                               │  │ │
│  │  │           ▼                      ▼                               │  │ │
│  │  │  ┌─────────────────────────────────────────────────────────────┐ │  │ │
│  │  │  │              Tauri IPC (invoke commands)                    │ │  │ │
│  │  │  │         window.__TAURI__.core.invoke()                      │ │  │ │
│  │  │  └─────────────────────────────────────────────────────────────┘ │  │ │
│  │  └──────────────────────────────────────────────────────────────────┘  │ │
│  └────────────────────────────────────────────────────────────────────────┘ │
│                                      │                                       │
│                                      │ IPC Bridge                            │
│                                      ▼                                       │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │                      BACKEND (Rust/Tauri Core)                         │ │
│  │  ┌──────────────────────────────────────────────────────────────────┐  │ │
│  │  │                        lib.rs / main.rs                          │  │ │
│  │  │  ┌─────────────────────┐    ┌─────────────────────────────────┐  │  │ │
│  │  │  │   pick_pcap()       │    │      send_pcap()                │  │  │ │
│  │  │  │   Tauri Command     │    │      Tauri Command              │  │  │ │
│  │  │  │                     │    │                                 │  │  │ │
│  │  │  │  Opens file dialog  │    │  Executes native binary         │  │  │ │
│  │  │  │  Returns file path  │    │  with PCAP file path            │  │  │ │
│  │  │  └─────────────────────┘    └────────────┬────────────────────┘  │  │ │
│  │  └──────────────────────────────────────────┼────────────────────────┘  │ │
│  └─────────────────────────────────────────────┼────────────────────────────┘ │
│                                                │                              │
│                                                │ Process Execution            │
│                                                ▼                              │
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │                    NATIVE LAYER (C/pcap)                               │  │
│  │  ┌──────────────────────────────────────────────────────────────────┐  │  │
│  │  │                   pcap_sendqueue.c → pcap_sendqueue.exe          │  │  │
│  │  │                                                                  │  │  │
│  │  │    ┌─────────────┐    ┌─────────────┐    ┌─────────────────┐     │  │  │
│  │  │    │ Open PCAP   │───▶│ Read Packets│───▶│ Send via Npcap  │     │  │  │
│  │  │    │ File        │    │ from File   │    │ to Network      │     │  │  │
│  │  │    └─────────────┘    └─────────────┘    └────────┬────────┘     │  │  │
│  │  └──────────────────────────────────────────────────┼───────────────┘  │  │
│  └─────────────────────────────────────────────────────┼──────────────────┘  │
└────────────────────────────────────────────────────────┼─────────────────────┘
                                                         │
                                                         │ Raw Packets
                                                         ▼
                           ┌─────────────────────────────────────────────┐
                           │              NETWORK INTERFACE              │
                           │  ┌───────────────────────────────────────┐  │
                           │  │      Npcap Driver (Windows)           │  │
                           │  │      or libpcap (Linux/macOS)         │  │
                           │  └───────────────────────────────────────┘  │
                           │                     │                       │
                           │                     ▼                       │
                           │  ┌───────────────────────────────────────┐  │
                           │  │   Ethernet/Network Interface Card     │  │
                           │  │        (GOOSE Multicast Traffic)      │  │
                           │  └───────────────────────────────────────┘  │
                           └─────────────────────────────────────────────┘
```

---

## Component Breakdown

### 1. Frontend Layer (WebView)

| File | Purpose |
|------|---------|
| `src/index.html` | Main UI with Browse and Send buttons |
| `src/main.js` | JavaScript logic for Tauri command invocation |
| `src/styles.css` | Application styling |

**Responsibilities:**
- Provide user interface for file selection
- Display selected PCAP file path
- Trigger PCAP sending operation
- Show status/result messages

### 2. Backend Layer (Rust/Tauri)

| File | Purpose |
|------|---------|
| `src-tauri/src/lib.rs` | Tauri command handlers |
| `src-tauri/src/main.rs` | Application entry point |
| `src-tauri/tauri.conf.json` | Tauri configuration |

**Tauri Commands:**
- `pick_pcap()` - Opens native file dialog to select PCAP files
- `send_pcap(path)` - Executes the native pcap_sendqueue binary

### 3. Native Layer (C/Npcap)

| File | Purpose |
|------|---------|
| `native/pcap_sendqueue.c` | C program for raw packet transmission |
| `native/pcap_sendqueue.exe` | Compiled executable |

**Workflow:**
1. Receives PCAP file path as command-line argument
2. Opens and parses the PCAP file
3. Discovers available network interfaces
4. Sends each packet to the network using Npcap

---

## Data Flow

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│   User       │     │   Frontend   │     │   Backend    │     │   Native     │
│   Action     │     │   (WebView)  │     │   (Rust)     │     │   (C/pcap)   │
└──────┬───────┘     └──────┬───────┘     └──────┬───────┘     └──────┬───────┘
       │                    │                    │                    │
       │ Click Browse       │                    │                    │
       │───────────────────▶│                    │                    │
       │                    │ invoke("pick_pcap")│                    │
       │                    │───────────────────▶│                    │
       │                    │                    │ Open File Dialog   │
       │                    │                    │───────┐            │
       │                    │                    │       │            │
       │                    │◀───────────────────│◀──────┘            │
       │                    │   Return file path │                    │
       │◀───────────────────│                    │                    │
       │ Display path       │                    │                    │
       │                    │                    │                    │
       │ Click Send         │                    │                    │
       │───────────────────▶│                    │                    │
       │                    │invoke("send_pcap") │                    │
       │                    │───────────────────▶│                    │
       │                    │                    │ Execute binary     │
       │                    │                    │───────────────────▶│
       │                    │                    │                    │ Read PCAP
       │                    │                    │                    │────┐
       │                    │                    │                    │    │
       │                    │                    │                    │◀───┘
       │                    │                    │                    │ Send Packets
       │                    │                    │                    │────┐
       │                    │                    │                    │    │ ─▶ Network
       │                    │                    │◀───────────────────│◀───┘
       │                    │◀───────────────────│   Return status    │
       │◀───────────────────│   Display result   │                    │
       │                    │                    │                    │
       ▼                    ▼                    ▼                    ▼
```

---

## Technology Stack

| Layer | Technology | Purpose |
|-------|------------|---------|
| **UI Framework** | Tauri + WebView | Cross-platform desktop app |
| **Frontend** | Vanilla HTML/JS/CSS | Simple, lightweight UI |
| **Backend** | Rust | Safe, performant core logic |
| **IPC** | Tauri Commands | Frontend-Backend communication |
| **Packet Capture** | Npcap (Windows) | Raw network packet injection |
| **Native Code** | C | Direct pcap library access |

---

## GOOSE Protocol Context

**GOOSE (Generic Object Oriented Substation Event)** is defined in IEC 61850 standard for:
- Fast, reliable event transmission in power substations
- Multicast communication over Ethernet
- Time-critical protection and control applications

This application enables:
- **Testing** - Replay captured GOOSE traffic for testing IEDs (Intelligent Electronic Devices)
- **Simulation** - Simulate GOOSE publishers for development
- **Debugging** - Analyze and replay specific GOOSE sequences

---

## Build Requirements

### Prerequisites
- **Rust** - For Tauri backend
- **Node.js** - For frontend build tools
- **Npcap SDK** - For packet capture/sending on Windows
- **GCC/MinGW** - For compiling native C code

### Building Native Component
```bash
cd native
gcc -o pcap_sendqueue.exe pcap_sendqueue.c -I"C:\npcap-sdk\Include" -L"C:\npcap-sdk\Lib\x64" -lwpcap
```

### Building Application
```bash
npm run tauri build
```

---

## File Structure

```
goose-publisher-tauri/
├── package.json              # Node.js dependencies
├── README.md                 # Project readme
├── ARCHITECTURE.md           # This document
├── native/
│   ├── pcap_sendqueue.c      # Native packet sender source
│   └── pcap_sendqueue.exe    # Compiled native binary
├── src/
│   ├── index.html            # Main UI
│   ├── main.js               # Frontend logic
│   ├── styles.css            # Styling
│   └── assets/               # Static assets
└── src-tauri/
    ├── Cargo.toml            # Rust dependencies
    ├── tauri.conf.json       # Tauri configuration
    └── src/
        ├── lib.rs            # Tauri commands
        └── main.rs           # Entry point
```

---

## Security Considerations

- **Administrator Privileges** - Required for raw packet injection via Npcap
- **CSP Disabled** - Content Security Policy set to null for Tauri IPC
- **File Access** - Application can access local PCAP files selected by user

---

## Future Enhancements

- [ ] Network interface selection UI
- [ ] Real-time packet capture display
- [ ] GOOSE message editor/builder
- [ ] Scheduled/repeated transmission
- [ ] Multiple PCAP file queue
- [ ] Cross-platform support (Linux/macOS)
