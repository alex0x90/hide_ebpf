# eBPF File Hider

A Linux eBPF CO-RE (Compile Once, Run Everywhere) program that hides specified files from directory listings by hooking the `getdents64` syscall.

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              USER SPACE                                     │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌──────────────────┐         ┌──────────────────────────────────────────┐  │
│  │   User Process   │         │        filter_getdents64_loader          │  │
│  │    (ls, find)    │         │                                          │  │
│  │                  │         │  1. Load BPF program                     │  │
│  │  ls -la /dir ────┼─────┐   │  2. Populate hidden_files map            │  │
│  │                  │     │   │  3. Attach to syscall                    │  │
│  │  ◄── filtered ───┼──┐  │   │  4. Poll perf events                     │  │
│  │      results     │  │  │   │                                          │  │
│  └──────────────────┘  │  │   └──────────────────────────────────────────┘  │
│                        │  │                      │                          │
├────────────────────────┼──┼──────────────────────┼──────────────────────────┤
│                        │  │    KERNEL SPACE      │                          │
├────────────────────────┼──┼──────────────────────┼──────────────────────────┤
│                        │  │                      │                          │
│                        │  │                      ▼                          │
│                        │  │   ┌──────────────────────────────────────────┐  │
│                        │  │   │           BPF Maps (Shared Memory)       │  │
│                        │  │   │  ┌────────────────┐ ┌─────────────────┐  │  │
│                        │  │   │  │  hidden_files  │ │    data_map     │  │  │
│                        │  │   │  │  (hash map)    │ │   (hash map)    │  │  │
│                        │  │   │  │                │ │                 │  │  │
│                        │  │   │  │ "ctf.txt" → 1  │ │ tid → {dirp,    │  │  │
│                        │  │   │  │ "secret" → 1   │ │        count}   │  │  │
│                        │  │   │  └────────────────┘ └─────────────────┘  │  │
│                        │  │   │  ┌────────────────┐ ┌─────────────────┐  │  │
│                        │  │   │  │    events      │ │    name_buf     │  │  │
│                        │  │   │  │ (perf array)   │ │  (per-cpu arr)  │  │  │
│                        │  │   │  └───────┬────────┘ └─────────────────┘  │  │
│                        │  │   └──────────┼───────────────────────────────┘  │
│                        │  │              │                                  │
│  ┌─────────────────────┼──┼──────────────┼───────────────────────────────┐  │
│  │                     │  │              │    eBPF Programs              │  │
│  │                     │  │              │                               │  │
│  │   getdents64()      │  │              │  ┌─────────────────────────┐  │  │
│  │   syscall ──────────┼──┼──────────────┼─►│  kprobe: entry hook     │  │  │
│  │                     │  │              │  │  - Save dirp pointer    │  │  │
│  │                     │  │              │  │  - Store in data_map    │  │  │
│  │                     │  │              │  └───────────┬─────────────┘  │  │
│  │                     │  │              │              │                │  │
│  │   ┌─────────────┐   │  │              │              ▼                │  │
│  │   │   VFS       │   │  │              │  ┌─────────────────────────┐  │  │
│  │   │  iterate    │   │  │              │  │  Kernel fills buffer    │  │  │
│  │   │  directory  │   │  │              │  │  with directory entries │  │  │
│  │   └─────────────┘   │  │              │  └───────────┬─────────────┘  │  │
│  │                     │  │              │              │                │  │
│  │                     │  │              │              ▼                │  │
│  │   syscall ◄─────────┼──┼──────────────┼──┌─────────────────────────┐  │  │
│  │   return            │  │              │  │  kretprobe: exit hook   │  │  │
│  │                     │  │              │  │  - Scan entries         │  │  │
│  │    (modified        │  │              │  │  - Check hidden_files   │  │  │
│  │     buffer)         │  │              │  │  - Modify d_reclen      │──┼──┘
│  │                     │  │              │  │  - Send perf event      │  │
│  │                     │  │              │  └─────────────────────────┘  │
│  └─────────────────────┴──┴──────────────┴───────────────────────────────┘  │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## File Hiding Mechanism

The program uses a clever technique to hide files by manipulating the `linux_dirent64` structure:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    BEFORE: Original Directory Buffer                        │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Entry 1 (.)         Entry 2 (..)        Entry 3 (ctf.txt)   Entry 4 (x.c) │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌───────────┐ │
│  │ d_ino        │    │ d_ino        │    │ d_ino        │    │ d_ino     │ │
│  │ d_off        │    │ d_off        │    │ d_off        │    │ d_off     │ │
│  │ d_reclen: 24 │───►│ d_reclen: 24 │───►│ d_reclen: 32 │───►│ d_reclen  │ │
│  │ d_type       │    │ d_type       │    │ d_type       │    │ d_type    │ │
│  │ d_name: "."  │    │ d_name: ".." │    │ d_name:      │    │ d_name:   │ │
│  │              │    │              │    │ "ctf.txt"    │    │ "x.c"     │ │
│  └──────────────┘    └──────────────┘    └──────────────┘    └───────────┘ │
│        │                   │                   │                   │       │
│        └───────24──────────┴────────24─────────┴─────────32────────┘       │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│                    AFTER: Modified Directory Buffer                         │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Entry 1 (.)         Entry 2 (..)                           Entry 4 (x.c)  │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌───────────┐ │
│  │ d_ino        │    │ d_ino        │    │ (skipped)    │    │ d_ino     │ │
│  │ d_off        │    │ d_off        │    │              │    │ d_off     │ │
│  │ d_reclen: 24 │───►│ d_reclen: 56 │────┼──────────────┼───►│ d_reclen  │ │
│  │ d_type       │    │ d_type       │    │              │    │ d_type    │ │
│  │ d_name: "."  │    │ d_name: ".." │    │              │    │ d_name:   │ │
│  │              │    │              │    │              │    │ "x.c"     │ │
│  └──────────────┘    └──────────────┘    └──────────────┘    └───────────┘ │
│        │                   │                                       │       │
│        └───────24──────────┴────────────────56─────────────────────┘       │
│                                                                             │
│  The d_reclen of Entry 2 is changed from 24 to 56 (24 + 32)                │
│  This causes programs reading the buffer to skip Entry 3 entirely!         │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Data Flow Sequence

```
┌──────────┐     ┌─────────┐     ┌──────────────┐     ┌─────────────┐
│  User    │     │ Kernel  │     │ BPF Program  │     │   Loader    │
│ Process  │     │         │     │              │     │             │
└────┬─────┘     └────┬────┘     └──────┬───────┘     └──────┬──────┘
     │                │                 │                    │
     │                │                 │    Load & Attach   │
     │                │                 │◄───────────────────│
     │                │                 │                    │
     │                │                 │   Add files to     │
     │                │                 │   hidden_files map │
     │                │                 │◄───────────────────│
     │                │                 │                    │
     │  getdents64()  │                 │                    │
     │───────────────►│                 │                    │
     │                │  kprobe entry   │                    │
     │                │────────────────►│                    │
     │                │                 │                    │
     │                │                 │ Save buffer addr   │
     │                │                 │ to data_map        │
     │                │◄────────────────│                    │
     │                │                 │                    │
     │                │ Fill buffer     │                    │
     │                │ with entries    │                    │
     │                │                 │                    │
     │                │  kretprobe exit │                    │
     │                │────────────────►│                    │
     │                │                 │                    │
     │                │                 │ Scan entries       │
     │                │                 │ Check hidden_files │
     │                │                 │ Modify d_reclen    │
     │                │                 │                    │
     │                │                 │──────perf event───►│
     │                │                 │                    │ Print
     │                │◄────────────────│                    │ notification
     │                │                 │                    │
     │◄───────────────│                 │                    │
     │ Return modified│                 │                    │
     │ buffer         │                 │                    │
     │                │                 │                    │
     ▼                ▼                 ▼                    ▼
```

## Components

### BPF Program (`filter_getdents64.bpf.c`)

| Component | Type | Purpose |
|-----------|------|---------|
| `data_map` | Hash Map | Store syscall context (buffer pointer) between entry/exit |
| `hidden_files` | Hash Map | Filenames to hide (configured from userspace) |
| `name_buf` | Per-CPU Array | Scratch buffer for reading filenames |
| `events` | Perf Event Array | Send hide notifications to userspace |
| `getdents64_entry` | kprobe | Capture buffer address before syscall |
| `getdents64_exit` | kretprobe | Scan and modify buffer after syscall |

### Loader (`filter_getdents64_loader.c`)

| Function | Purpose |
|----------|---------|
| `main()` | Parse args, load BPF, populate maps, event loop |
| `add_hidden_file()` | Add filename to `hidden_files` BPF map |
| `handle_event()` | Print notification when file is hidden |

## linux_dirent64 Structure

```c
struct linux_dirent64 {
    u64    d_ino;      // Offset  0: Inode number
    u64    d_off;      // Offset  8: Offset to next entry
    u16    d_reclen;   // Offset 16: Length of this record  ◄── Modified!
    u8     d_type;     // Offset 18: File type
    char   d_name[];   // Offset 19: Filename (null-terminated)
};
```

## Usage

```bash
# Build
make clean && make

# Run (requires root)
sudo ./filter_getdents64_loader <file1> [file2] [file3] ...

# Examples
sudo ./filter_getdents64_loader ctf.txt
sudo ./filter_getdents64_loader secret.key passwords.txt .hidden
sudo ./filter_getdents64_loader malware.exe backdoor.sh

# Test in another terminal
ls -la    # Hidden files won't appear
find .    # Hidden files won't appear
```

## Limitations

1. **First entry**: Cannot hide a file if it's the first entry (before `.` and `..`)
2. **Kernel restrictions**: `bpf_probe_write_user` may be blocked on secured kernels
3. **Max files**: Up to 32 files can be hidden simultaneously
4. **Filename length**: Max 63 characters per filename
5. **Syscall only**: Only affects `getdents64`, not direct file access

## Requirements

- Linux kernel 5.x+ with BTF support
- `libbpf` development library
- `clang` compiler
- Root privileges

## Files

```
hide/
├── filter_getdents64.bpf.c      # eBPF program (kernel space)
├── filter_getdents64_loader.c   # Userspace loader
├── filter_getdents64.skel.h     # Generated BPF skeleton
├── vmlinux.h                    # Kernel type definitions
├── Makefile                     # Build system
└── README.md                    # This file
```

## License

GPL-2.0 (required for eBPF programs using GPL-only helpers)

---

# 🔵 Blue Team & DFIR Guide: Hunting eBPF Rootkits

> ⚠️ **SECURITY NOTICE**: This program demonstrates rootkit behavior for educational purposes. The following section provides guidance for defenders on detecting and responding to eBPF-based threats.

## Why eBPF Rootkits Are Dangerous

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    eBPF ROOTKIT THREAT MODEL                                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Traditional Rootkit              │  eBPF Rootkit                          │
│  ─────────────────────            │  ─────────────                         │
│  • Kernel module (.ko)            │  • No kernel module needed             │
│  • Modifies kernel code           │  • Uses legitimate eBPF subsystem      │
│  • Detected by module listing     │  • Harder to detect                    │
│  • Survives reboot (if persistent)│  • Usually volatile (memory only)      │
│  • Requires module signing bypass │  • No signing required                 │
│                                   │                                        │
│  Detection: lsmod, /proc/modules  │  Detection: bpftool, /proc/kallsyms    │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Detection Methods

### 1. List All Loaded BPF Programs

```bash
# List all BPF programs (requires root)
sudo bpftool prog list

# Example output showing suspicious kprobe:
# 42: kprobe  name getdents64_entry  tag abc123  gpl
#     loaded_at 2024-01-15T10:30:00+0000  uid 0
#     xlated 256B  jited 180B  memlock 4096B
#     btf_id 95
#     pids filter_getdents64(1234)

# Show detailed program info
sudo bpftool prog show id <ID> --pretty

# Dump BPF program bytecode (for analysis)
sudo bpftool prog dump xlated id <ID>
sudo bpftool prog dump jited id <ID>
```

### 2. Inspect BPF Maps

```bash
# List all BPF maps
sudo bpftool map list

# Look for suspicious map names like:
# - hidden_files, hide_*, stealth_*
# - Unusual hash maps with filename-like keys

# Dump map contents
sudo bpftool map dump id <MAP_ID>

# Example: Reveal hidden files list
sudo bpftool map dump name hidden_files
```

### 3. Check Attached Probes

```bash
# List all kprobes (kernel probes)
cat /sys/kernel/debug/kprobes/list

# List all tracepoints with BPF attached
sudo bpftool perf list

# Check for hooks on sensitive syscalls:
# - getdents64 (file hiding)
# - read/write (data exfiltration)
# - execve (process hiding)
# - tcp_connect (network hiding)

# Example suspicious output:
# ffffffff81234567  k  __x64_sys_getdents64+0x0    [FTRACE]
```

### 4. Examine /proc Filesystem

```bash
# List processes with BPF file descriptors
ls -la /proc/*/fd/* 2>/dev/null | grep bpf

# Check for BPF-related files
find /proc -name "*bpf*" 2>/dev/null

# Examine process with BPF programs
sudo ls -la /proc/<PID>/fdinfo/

# Look at BPF links
sudo bpftool link list
```

### 5. Monitor BPF Activity in Real-Time

```bash
# Watch BPF program loads (requires bpftrace)
sudo bpftrace -e 'kprobe:bpf_prog_load { printf("BPF load: %s\n", comm); }'

# Monitor syscall hooks being installed
sudo perf trace -e 'bpf:*' -a

# Use auditd to log BPF syscalls
sudo auditctl -a always,exit -F arch=b64 -S bpf -k bpf_activity
sudo ausearch -k bpf_activity
```

## DFIR Investigation Checklist

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    eBPF ROOTKIT INVESTIGATION FLOW                          │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌──────────────┐     ┌──────────────┐     ┌──────────────┐                │
│  │   DETECT     │────►│   ANALYZE    │────►│   RESPOND    │                │
│  └──────────────┘     └──────────────┘     └──────────────┘                │
│         │                    │                    │                        │
│         ▼                    ▼                    ▼                        │
│  • bpftool prog list  • Dump BPF bytecode  • Kill loader process          │
│  • Check kprobes      • Identify hooks     • Unload BPF programs          │
│  • Audit BPF syscalls • Map contents       • Check for persistence        │
│  • Memory forensics   • Timeline analysis  • Preserve evidence            │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Step 1: Initial Detection

```bash
#!/bin/bash
# Quick eBPF rootkit detection script

echo "=== Checking for loaded BPF programs ==="
sudo bpftool prog list 2>/dev/null || echo "bpftool not available"

echo -e "\n=== Checking for kprobes ==="
cat /sys/kernel/debug/kprobes/list 2>/dev/null | head -20

echo -e "\n=== Checking for suspicious syscall hooks ==="
cat /sys/kernel/debug/kprobes/list 2>/dev/null | grep -E "getdents|execve|read|write|connect"

echo -e "\n=== Processes with BPF file descriptors ==="
for pid in /proc/[0-9]*; do
    if ls -la $pid/fd 2>/dev/null | grep -q bpf; then
        echo "PID $(basename $pid): $(cat $pid/comm 2>/dev/null)"
    fi
done

echo -e "\n=== BPF maps ==="
sudo bpftool map list 2>/dev/null
```

### Step 2: Find Hidden Files

```bash
# Method 1: Direct inode access (bypasses getdents hooks)
sudo debugfs -R 'ls -la /' /dev/sda1

# Method 2: Use stat on suspected files
stat /path/to/suspected/hidden_file

# Method 3: Check disk directly
sudo strings /dev/sda1 | grep "suspected_filename"

# Method 4: Compare ls output with find using different methods
ls -la /suspect/dir > /tmp/ls_output.txt
sudo find /suspect/dir -maxdepth 1 > /tmp/find_output.txt
diff /tmp/ls_output.txt /tmp/find_output.txt

# Method 5: Use a statically compiled tool from trusted media
# (Bring your own binaries on a USB drive)
```

### Step 3: Memory Forensics

```bash
# Dump BPF program memory
sudo bpftool prog dump xlated id <PROG_ID> > bpf_program.dump

# Get BTF (BPF Type Format) info
sudo bpftool btf dump id <BTF_ID> > btf_info.dump

# Capture full memory dump for offline analysis
# Use LiME or similar tool:
sudo insmod lime.ko "path=/tmp/memory.lime format=lime"

# Analyze with Volatility 3 (if plugins available)
vol3 -f memory.lime linux.bpf_progs
```

### Step 4: Remove eBPF Rootkit

```bash
# Find and kill the loader process
sudo bpftool prog list  # Note the PIDs
sudo kill -9 <LOADER_PID>

# Force unload BPF programs (if process is gone)
# Programs usually auto-unload when loader exits

# If programs persist, try:
sudo bpftool prog detach id <PROG_ID> kprobe

# Reboot as last resort (eBPF programs don't survive reboot)
# unless there's persistence mechanism
```

## Prevention & Hardening

### 1. Kernel Configuration

```bash
# Restrict BPF to root only
sudo sysctl -w kernel.unprivileged_bpf_disabled=2

# Enable BPF audit logging
sudo sysctl -w kernel.bpf_stats_enabled=1

# Make settings persistent
echo "kernel.unprivileged_bpf_disabled=2" | sudo tee -a /etc/sysctl.d/99-bpf-hardening.conf
```

### 2. Lockdown Mode

```bash
# Check current lockdown status
cat /sys/kernel/security/lockdown

# Enable lockdown (requires kernel support)
# Add to kernel command line: lockdown=integrity
# or lockdown=confidentiality (more restrictive)
```

### 3. SELinux/AppArmor Policies

```bash
# SELinux: Restrict BPF capability
# Add to policy:
# deny domain bpf_admin;

# AppArmor: Block BPF syscall
# Add to profile:
# deny capability sys_admin,
# deny capability bpf,
```

### 4. Audit Rules

```bash
# Log all BPF activity
sudo auditctl -a always,exit -F arch=b64 -S bpf -k bpf_monitor
sudo auditctl -a always,exit -F arch=b64 -S perf_event_open -k perf_monitor

# Make audit rules persistent
sudo cat >> /etc/audit/rules.d/bpf.rules << 'EOF'
-a always,exit -F arch=b64 -S bpf -k bpf_activity
-a always,exit -F arch=b64 -S perf_event_open -k perf_activity
EOF

sudo systemctl restart auditd
```

## Detection Tools

| Tool | Purpose | Command |
|------|---------|---------|
| `bpftool` | List/inspect BPF programs | `sudo bpftool prog list` |
| `bpftrace` | Dynamic tracing | `sudo bpftrace -e 'kprobe:bpf_*'` |
| `perf` | Performance monitoring | `sudo perf trace -e bpf:*` |
| `auditd` | Audit logging | `ausearch -k bpf_activity` |
| `tracee` | Runtime security | `sudo tracee --filter event=bpf` |
| `falco` | Cloud-native security | Rules for BPF detection |
| `sysdig` | System visibility | `sudo sysdig evt.type=bpf` |

## Indicators of Compromise (IOCs)

### Suspicious BPF Program Names
```
- *getdents*     (file hiding)
- *execve*       (process hiding/execution)
- *tcp*, *udp*   (network hiding)
- *kill*         (signal hiding)
- *read*, *write*(data interception)
```

### Suspicious BPF Map Types
```
- Hash maps with string keys (filenames, process names)
- Large ring buffers (data exfiltration)
- Per-CPU arrays (high-performance hooks)
```

### File System Artifacts
```
- *.bpf.o files in unusual locations
- *.skel.h skeleton headers
- vmlinux.h in user directories
- Compiled BPF loaders
```

## Quick Reference Card

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    eBPF ROOTKIT DETECTION CHEAT SHEET                       │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  DETECT                          │  INVESTIGATE                            │
│  ──────                          │  ───────────                            │
│  bpftool prog list               │  bpftool prog dump xlated id <ID>       │
│  bpftool map list                │  bpftool map dump id <ID>               │
│  cat /sys/kernel/debug/kprobes/* │  bpftool link list                      │
│  ausearch -k bpf_activity        │  /proc/<PID>/fdinfo/*                   │
│                                                                             │
│  RESPOND                         │  PREVENT                                │
│  ───────                         │  ───────                                │
│  kill -9 <loader_pid>            │  kernel.unprivileged_bpf_disabled=2     │
│  bpftool prog detach             │  lockdown=integrity                     │
│  Reboot (clears volatile BPF)    │  SELinux/AppArmor policies              │
│  Preserve memory dump            │  Audit rules for BPF syscall            │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## References

- [Linux eBPF Documentation](https://docs.kernel.org/bpf/)
- [bpftool Manual](https://man7.org/linux/man-pages/man8/bpftool.8.html)
- [Tracee by Aqua Security](https://github.com/aquasecurity/tracee)
- [Falco eBPF Rules](https://falco.org/docs/)
- [MITRE ATT&CK: Rootkit (T1014)](https://attack.mitre.org/techniques/T1014/)
- [eBPF Security Considerations](https://ebpf.io/security/)

