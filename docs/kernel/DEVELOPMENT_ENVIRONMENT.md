# Kernel Development Environment & Isolated VM Workflow

Kernel drivers run at Ring 0 and **must never be loaded or debugged on a developer's primary workstation**.

## Recommended Lab Setup

1. **Isolated Test Hypervisor**: Hyper-V, VMware Workstation, or QEMU/KVM hosting a dedicated Windows 10/11 x64 VM with **no production data** and **clean pre-install snapshots**.
2. **Build Workstation Toolchain**:
   - Visual Studio 2022 (Desktop Development with C++ + Spectre-mitigated libs)
   - Windows SDK matching target OS build
   - Windows Driver Kit (WDK) + Enterprise WDK (EWDK) for reproducible CI builds
   - WinDbg (Windows Debugging Tools) configured over network KD (`kdnet`) to the test VM
3. **Test Signing (Isolated Test VM Only)**:
   ```powershell
   # Run ONLY inside the isolated test VM before snapshot capture:
   bcdedit /set testsigning on
   bcdedit /debug on
   bcdedit /dbgsettings net hostip:<DEV_HOST_IP> port:50000 key:<GENERATED_KEY>
   ```
   **Never** instruct end users to enable `testsigning on` or disable Secure Boot/HVCI in production.
4. **Driver Verifier Profile (Test VM)**:
   ```powershell
   verifier /standard /driver sentinel_minifilter.sys
   ```
   Test pool tracking, I/O verification, deadlock detection, and low-resource simulation before accepting any K1+ milestone.
5. **Pre-Flight Snapshot Rule**: Always take a named VM snapshot (`clean-pre-sentinel`) prior to deploying any updated `.sys` binary or INF package so crash recovery or uninstall regression testing takes seconds.
