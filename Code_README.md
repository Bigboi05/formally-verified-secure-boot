FORMALLY VERIFIED SECURE BOOT AND FIRMWARE RECOVERY
===================================================

PROJECT OVERVIEW
----------------
This capstone prototype implements secure firmware-update decision logic in Ada/SPARK.

Implemented features:
- Firmware manifest parsing
- Device validation
- Version / anti-rollback checking
- Firmware-size validation
- Target-slot validation
- Digest comparison policy
- Signature-result enforcement through a trusted crypto boundary
- Primary / secondary firmware-slot state machine
- Trial boot
- Automatic rollback
- Recovery-only mode
- Simulated reset / power-loss handling
- Automated adversarial tests
- SPARK formal verification
- STM32F746 execution in Renode

Current evidence:
- Host automated tests: 31 PASS / 0 FAIL
- GNATprove: all 12 checks proved
- Renode STM32F746 demo: successful secure boot, replay rejection, trial boot, rollback

IMPORTANT LIMITATION
--------------------
trusted_crypto.adb is a TEST / DEMO trusted cryptographic boundary.
It is NOT a production implementation of SHA, Ed25519, or another cryptographic primitive.
GNATprove proved the 12 generated verification checks in the analyzed secure_boot.adb unit. This does not constitute a proof of every security property or of the entire system.
The A/B slots, installation, application trial boot and reset behavior are modeled; persistent flash storage, real cryptography, actual application handoff and exhaustive power-loss fault injection are outside the demonstrated implementation.

PACKAGE CONTENTS
----------------
Host_Demo\
    src\
    secure_boot_demo.gpr
    alire.toml
    bin\secure_boot_demo.exe

ARM_Renode\
    src\
    ghal_examples.gpr
    alire.toml
    config\
    bin\secure_boot_main

Evidence\ (optional, if included)
    Recorded evidence:
    1. Host test result showing PASS: 31 / FAIL: 0
    2. GNATprove result showing "Success: all checks proved (12 checks)"
    3. Renode UART output showing the secure-boot demo

QUICK START - HOST DEMO
-----------------------
1. Extract the ZIP.
2. Open Host_Demo\bin.
3. In the File Explorer address bar, enter powershell and press Enter.
4. In PowerShell, run:

       .\secure_boot_demo.exe

   The PowerShell window remains open when the program finishes.

Expected result: 31 passed checks and 0 failed checks.

QUICK START - RENODE DEMO
-------------------------
Requirement:
- Renode installed on Windows (version 1.17.0 used for the demo)

1. Launch Renode.
2. At the Renode monitor enter:

       mach create "SecureBoot"

3. Load the STM32F746 Discovery platform:

       machine LoadPlatformDescription @platforms/boards/stm32f7_discovery-bb.repl

4. Open UART:

       showAnalyzer usart1

5. Load the included ARM executable. Replace <FULL_PATH_TO_PACKAGE> with the extracted folder path and use forward slashes:

       sysbus LoadELF @<FULL_PATH_TO_PACKAGE>/ARM_Renode/bin/secure_boot_main

Example:

       sysbus LoadELF @C:/Users/YourName/Desktop/Secure_Boot_Capstone_Package/ARM_Renode/bin/secure_boot_main

6. Start:

       start

Expected UART sequence (summary, not a verbatim console transcript):
    - Version 1 initialized as the known-good firmware.
    - Version 2 accepted, placed in trial state and confirmed.
    - Older Version 1 update rejected by anti-rollback policy.
    - Version 3 trial fails and the system rolls back to Version 2.

To repeat the demonstration, exit Renode with quit, relaunch it and
repeat the six steps above. No compilation is needed to run the included ELF.

REBUILD THE HOST ADA/SPARK PROJECT
----------------------------------
Requirements:
- Alire
- GNAT native toolchain
- GPRbuild
- GNATprove

From Host_Demo:

    alr build
    alr run

Formal verification:

    alr exec -- gnatprove -P secure_boot_demo.gpr -u secure_boot.adb --mode=prove --level=2 --report=all

Expected result:

    Success: all checks proved (12 checks).

REBUILD THE ARM / STM32F746 PROJECT
-----------------------------------
A rebuild requires the compatible GNAT Academic Program starter environment,
STM32F746 runtime and dependencies. The prebuilt ELF is provided for demonstration.
The archive is not a standalone installer or a complete toolchain.

Working toolchain used:
- gnat_arm_elf 16.1.0
- gprbuild 25.0.1

Check:

    alr toolchain

The ARM source was built from the GNAT Academic Program ghal_examples STM32F746 environment.

NOTE ABOUT THE STM32 RUNTIME
----------------------------
On Windows, the light_tasking_stm32f746 runtime required a naming fix so these Ada units were recognized:
- Interfaces.STM32.FLASH
- Interfaces.STM32.PWR
- Interfaces.STM32.RCC

If a fresh rebuild reports:
    i-stm32-pwr.ali not found
    "i-stm32-pwr.ads" must be compiled

edit the runtime_build.gpr Naming package to include:

    package Naming is
       for Spec_Suffix ("Asm_Cpp") use ".inc";

       for Spec ("Interfaces.STM32.FLASH") use
         "i-stm32-flash.ads";

       for Spec ("Interfaces.STM32.PWR") use
         "i-stm32-pwr.ads";

       for Spec ("Interfaces.STM32.RCC") use
         "i-stm32-rcc.ads";
    end Naming;

Then rebuild the runtime before rebuilding the project.

If GPRbuild 26.x crashes during ARM linking with a GPR2 DYNAMIC_PREDICATE assertion,
use GPRbuild 25.0.1.

PRESENTATION SUMMARY
--------------------
This project is a formally verified secure-boot and firmware-recovery prototype written in Ada/SPARK and executed on an emulated STM32F746 in Renode. The bootloader treats incoming firmware as untrusted until the update policy accepts it. The policy checks manifest validity, device identity, firmware version, destination slot, signature result, and digest result. New firmware enters a trial state before confirmation. If trial firmware fails, the system automatically rolls back to the last known-good image. If no trusted image remains, the state machine enters recovery-only mode.

The trusted_crypto.adb implementation is a deterministic demonstration stub, not production cryptography.

SOURCE FILE GUIDE
-----------------
secure_boot.ads      - types, public interfaces and SPARK contracts
secure_boot.adb      - update policy and firmware slot state transitions
trusted_crypto.ads   - trusted crypto interface
trusted_crypto.adb   - deterministic demonstration crypto implementation
secure_boot_demo.adb - host security and recovery test driver
secure_boot_main.adb - embedded Renode demonstration driver
*.gpr                - GNAT project build configurations
alire.toml           - Alire package and dependency configuration

PROJECT TEAM
------------
Ikechukwu Okoro, Tu Lan, Rebecka Dowdie
Florida International University, Senior Capstone II, Fall 2026
Product Owner: Olivier Henley (AdaCore)
Instructor: Prof. Masoud Sadjadi

SUBMISSION NOTE
---------------
The final source archive should contain the completed Host_Demo and
ARM_Renode projects, not the earlier Sprint 4 prototype. The reported
results are from the previously completed tests and demonstration.

