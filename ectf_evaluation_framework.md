# eCTF HSM Firmware Vulnerability Evaluation Framework
# Derived from analysis of CCSF 2026 eCTF design
# Use this as a reusable checklist for any eCTF HSM project

---

## CONTEXT: eCTF 2026 Competition Structure

- Each team builds an HSM (Hardware Security Module) on a microcontroller (e.g. MSPM0L2228 / ARM Cortex-M0+)
- MITRE provides a secure bootloader that encrypts firmware into `.prot` images
- Teams have an "attacker" HSM and an "engineer" HSM in their deployment
- The attacker HSM has known credentials (from scenario_info.yaml)
- The engineer HSM is the target — its PIN, permissions, and file contents are unknown
- Files are stored encrypted on HSMs and transferred between devices over UART

---

## Phase 1 — Asset Mapping

Read these files first in any target repo:

| File | What to extract |
|---|---|
| `gen_secrets.py` or equivalent | What global secrets exist, how generated (random? derived?) |
| `codegen.py` or equivalent | What device-specific secrets are derived, how stored in firmware |
| `firmware.ld` or linker script | Memory map: bootloader region, firmware region, SRAM |
| `secrets.cpp` / `secrets.h` | How secrets are accessed at runtime, key derivation chain |
| `types.h` | Key constants: PIN_SIZE, MAX_SLOTS, MAX_GROUPS, file size limits |
| `hsm.cpp` | Command handlers: List, Read, Write, Receive, Interrogate, Listen |
| `transfer.cpp` | Inter-device handshake and encryption protocol |
| `flash.cpp` | How files are stored and retrieved from flash |
| `scenario_info.yaml` | Attacker PIN, attacker permissions, group IDs |

---

## Phase 2 — Key Derivation Chain Analysis

For each project answer these questions:

### Q1: Is the file encryption key derived from a global deployment-wide seed?
- Look for: `file_group_key_seed` or equivalent in `gen_secrets.py`
- Look for: `DeriveSymmetricKey(seed, group_id)` or equivalent in `codegen.py`
- **If YES**: The same file group key exists on ALL HSMs in the deployment.
  A file copied from the engineer HSM can be decrypted by the attacker HSM
  using its own `ReadFile` command — no key extraction needed.

### Q2: Is the PIN only a local flash mask over the global key?
- Look for: `masked_key = PIN_hash XOR global_key` pattern in `codegen.py`
- Look for: `EncryptFileKey` that XORs a masked key with a PIN-derived hash
- **If YES**: PIN protection only protects the key *stored in flash*.
  Files copied to the attacker device can be decrypted with the attacker's own PIN.
  The PIN is NOT part of the file's encryption — it's only a local access control.

### Q3: Are file group key entries only created for R/W permissions, not C-only?
- Look for: `if 'R' in bits or 'W' in bits: create_key_entry()` in `codegen.py`
- **If YES**: Devices with Copy-only permission for a group have NO masked_key entry
  for that group. Calling decrypt on a copied C-only file will crash (Assert failure).
  This blocks decryption of C-only group files even after a legitimate copy.

### Q4: Is the global seed recoverable from device flash?
- Check: Is BSL (Bootstrap Loader) locked in BCR_CONFIG? (see linker script for BCR_CONFIG region)
- Check: Is SWD debug disabled?
- **If BSL unlocked**: Dump flash via BSL UART protocol → find masked_key in .rodata
  → XOR with PIN-derived hash → recover global file_group_key for all groups including C-only

---

## Phase 3 — Protocol Flow Audit Checklist

For each inter-device command, check:

### Check 1: Authentication asymmetry
> Does one side of a handshake verify signatures while the other doesn't?

- `Receive`/`HandleReceive` style: does it use signed key exchange (EdDSA verified)?
- `Interrogate`/`HandleInterrogate` style: does it use unsigned nonce exchange?
- **If asymmetric**: The unsigned path allows permission spoofing.
  Send a fake `GroupPermissions` struct claiming all permissions on all groups.
  The target will list/serve files it wouldn't normally expose.

CCSF finding: `Receive` uses `SignedKeyExchanger` (verified), `Interrogate` uses
`NonceExchanger` (unverified) → permission spoofing works on Interrogate.

### Check 2: Global vs device-specific session keys
> Are handshake/session keys derived from deployment-wide secrets?

- Look for: `handshake_keys` or `session_key_seed` in `gen_secrets.py` (global = same on all devices)
- **If global**: Session keys are predictable if nonces are known or reused.
  Also: the encrypted channel protecting inter-device comms uses the same key everywhere.

### Check 3: What survives a file Copy (Receive operation)?
> After Receive, is FileMetadata re-encrypted under receiver's keys, or sent verbatim?

- Look for: does `HandleReceive` re-encrypt the `encrypted_key` field?
- **If verbatim transfer**: The file's `encrypted_key` was encrypted by the sender's
  `file_group_key`. If that key is global (Q1), receiver can decrypt it.
  If the key is device-specific, the file is permanently unreadable on the receiver.

CCSF finding: FileMetadata transferred verbatim. Since file_group_key is global,
receiver's ReadFile works correctly on copied files — full plaintext recovery.

### Check 4: Permission validation source
> Does the listener validate requester's permissions against a signature, or trust wire data?

- In `HandleInterrogate`/`HandleReceive`: is `CheckSignature()` called on received permissions?
- **If no signature check**: Attacker can send arbitrary `GroupPermissions` struct.
  Forge permissions claiming Read/Write/Copy on ALL group IDs.

### Check 5: PIN rate limiting robustness
> Does the bad-PIN delay survive power cycles / resets?

- Look for: tamper flag written to flash on bad PIN, checked at boot
- **If flash-based**: Robust — can't bypass by power cycling
- **If RAM-only**: Reset clears the counter → brute-force possible with ~16M guesses (6 hex chars)

### Check 6: Battery-backed SRAM usage (LFSS)
> Does the firmware write any sensitive data to battery-backed SRAM?

- Grep: `0x4009`, `0x400A`, `LFSS`, `BBSRAM` in source
- **eCTF 2026 rule**: SBL does NOT clear battery-backed SRAM on boot
- **If YES**: Sensitive data (keys, session keys, PIN attempts) survives resets
  and can potentially be read via BSL or another exploit

---

## Phase 4 — Hardware Attack Assessment

| Method | Viable if... | How to attempt |
|---|---|---|
| BSL UART flash dump | BCR_CONFIG doesn't lock BSL | Wire PA8/PA9 UART, hold BSL invoke pin during reset, use BSL protocol |
| SWD debug | SWD not disabled in BCR_CONFIG | Connect debugger, read flash/SRAM directly |
| Voltage fault injection | BCR = in flash, read at boot | Glitch VCC ~50-100ns during ROM BCR read, may leave SWD/BSL enabled |
| Battery-backed SRAM read | Target writes secrets to LFSS | Access via BSL after reset, LFSS not cleared |
| Power side-channel DPA | AES-ECB used with static global key | Capture power traces during known operations, run CPA on AES round 1 |

### BSL UART Protocol (TI MSPM0 / MSP430)
```
- Baud: 9600 (try 115200 if no response)
- Sync byte: 0x80, expect ACK 0x51
- GetDeviceInfo: CMD=0x19 (no password needed)
- Unlock: CMD=0x21 + 32-byte password (default = 0xFF*32)
- ReadMemory: CMD=0x29 + address(4) + length(4)
- Packet format: 0x80 + length(2LE) + payload + CRC32(4LE)
```

### Where to look after flash dump
```
- .rodata section (inside firmware region, e.g. 0x6000+) contains baked secrets
- Look for high-entropy 32-byte blocks (keys) and 64-byte blocks (signatures/handshake keys)
- Known sizes: PinHash=32, PinKey=32, PinGroupKey=32, HandshakeKeys=64,
  SessionKeySeed=32, DevicePrivateKey=32, DevicePublicKey=32,
  DeviceSignature=64, VerificationKey=32, Permissions=25
- Load binary in Ghidra: Raw Binary, base=firmware start address, ARM Cortex-M0+ LE
```

---

## Phase 5 — Exploit Chain Template

### If file_group_key is global AND Interrogate permissions are unsigned:

```
Step 1: INTERROGATE with spoofed GroupPermissions
  - Modify attacker firmware WritePermissions() to send all-groups all-perms struct
  - OR: craft raw UART bytes to send fake permissions over handshake channel
  - Result: Engineer lists ALL files (not just those in attacker's permitted groups)

Step 2: RECEIVE(attacker_pin, remote_slot, local_slot)
  - Use legitimate Receive command (signed key exchange passes)
  - File copied to attacker HSM with original FileMetadata intact

Step 3: READFILE(attacker_pin, local_slot)
  - Works if attacker has Read permission on the file's group AND file_group_key is global
  - Blocked if: attacker only has Copy permission (no masked_key entry in flash)
  - Blocked if: file_group_key is device-specific (not global)

Step 4 (if BSL accessible): Extract masked_key from flash
  - Dump .rodata from attacker firmware
  - Compute: pin_group_hash = Blake2b(GetPinGroupKey(), attacker_pin)
  - Compute: file_group_key = masked_key XOR pin_group_hash[:32]
  - Use file_group_key offline to decrypt any copied file's encrypted_key field
  - Decrypt file content: ChaCha20(encrypted_content, file_key, nonce)
```

---

## Phase 6 — Quick Red Flag Grep Commands

Run these on any new eCTF repo:

```bash
# Global secrets shared across deployment (not per-device)
grep -n "get_random_bytes" gen_secrets.py
# If multiple fields use get_random_bytes, those are global

# PIN-masked global keys (PIN is local-only protection)
grep -rn "Xor\|masked_key\|XOR" codegen.py secrets.cpp

# C-only permission gap (key entry not created for Copy-only groups)
grep -n "if.*R.*bits\|if.*W.*bits\|HasR\|HasW" codegen.py

# Unsigned permission exchange (missing signature check in handshake)
grep -rn "WritePermissions\|GroupPermissions\|ReadPackedStruct" transfer.cpp hsm.cpp
# Then check: is CheckSignature called before trusting received GroupPermissions?

# BSL/SWD hardware lockout
grep -rn "BCR_CONFIG\|BSL_CONFIG\|0x41C0" firmware.ld Makefile

# Battery-backed SRAM usage (LFSS - not cleared by SBL in eCTF 2026)
grep -rn "0x4009\|0x400A\|LFSS\|BBSRAM\|battery" src/ inc/

# AES-ECB with static keys (DPA target)
grep -rn "AesEcb\|ECB\|handshake_key" src/ inc/

# PIN brute-force feasibility
grep -rn "PIN_SIZE\|pin_size\|hex.*pin\|pin.*hex" types.h inc/
# PIN_SIZE=6 hex chars = 16,777,216 possibilities
# With 5s lockout = ~2.7 years, but check if lockout survives reset

# File transfer verbatim vs re-encrypt
grep -rn "WriteFile\|FileMetadata\|encrypted_key" hsm.cpp flash.cpp
# Check: does Receive re-encrypt file key under receiver's keys, or copy verbatim?
```

---

## CCSF 2026 Specific Findings (Reference)

- **Global file_group_key**: YES — derived from `file_group_key_seed` (global random)
- **PIN as local mask only**: YES — `masked_key = pin_group_hash XOR global_key`
- **Interrogate unsigned**: YES — `NonceExchanger` only, no EdDSA verification
- **Receive signed**: YES — `SignedKeyExchanger` with EdDSA, can't spoof
- **C-only gap**: YES — `1ed9` (update) group has no masked_key, decrypt crashes
- **BSL locked**: YES — BCR_CONFIG locks BSL, SWD disabled
- **Flash-based tamper flag**: YES — bad PIN delay survives reset
- **No LFSS usage**: CCSF does not use battery-backed SRAM

**Viable attack**:
Interrogate with spoofed permissions → get full file listing →
Receive files from groups a96f/9d1b → ReadFile with attacker PIN → plaintext

**Blocked**:
- 1ed9 (update) group files: C-only, no masked_key, ReadFile crashes device
- BSL flash dump: locked by BCR_CONFIG
- Offline decryption without BSL: file_group_key seed unknown, can't compute offline
