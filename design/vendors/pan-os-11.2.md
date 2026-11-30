# PAN-OS 11.2: IKE crypto options

Reference for interoperability with Palo Alto Networks firewalls on PAN-OS
11.2, from the CLI completion of a real device (supplied by the user,
2026-11-09). Compare against a newer release when one is available.

## DH groups and key exchanges

`set network ike crypto-profiles ike-crypto-profiles <name> dh-group` offers:

```
  [                          Start a list of values.
  bike-L1                    Bike L1
  bike-L3                    Bike L3
  bike-L5                    Bike L5
  classic-mceliece-348864    Classic Mceliece 348864
  classic-mceliece-348864f   Classic Mceliece 348864f
  frodokem-1344-aes          FrodoKEM 1344 AES
  frodokem-1344-shake        FrodoKEM 1344 Shake
  frodokem-640-aes           FrodoKEM 640 AES
  frodokem-640-shake         FrodoKEM 640 Shake
  frodokem-976-aes           FrodoKEM 976 AES
  frodokem-976-shake         FrodoKEM 976 Shake
  group1                     768-bit MODP Group
  group14                    2048-bit MODP Group, NIST rating 112-bit strength
  group15                    3027-bit MODP Group, NIST rating 112-bit strength
  group16                    4096-bit MODP Group, NIST rating 112-bit strength
  group19                    256-bit random ECP Group
  group2                     1024-bit MODP Group, NIST rating 80-bit strength
  group20                    384-bit random ECP Group
  group21                    512-bit random ECP Group
  group5                     1536-bit MODP Group
  hqc-128                    HQC 128
  hqc-192                    HQC 192
  hqc-256                    HQC 256
  kyber-1024                 Kyber 1024
  kyber-512                  Kyber 512
  kyber-768                  Kyber 768
  none                       Make this round optional
  ntruprime-sntrup761        NTRU Prime sntrup 761
```

("3027-bit" for group15 is PAN-OS's typo for 3072.)

## Compared with swanctl-tui 1.4 and strongSwan 6

| PAN-OS 11.2 | swanctl-tui / strongSwan 6 | Interoperable |
|---|---|---|
| group14, 15, 16, 19, 20, 21 | offered | yes |
| group1, 2, 5 | not offered (too weak, D28) | — |
| — | group17, 18 (MODP 6144/8192) | no: not on PAN-OS 11.2 |
| — | group28–30 (Brainpool) | no: not on PAN-OS 11.2 |
| — | group31, 32 (Curve25519, Curve448) | no: not on PAN-OS 11.2 |
| kyber-512 / 768 / 1024 | ml-kem-512 / 768 / 1024 (FIPS 203) | **no**: Kyber is the pre-standard (round 3) design; FIPS 203 ML-KEM changed it, so the two do not interoperate on the wire |
| BIKE, Classic McEliece, FrodoKEM, HQC, NTRU Prime | not supported by strongSwan 6 | no |
| `none` (makes an additional round optional) | "PQ optional" (`ke1_none`) | same idea |

The post-quantum entries are RFC 9370 additional key exchanges; `none`
makes a round optional. A post-quantum VPN between strongSwan and PAN-OS
needs a PAN-OS release that offers ML-KEM (FIPS 203).

Not acted on yet: the tool's catalog note "PAN-OS 11.1+" on ML-KEM
(`internal/model/algs.go`) is not right for 11.2, which has Kyber only, and
the groups PAN-OS 11.2 lacks carry no vendor note (D27 intends such notes).

## Additional key exchanges (IKE crypto profile `ake`)

```
# set network ike crypto-profiles ike-crypto-profiles blah ake
+ enabled   enabled
> ake-1     ake-1
> ake-2     ake-2
> ake-3     ake-3
> ake-4     ake-4
> ake-5     ake-5
> ake-6     ake-6
> ake-7     ake-7
  <Enter>   Finish input
```

Up to seven RFC 9370 additional key exchange rounds (the RFC's maximum),
switched on with `enabled`; each round presumably takes the post-quantum
names and `none` from the list above (not yet confirmed). swanctl-tui
offers one additional round (`ke1_`), which is what the built-in PQ
profiles and CNSA 2.0 need.

## IKE encryption

```
# set network ike crypto-profiles ike-crypto-profiles blah encryption
  [             Start a list of values.
  3des          NIST rating 112-bit strength
  aes-128-cbc   NIST rating 128-bit strength
  aes-128-gcm   NIST rating 128-bit strength AES GCM 16
  aes-192-cbc   NIST rating 192-bit strength
  aes-256-cbc   NIST rating 256-bit strength
  aes-256-gcm   NIST rating 256-bit strength AES GCM 16
```

All but 3des match the tool's list exactly, under the same names (the
tool's labels are PAN-OS names, D27); 3des is deliberately not offered
(D28). GCM is the 16-byte ICV variant on both (strongSwan `aes*gcm16`).

## IKE hash (authentication)

```
# set network ike crypto-profiles ike-crypto-profiles blah hash
  [          Start a list of values.
  md5        below 80-bit strength
  non-auth   Integrity check is unnecessary when AESGCM is chosen
  sha1       NIST rating 128-bit strength
  sha256     NIST rating 256-bit strength
  sha384     NIST rating over 256-bit strength
  sha512     NIST rating over 256-bit strength
```

| PAN-OS 11.2 | swanctl-tui | Note |
|---|---|---|
| sha256, sha384, sha512 | offered | match |
| md5, sha1 | not offered (D28) | — |
| non-auth (with AES-GCM) | a GCM-only profile needs no hash; the cipher's Suite B hash is added as the PRF automatically, shown `[A]` (D33) | to verify against a real PAN-OS: which PRF PAN-OS proposes with GCM + non-auth (IKEv2 always needs a PRF). Check Point R82 uses the Suite B hash (I34); if PAN-OS does too, D33 already matches it |

## IKE lifetime

```
# set network ike crypto-profiles ike-crypto-profiles blah lifetime
> days      specify lifetime in days
> hours     specify lifetime in hours
> minutes   specify lifetime in minutes
> seconds   specify lifetime in seconds
```

Days, hours, minutes or seconds: the same units the tool accepts (`1d`,
`8h`, `30m`, `90`/`90s`).

## IPSec crypto profile

```
# set network ike crypto-profiles ipsec-crypto-profiles blah
+ dh-group   phase-2 DH group (PFS DH group)
> ah         AH only
> ake        Additional rounds of Key Exchange
> esp        ESP options
> lifesize   IPSec SA lifesize
> lifetime   IPSec SA lifetime
```

### PFS DH group (`dh-group`)

The same list as the IKE `dh-group` above, plus:

```
  no-pfs                     disable PFS feature
```

(It also lists `none`, "Make this round optional", as on the IKE side.)

### Additional key exchanges (`ake`)

```
+ ake-1    AKE round 1
  …
+ ake-7    AKE round 7
```

As on the IKE side: up to seven RFC 9370 rounds, here for the Child SA
(applied on rekeys with PFS).

### ESP encryption

```
  [             Start a list of values.
  3des          NIST rating 112-bit strength
  aes-128-cbc   NIST rating 128-bit strength
  aes-128-ccm   NIST rating 128-bit strength, AES CCM 16
  aes-128-gcm   NIST rating 128-bit strength, AES GCM 16
  aes-192-cbc   NIST rating 192-bit strength
  aes-256-cbc   NIST rating 256-bit strength
  aes-256-gcm   NIST rating 256-bit strength, AES GCM 16
  null          null
```

### ESP authentication

```
  [        Start a list of values.
  md5      below 80-bit strength
  none
  sha1     NIST rating 128-bit strength
  sha256   NIST rating 256-bit strength
  sha384   NIST rating over 256-bit strength
  sha512   NIST rating over 256-bit strength
  <value>  member value
```

### AH authentication (`ah authentication`)

```
  md5, sha1, sha256, sha384, sha512
```

### Lifetime and lifesize

```
lifetime:  days | hours | minutes | seconds
lifesize:  kb | mb | gb | tb
```

### Compared with swanctl-tui 1.4

| PAN-OS 11.2 | swanctl-tui | Note |
|---|---|---|
| ESP aes-128/192/256-cbc, aes-128/256-gcm | offered, same names | match |
| ESP **aes-128-ccm** (16-byte ICV) | **not offered** | gap: strongSwan supports it (`aes128ccm16`, ccm plugin loaded on the lab) |
| ESP null encryption | not offered | deliberate: no confidentiality |
| ESP 3des | not offered (D28) | — |
| ESP auth sha256/384/512 | offered | match |
| ESP auth `none` (with GCM/CCM) | a GCM-only profile has no hash; the Suite B hash is shown `[A]` but not sent (D33) | match |
| ESP auth md5, sha1 | not offered (D28) | — |
| AH | not offered | deliberate: ESP only (D29) |
| PFS groups 14, 15, 16, 19, 20, 21, `no-pfs` | offered (same classic list as IKE, and no-pfs) | match; 17, 18, 28–32 are offered by the tool but not by PAN-OS 11.2 |
| PFS / Child SA post-quantum rounds (`ake`) | **not offered** for IPSec profiles (only the IKE profile has an additional key exchange) | gap; and PAN-OS 11.2's are pre-standard (Kyber etc.) anyway |
| lifetime days/hours/minutes/seconds | same units | match |
| lifesize in **KB/MB/GB/TB** | **none** (time only) | not supported by design (D45): IPSec lifetimes are time only; leave lifesize unset on the PAN-OS side |
