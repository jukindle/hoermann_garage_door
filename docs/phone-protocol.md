# Phone protocol: opening and closing the door from an Android app

This is the contract between the phone app and the garage door installation. It is written for whoever builds the app. Everything the app needs is on this page; the rest of the repository is the other side of the contract.

## The idea in one paragraph

Each phone creates a key pair in its hardware keystore. The public key is compiled into the firmware of a small board at the door (a Raspberry Pi Pico, "the Pico"). To move the door, the app asks for a random challenge, signs the challenge together with the command, and sends the signature back. The Pico checks the signature and, if it fits, tells the drive to open or close. Home Assistant, Nabu Casa and the ESP32 in between only carry the messages. None of them holds a key, so none of them can move the door, and neither can anyone who breaks into them.

```mermaid
sequenceDiagram
    participant App as Phone app
    participant HA as Home Assistant (via Nabu Casa)
    participant ESP as ESP32 (ESPHome)
    participant Pico as Pico at the door
    App->>HA: get_challenge
    HA->>ESP: passes it on
    ESP->>Pico: passes it on
    Pico-->>App: challenge (16 random bytes, valid 30 s, one use)
    Note over App: sign(tag, challenge, command, key slot) in the keystore
    App->>HA: signed_command(challenge, key_slot, command, signature)
    HA->>ESP: passes it on
    ESP->>Pico: passes it on
    Note over Pico: verify with the stored public key (about 0.3 s)
    Pico-->>App: result ("ok" = the drive got the command)
```

## What the app has to do

1. **Once per phone:** create the key, show its public key and let the owner enter the key slot (a number) he gets back.
2. **Per command:** get a challenge, sign, send, show the result.
3. **Optionally:** show the door state.

### 1. The key

| Property | Value |
| --- | --- |
| Algorithm | ECDSA on NIST P-256 (`secp256r1`, also called `prime256v1`) |
| Digest | SHA-256 |
| Purpose | Sign only |
| Storage | `AndroidKeyStore`, hardware-backed. StrongBox where the phone has it, otherwise the TEE |
| Private key | Never leaves the keystore. No export, no backup. A new phone gets a new key |
| User authentication | Recommended: require biometric or device credential for every signature. Then a stolen, unlocked phone or another app cannot open the door |

**What the app shows as "public key":** the standard encoding `publicKey.getEncoded()` (X.509 SubjectPublicKeyInfo, 91 bytes), as base64 without line breaks. It is 124 characters long and starts with `MFkw`. Offer copy and share for it. The owner passes it to `tools/keys.py add <name> <key>`, which prints the **key slot**. The app needs a setting for that number (0 to 255).

The public key is not a secret. It only takes effect when the owner builds it into the Pico's firmware and flashes the Pico by hand.

Sketch in Kotlin:

```kotlin
val spec = KeyGenParameterSpec.Builder("garagentor", KeyProperties.PURPOSE_SIGN)
    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
    .setDigests(KeyProperties.DIGEST_SHA256)
    .setUserAuthenticationRequired(true)
    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
    .setIsStrongBoxBacked(true)            // retry without it on StrongBoxUnavailableException
    .build()
val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
kpg.initialize(spec)
val publicKeyBase64 = Base64.encodeToString(kpg.generateKeyPair().public.encoded, Base64.NO_WRAP)
```

### 2. One command

Both calls are Home Assistant actions of the ESPHome device, reached through Home Assistant's REST API. The base URL is the Home Assistant address: the Nabu Casa remote URL (`https://<id>.ui.nabu.casa`) from anywhere, or the local address at home. Every request carries `Authorization: Bearer <long-lived access token>` and `Content-Type: application/json`. Base URL, token and key slot are settings of the app.

`?return_response` is required on both calls; without it Home Assistant answers 400.

**Step 1: get a challenge**

```http
POST /api/services/esphome/garagentor_get_challenge?return_response
{}
```

```json
{"changed_states": [], "service_response": {"ok": true, "challenge": "0102030405060708090a0b0c0d0e0f10", "lifetime_s": 30}}
```

`challenge` is 16 bytes as 32 lowercase hex digits. On failure: `{"ok": false, "error": "..."}`, with the errors listed below.

**Step 2: sign**

The message to sign is exactly 34 bytes:

| Bytes | Content |
| --- | --- |
| 0 to 15 | The ASCII text `GARAGENTOR-CMD-1` |
| 16 to 31 | The challenge (the 16 bytes, not the hex text) |
| 32 | The command: `1` = open, `2` = close |
| 33 | The key slot of this phone |

Sign it with `SHA256withECDSA` (the keystore hashes the message itself; do not hash it first).

Android returns the signature in DER form (about 70 to 72 bytes). The Pico wants the **raw form: `r` then `s`, each exactly 32 bytes, big-endian, 64 bytes in total**. Convert it:

```kotlin
fun derToRaw(der: ByteArray): ByteArray {
    // DER: 30 len 02 lenR R 02 lenS S   (R and S may have a leading 00, or be shorter than 32 bytes)
    var i = if (der[1].toInt() and 0x80 != 0) 3 else 2
    val out = ByteArray(64)
    for (part in 0..1) {
        check(der[i] == 0x02.toByte())
        val len = der[i + 1].toInt()
        val value = der.copyOfRange(i + 2, i + 2 + len).dropWhile { it == 0.toByte() }.toByteArray()
        value.copyInto(out, part * 32 + 32 - value.size)
        i += 2 + len
    }
    return out
}
```

**Step 3: send**

```http
POST /api/services/esphome/garagentor_signed_command?return_response
{"challenge": "0102030405060708090a0b0c0d0e0f10", "key_slot": 0, "command": "open", "signature": "<128 hex digits>"}
```

```json
{"changed_states": [], "service_response": {"result": "ok"}}
```

| Field | Type | Content |
| --- | --- | --- |
| `challenge` | string | The challenge from step 1, unchanged |
| `key_slot` | integer | The slot of this phone |
| `command` | string | `"open"` or `"close"` |
| `signature` | string | The 64 raw bytes as 128 hex digits |

The answer arrives after the Pico has checked the signature, typically within one second and at most after 8 seconds. `ok` means the drive has been given the command. The door then needs its usual time to move; watch the door state for that.

**With user authentication per signature:** create the `Signature` object, wrap it in a `BiometricPrompt.CryptoObject`, and authenticate first. Fetch the challenge after the user has authenticated, then call `update()` and `sign()`. That keeps the time between challenge and command to about a second, well inside the 30 seconds.

### Results and what to do with them

| `result` or `error` | Meaning | App behaviour |
| --- | --- | --- |
| `ok` | The Pico accepted the signature and handed the command to the drive | Show success, follow the door state |
| `no_challenge` | The challenge was unknown, older than 30 s, already used, or replaced by a newer one (for example the other phone asked at the same moment) | Start again from step 1, once, without asking the user |
| `busy` | Another command is being checked right now | Wait a second, start again from step 1 |
| `not_ready` | The Pico has just started, or its verifier did not answer | Wait a second, start again |
| `bad_signature` | The signature does not fit the key in that slot, the challenge and the command | Do not retry. Wrong key slot in the settings, or this phone's key is not (or no longer) in the Pico |
| `unknown_key` | There is no key in that slot | Do not retry. Wrong slot, or the Pico was not flashed after `keys.py add` |
| `bus_down` | The drive is not talking to the Pico (drive without power, cable) | Show "door drive not reachable" |
| `timeout` | The ESP32 got no answer from the Pico (commands are switched off by the jumper at the Pico, wiring, old Pico firmware) | Show "door controller not reachable" |
| `invalid_request` | Malformed fields: wrong lengths, non-hex text, a command other than `open` or `close` | A bug in the app |
| `bad_command` | The Pico knows only open and close | A bug in the app |
| HTTP 401 | Wrong or revoked token | Ask for a new token |
| Any other HTTP error (400, 500) | The ESP32 is offline, or runs a config without these actions | Show "door controller offline" |

Rules that follow from the design:

- **A challenge is good for one attempt.** Every try, successful or not, needs a new one.
- **Only the newest challenge counts.** Two phones asking at the same moment: one of them gets `no_challenge` and repeats.
- **Never sign anything else with this key**, and never sign a challenge the user did not just ask for. A signature is an order to move the door.
- **Do not retry in a loop.** One automatic repeat on `no_challenge`, `busy` or `not_ready` is enough. An "ok" that got lost on the way back (network) may have moved the door; check the door state before repeating a command.

### 3. Door state

Read it from Home Assistant like any other entity (`GET /api/states/<entity_id>`, or the WebSocket API for live updates). With the ESPHome config of this repository:

| Entity | State |
| --- | --- |
| `sensor.garagentor_garagentor_status` | `Open`, `Closed`, `Opening`, `Closing`, `Stopped`, `Venting`, `Error` |
| `binary_sensor.garagentor_garagentor` | `on` = not closed, `off` = closed, `unknown` while the Pico is silent |
| `binary_sensor.garagentor_garagentor_bus_mcu_verbindung` | `on` while the door controller reports |
| `sensor.garagentor_garagentor_letzter_befehl` | The last signed command and its result, for example `open, key 0: ok` |

## Test without the hardware

`tools/phone_sim.py` (plain Python 3, no packages) contains both sides:

```bash
# a stand-in for Home Assistant and the Pico, with the app's public key in slot 0
python3 tools/phone_sim.py mock --slot 0=<public key from the app> --token secret --port 8123
```

Point the app at `http://<PC>:8123` with the token `secret`. The mock answers the two calls and the two state entities above in Home Assistant's format, applies the same rules (30 s, one use, newest challenge only) and really verifies the signature. Its door takes 8 seconds to move.

The same script is also a reference client: `python3 tools/phone_sim.py open --key <file> --slot 0 --url http://<PC>:8123 --token secret` does what the app must do, in about 30 lines (`command()` in the script).

### Test vector

To check message building and the signature format without a server:

| Item | Value |
| --- | --- |
| Challenge | `0102030405060708090a0b0c0d0e0f10` |
| Command, key slot | `open` (1), slot 0 |
| Message (34 bytes) | `4741524147454e544f522d434d442d31` `0102030405060708090a0b0c0d0e0f10` `01` `00` |
| SHA-256 of the message | `ba4698928e3c21ba96d039ff8e1939f7af7141630f31c4ee7ff04b4fd8961245` |
| Public key (test key, base64 SPKI) | `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPBpIGMrCSWoelpwk6/663gYxzl8MWtmRRwYgxi0Lzs37I4d1k4Gvj0k047TEmhHDjDeXQz8070No2ZikZd7szA==` |
| A valid signature, DER | `304402200ae32859faa289c47e875ac97e5ff3dcdab391e89d06aa477fe3d98caeebdf5e0220709a1ae21c4e65bf3a656abe6e6235c1ec9347b86e3af672732bd62b13b07cd9` |
| The same, raw (what to send) | `0ae32859faa289c47e875ac97e5ff3dcdab391e89d06aa477fe3d98caeebdf5e` `709a1ae21c4e65bf3a656abe6e6235c1ec9347b86e3af672732bd62b13b07cd9` |

ECDSA signatures differ every time, so the app's own signature over this message will not equal the one above. Check the app's output by verifying it with the app's public key (`Signature.verify`, after converting back to DER), or simply against the mock.

## What the token can and cannot do

The Home Assistant token lets the app call Home Assistant, nothing more. Somebody who steals it can read the door state and ask for challenges, but cannot produce a signature. Store it in the app's private storage (encrypted preferences) all the same; it gives access to the rest of the smart home. Create it for a separate, non-admin Home Assistant user.

## Reference

| Constant | Value | Where it is defined |
| --- | --- | --- |
| Tag in the signed message | `GARAGENTOR-CMD-1` | `lib/hcp1/hcp1.h` |
| Challenge length | 16 bytes | `lib/hcp1/hcp1.h` |
| Challenge lifetime | 30 s | `include/config.h` |
| Commands | 1 = open, 2 = close | `lib/hcp1/hcp1.h` |
| Action names | `esphome.garagentor_get_challenge`, `esphome.garagentor_signed_command` | `esphome/garagentor.yaml` |
| Signature check on the Pico | `verify_command()` | `lib/authcrypto/authcrypto.cpp` |
