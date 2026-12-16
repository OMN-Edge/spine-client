# Changelog

## 0.2.0

For Spine's patient copies and anonymous uploads. **Changes an app must make:** `depositSession` now takes the clinic's id and is asked by the app's server with an assertion of its own key, as Spine now requires: it names no patient and needs no sign-in with `upload` (0.1.x sent the person's access token, which Spine refuses now). `Access` no longer has `everyone`, which Spine refuses: every patient has a care file.

New: `keyShare` and `forgetKeyShare` (Spine's half of a patient's key, asked by the app's server); `patientLabel`, `patientHalf`, `patientSeed` and `patientKeyPair` (a patient's key from the app's root and Spine's half, as Spine's guide writes it); `sealCopy` and `openCopy` (a patient's copy, sealed to their key with the clinic, file and copy named inside); `makeCopy`, `saveCopy`, `listCopies` and `endCopy` (the care team's routes); `readCopy`, `copyVersions` and `readCopyVersion` (the patient's browser, with no session); `deleteFile` (a file deleted with everything in it).

## 0.1.1

The email Spine gives at sign-in is held again to the check the code it came from had: only the characters an address may hold, so none with a comma, a quote, an angle bracket or a space (which a mail could read as two recipients or a name), at most 254 characters, and nothing invisible or that turns the text around (zero-width, direction marks, soft hyphen and the like). 0.1.0 let those through. The check is exported as `usableEmail`.

## 0.1.0

The first version. An app's server: signing a person in with Spine (PKCE, the ID token checked with Spine's published key, what the person's device sealed to the app opened), visits and other envelopes signed and sealed to the person's inbox, replies and appointment links checked, studies started and finished, the certificate for a cabinet's own key, the feed read with a signed assertion, backbone and deposit sessions. A clinic's people's devices: the clinic's keys, care files' keys, the recovery key and its written form, key codes, sealed records, a shared file's id, backbone calls and a record read in parts. Spine's chunked sealed format (SPS2, moved here from scan-kit 0.1.0) for a clinic's record and for a study, opened a chunk at a time; sending sealed bytes in pieces.
