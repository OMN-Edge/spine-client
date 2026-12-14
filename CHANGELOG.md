# Changelog

## 0.1.1

The email Spine gives at sign-in is held again to the check the code it came from had: only the characters an address may hold, so none with a comma, a quote, an angle bracket or a space (which a mail could read as two recipients or a name), at most 254 characters, and nothing invisible or that turns the text around (zero-width, direction marks, soft hyphen and the like). 0.1.0 let those through. The check is exported as `usableEmail`.

## 0.1.0

The first version. An app's server: signing a person in with Spine (PKCE, the ID token checked with Spine's published key, what the person's device sealed to the app opened), visits and other envelopes signed and sealed to the person's inbox, replies and appointment links checked, studies started and finished, the certificate for a cabinet's own key, the feed read with a signed assertion, backbone and deposit sessions. A clinic's people's devices: the clinic's keys, care files' keys, the recovery key and its written form, key codes, sealed records, a shared file's id, backbone calls and a record read in parts. Spine's chunked sealed format (SPS2, moved here from scan-kit 0.1.0) for a clinic's record and for a study, opened a chunk at a time; sending sealed bytes in pieces.
