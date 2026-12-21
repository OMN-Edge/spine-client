# Changelog

## 0.8.0

For Spine's clinic keys kept in a person's account, a clinic handed over, and a new printed recovery key. Nothing to change: this only adds.

New: a member may keep their key in their Spine account (an account with a second step at sign-in): `startClinicSignIn(page, { memberKeys: { pageKey, newSlot } })` asks Spine's page to make their keys from the account and seal them to a key pair the page made (`pageKeyPair`), which it puts in the fragment of the address the person comes back to: `memberSealedOf(location.hash)` reads them and `openMemberKeys` opens them and `memberKeyFor(keys, me.public_key)` finds a clinic's; `memberKeySlot` makes the label for a new one, which `newClinic(sodium, name, access, kept)` and `POST /api/backbone/invites/accept` take as `key_slot`, and `me.key_kept` says who keeps theirs so. `rekeyBody` makes the body of `PUT …/me/key` (a key moved into the account or back onto a device, or the owner's after every device was lost), `newRecovery` a new printed recovery key with the clinic's keys sealed to it (`PUT …/recovery`), and `fileRecoveryBody` a care file's key sealed to it (`PUT …/files/<file>/recovery`). `newCareFile` and `nextVersion` take the clinic's `recovery_set`, which Spine needs once the owner has replaced the recovery key (`409 recovery_changed` otherwise). A member's new key pair is told in the feed as `member_key`: ask a person to confirm it before sealing a care file's key to it. Handing the clinic to an admin is `backboneCall(at, 'POST', '/api/backbone/clinics/<id>/owner', { member_id })`.

## 0.7.0

For Spine's drop box vouched for by the app, and deposits followed by their own secret. **Changes an app must make:** Spine keeps no drop-box key without the app's certificate of it, and a patient's device gives an appointment link only to a key whose certificate the app's key it pinned checks. When an owner's or admin's page makes a version, it asks the app's server for `spineApp().dropboxCertificate(clinic, version, publicKey)` (sign only for a person whose checked ID token names them owner or admin of that clinic: `clinicsOf`) and sends it with the key; `setDropbox(sodium, at, clinic, version, keyPair, reviewers, certificate)` does both halves of that call. A clinic whose drop box was set up before shows `needs_certificate` (`GET /api/backbone/clinics/<id>/dropbox`): its people's devices give it no link until an owner or admin makes the next version, so make it from the app's update. A deposit is followed by its own secret: `startDeposit` gives `secret` once, and `depositState`, `finishDeposit` and `cancelDeposit` send it (`X-Deposit-Secret`); keep it with the deposit's id. A deposit's call without it is answered `404`.

New: `depositPlace(sodium, at, clinic, { clientId, signKey })` gives the drop box's key only when the app's own signing key vouched for it (`why`: `none`, `stale` or `not_vouched` otherwise), and `sealDepositHeader` seals a deposit's header only to such a key; `dropboxKeyMessage`, `signDropboxKey` and `dropboxCertified` are the pieces. `openReply` takes an optional `expect` (`{ clinic, dropboxVersion }`): give the clinic the link was asked for and the drop box's version now, and a reply for another clinic or sealed to an older version is refused. `dropboxCertificate` signs only a clinic id in Spine's form. Types `DepositAt`, `DepositPlace`, `VouchedDropbox`, `DepositHeader` and `Deposit`.

## 0.6.0

For Spine's word on who works at an app's clinics. Nothing to change: this only adds.

New: `clinicsOf(claims)` reads `spine_clinics` from a `clinic` sign-in's checked ID token (each of the person's clinics of this app, with their member id and `role`), for the app's server to give its own data's access by; `SpineEvent` carries the feed's `member_added`, `member_role` and `member_removed` with `clinic`, `member`, `role` and, for a removal, `reason` (`removed` or `account_deleted`); `spineApp().members(clinic)` reads one of the app's clinics' members with the app's assertion, each by the `sub` it knows; `setRole(at, clinic, member, role)` changes a member's role in place, from a page with an owner's or admin's session. Types `Role` and `ClinicPlace`.

## 0.5.0

For Spine's clinic sessions held in the person's page. **Changes an app must make:** a person of the clinic signs in from their own page, never through the app's server. Spine now sends a `clinic` sign-in's code back in the fragment, refuses it when redeemed with the app's secret, and binds the access token, the backbone session and every backbone call to a key the page made and cannot export (DPoP, RFC 9449); a session or token held by the app's server opens nothing, and every session made before is ended. `spineApp().backboneSession` is gone, and `spineApp().start` refuses a scope with `clinic`. `BackboneAt` takes the page's `key`, and `backboneCall` and `recordReader` prove each call with it.

New, in the page: `pageKey()` (a WebCrypto P-256 key whose private half cannot be exported; keep it in IndexedDB to stay signed in across a reload), `startClinicSignIn`, `codeFromFragment`, `finishClinicSignIn` (gives the access token, kept by the page, and the ID token, for the app's server to check with `checkIdToken`), `openBackbone`, `dpopProof` and `PageError`. A drop-box session (`depositSession`) is still the app's server's, with its own key: it opens nothing of the clinic's.

What it still trusts: the page code the app serves, which holds the key while it runs. A server that serves altered page code can still use the person's session while it is open.

## 0.4.0

For Spine's appointment links sealed to the clinic. **Changes an app must make:** a link is for one of the app's backbone clinics, and its address is sealed to that clinic's drop box, so the app's server keeps it only sealed. `appLink(clinic, state, startsAt, endsAt, note)` and `askLink(inbox, clinic, hours, note)` take the clinic's id; `openReply` gives `{ clinic, dropboxVersion, sealedAddress, opens, until }` in place of `address`, and refuses a reply with the address in the open. Keep `sealedAddress` with the appointment and give it to the clinic's people in the app, whose device opens it.

New: `openLinkAddress(sodium, sealedAddress, dropboxKeyPair, server)`, on a reviewer's device, opens the address with the drop box's key pair of the version the reply named and checks it is a share of that Spine. `appLink` may come back with `#error=invalid_request` (not a clinic of this app) or `#error=clinic_unavailable` (its drop box takes nothing now).

## 0.3.0

For Spine's patient key made on the patient's device. **Changes an app must make:** a patient's key for the copies is no longer made on the app's server. `keyShare`, `forgetKeyShare`, `patientLabel`, `patientHalf` and `patientSeed` are gone, as Spine no longer keeps a half of a patient's key; drop the patient key root from the app's settings.

New: `finish` gives `copyKey` at every approval (the public half of the patient's key for the app's copies and its version, for the care team to seal to: keep it with `sub` and take a new one only with a higher version), after checking the device's proof that it holds the key (`copyKeyProved`), so nobody who only knows a patient's public half can have it kept under their own sign-in. `start({ pageKey, copyKey, prompt: 'unlock' })` sends the key the app's page made for the sign-in, signed with the app's signing key for the signed-in patient's copy key (`page_key_sig`, `signPageKey`, `pageKeyMessage`); without `copyKey`, before the app knows the patient, the signature is unbound and Spine takes it only at a first approval. `finish(code, verifier, nonce, pageKey)` gives `pageSealed`, the seed sealed to that page, and refuses one sealed to another. In the page: `pageKeyPair` and `openPageSealed`.

## 0.2.0

For Spine's patient copies and anonymous uploads. **Changes an app must make:** `depositSession` now takes the clinic's id and is asked by the app's server with an assertion of its own key, as Spine now requires: it names no patient and needs no sign-in with `upload` (0.1.x sent the person's access token, which Spine refuses now). `Access` no longer has `everyone`, which Spine refuses: every patient has a care file.

New: `keyShare` and `forgetKeyShare` (Spine's half of a patient's key, asked by the app's server); `patientLabel`, `patientHalf`, `patientSeed` and `patientKeyPair` (a patient's key from the app's root and Spine's half, as Spine's guide writes it); `sealCopy` and `openCopy` (a patient's copy, sealed to their key with the clinic, file and copy named inside); `makeCopy`, `saveCopy`, `listCopies` and `endCopy` (the care team's routes); `readCopy`, `copyVersions` and `readCopyVersion` (the patient's browser, with no session); `deleteFile` (a file deleted with everything in it).

## 0.1.1

The email Spine gives at sign-in is held again to the check the code it came from had: only the characters an address may hold, so none with a comma, a quote, an angle bracket or a space (which a mail could read as two recipients or a name), at most 254 characters, and nothing invisible or that turns the text around (zero-width, direction marks, soft hyphen and the like). 0.1.0 let those through. The check is exported as `usableEmail`.

## 0.1.0

The first version. An app's server: signing a person in with Spine (PKCE, the ID token checked with Spine's published key, what the person's device sealed to the app opened), visits and other envelopes signed and sealed to the person's inbox, replies and appointment links checked, studies started and finished, the certificate for a cabinet's own key, the feed read with a signed assertion, backbone and deposit sessions. A clinic's people's devices: the clinic's keys, care files' keys, the recovery key and its written form, key codes, sealed records, a shared file's id, backbone calls and a record read in parts. Spine's chunked sealed format (SPS2, moved here from scan-kit 0.1.0) for a clinic's record and for a study, opened a chunk at a time; sending sealed bytes in pieces.
