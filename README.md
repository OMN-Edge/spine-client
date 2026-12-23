# spine-client

An app's side of [Spine](https://github.com/OMN-Edge/spine)'s guides for clinic apps: signing a person in with Spine, sending visits and large files to their inbox, the app's feed, a clinic's keys and sealed records on the clinic backbone, and patients' keys and their copies of a care file. The guides are the contract: `docs/integrations.md` and `docs/clinic-backbone.md` in Spine's repository; this package is one way to follow them, and the step numbers in its comments are theirs.

It runs in Node 22 and in a browser. It carries no libsodium of its own: the app passes its loaded `libsodium-wrappers` or `libsodium-wrappers-sumo`. It imports nothing else.

Spine's own CI runs the released package against Spine, so a change to Spine that would break an app on a release of this package fails there first.

## What is in it

| Part | Where it runs | What it does |
|---|---|---|
| `spineApp(config)` | the app's server | Sign-in (`start`, `finish`, `checkIdToken`; `finish` gives the patient's key for the copies, `copyKey`, at every approval; `start({ pageKey, copyKey })` sends the page's key signed with the app's key for that patient, and `finish` gives the seed sealed to the page, `pageSealed`), the inbox (`inboxOpen`, `sendVisit`, `send`, `deliver`, `askLink`, `replies`, `openReply`, `appLink`), studies (`startStudy`, `studyState`, `finishStudy`, `dropStudy`), `certificate` for a cabinet's own key, the feed (`events`, with who joins, changes role or leaves the app's clinics); `clinicsOf(claims)` for the clinics and roles a `clinic` sign-in's ID token names; with an assertion of the app's own key, `members(clinic)` (a clinic's whole list) and `depositSession(clinic)` (a drop-box session for a patient the app signed in); `dropboxCertificate(clinic, version, publicKey)`, the app's signature over a version of a clinic's drop-box key, made for an owner's or admin's page. |
| `openSealedPart`, `assertion`, `sealEnvelope`, `jwtParts`, `usableEmail`, `signPageKey`, `pageKeyMessage` | either | The pieces `spineApp` is made of, for an app that needs one alone: a staff browser sealing a visit signed with a cabinet's key uses `sealEnvelope` with `via`. |
| `pageKey`, `startClinicSignIn`, `codeFromFragment`, `finishClinicSignIn`, `openBackbone`, `dpopProof` | the page of a clinic's person | Signing a person of the clinic in from their own page: a key the page made and cannot export, the code from the fragment redeemed with a proof by it and no secret, and the backbone session bound to it. The ID token goes to the app's server, which checks it with `checkIdToken`; the access token and the session never leave the page. |
| `openClinicKeys`, `openFileKeys`, `startCheck`, `invitationText`, `readInvitation`, `startMark`, `fileStart`, `sealToMembers`, `sealVersionsTo`, `sealClinicKeysTo`, `uncheckedOf` | the devices of a clinic's people | Which versions of a key a device believes, and whom it seals to: the first version checked against the member's mark (or, for a care file, the start kept in the app's own record), each later one against the proof made with an earlier one, and nothing sealed to a member's public key, or a recovery key, that is not the one the clinic's people keep as checked. Write only under `latest`; when it is null, `problem` says why. |
| `newClinic`, `nextVersion`, `newCareFile`, `nextFileVersion`, `keyPair`, `sealTo`, `openSealedKey`, `recoveryPair`, `recoveryText`, `recoveryFromText`, `fingerprint`, `sameCode`, `sharedFileId` | the devices of a clinic's people | The clinic backbone's keys. `K`, `F`, private keys and `R` never leave the device. `sealTo` and `openSealedKey` are the bare steps and check nothing: for a clinic's or a care file's key use the row above. |
| `setDropbox`, `dropboxKeyMessage`, `signDropboxKey`, `dropboxCertified` | an owner's or admin's page; either | A new version of the clinic's drop box, its private half sealed to each reviewer and its public half sent with the app's certificate of it (Spine keeps no key without one), and the certificate's message, signature and check. |
| `depositPlace`, `sealDepositHeader`, `startDeposit`, `depositState`, `finishDeposit`, `cancelDeposit` | the app's page, for its patient | A deposit to a clinic's drop box with the drop-box session the app's server opened: the drop box's key only once the app's own key checked its certificate, the header sealed only to such a key, and the deposit followed by the secret its start gave once. |
| `openLinkAddress` | the devices of a clinic's reviewers | A patient's appointment link, which `openReply` gives the app's server sealed to the clinic's drop box: opened with the drop box's key pair of the version the reply names, and checked to be a share of this Spine. |
| `sealRecord`, `openRecord`, `backboneCall`, `recordReader`, `openLargeRecord`, `deleteFile` | the devices of a clinic's people | Records sealed with the clinic and the file inside, calls with the person's backbone session, each proved by the page's key, a member's role changed in place (`setRole`), a record read in parts (`Range` with `If-Range`), a large record opened a chunk at a time, a file deleted with everything in it (by the owner or an admin). |
| `pageKeyPair`, `openPageSealed`, `patientKeyPair` | the app's page | A patient's key for the app's copies, made on the patient's own device (Spine's backbone guide, step 10): the page makes a key pair for the sign-in and gives its public half to `start`, and opens the seed the device sealed to it (`pageSealed`, passed on unopened by the app's server) as the patient's key pair, kept in memory for the visit. |
| `sealCopy`, `makeCopy`, `saveCopy`, `listCopies`, `endCopy` | the devices of a clinic's people | A patient's copy of a care file, sealed to the patient's public key with the clinic, the file and (from its second version) the copy named inside, made, saved over the version it replaces, listed and ended. |
| `readCopy`, `copyVersions`, `readCopyVersion`, `openCopy` | the patient's browser | A copy read by its id with no session, and opened with the patient's key only as the copy it was read as. |
| `sealFile`, `sealedSource`, `studySource`, `openFile`, `openHead`, `openChunk`, `openChunked`, … | either | `SPS2`, the chunked sealed format of a large record and of a study: sealed a piece at a time as an upload asks for it, opened a chunk at a time, each chunk only as that chunk of that record or study. At most three reads at once (Spine gives an account eight read slots), a failed read tried twice more. |
| `sendPieces` | either | Sealed bytes sent in `Content-Range` pieces, going on from what Spine says it holds. |

## Using it

```ts
import sodium from 'libsodium-wrappers';
import { spineApp } from '@omn-edge/spine-client';

await sodium.ready;
const spine = spineApp({
  url: 'https://spine.example', clientId, redirectUri: 'https://app.example/back', name: 'Cabinet App',
  keys: { sign: { public, private }, box: { public, private } }, sodium,
});

const { url, state, verifier, nonce } = await spine.start({ scope: ['openid', 'email', 'profile', 'visits'] });
// … send the person to `url`, keep state, verifier and nonce; when they come back with ?code=…&state=…:
const person = await spine.finish(code, verifier, nonce);
if (person.sealed?.inbox) await spine.sendVisit(person.sealed.inbox, { date: '2026-12-01', title: 'Control', files: [] });
```

Ask for everything the app will need in one approval: a later approval with less replaces the first.

## Installing it

From a release:

```bash
npm install https://github.com/OMN-Edge/spine-client/releases/download/v0.2.0/omn-edge-spine-client-0.2.0.tgz
```

The lockfile keeps the file's hash, so a file replaced on the release fails the install.

## Checks

`./scripts/check.sh` (what CI runs): the type-check, the tests (vitest, against a stand-in Spine and on invented keys and bytes), and the packed package, built from nothing, holding its code and types.

## Releasing

Raise `version` in `package.json` and add the version to `CHANGELOG.md`, merge to `main`, then tag that commit `v<version>` and push the tag. The release workflow (`.github/workflows/release.yml`) runs the checks, attaches the packed package to a GitHub release of the tag, and, when the repository's variable `NPM_PUBLISH` is `true`, publishes it to npm through npm's trusted publishing. A published version is never changed: a fix is the next version.

## Licence

MIT (`LICENSE`).
