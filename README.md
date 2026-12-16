# spine-client

An app's side of [Spine](https://github.com/OMN-Edge/spine)'s guides for clinic apps: signing a person in with Spine, sending visits and large files to their inbox, the app's feed, a clinic's keys and sealed records on the clinic backbone, and patients' keys and their copies of a care file. The guides are the contract: `docs/integrations.md` and `docs/clinic-backbone.md` in Spine's repository; this package is one way to follow them, and the step numbers in its comments are theirs.

It runs in Node 22 and in a browser. It carries no libsodium of its own: the app passes its loaded `libsodium-wrappers` or `libsodium-wrappers-sumo`. It imports nothing else.

Spine's own CI runs the released package against Spine, so a change to Spine that would break an app on a release of this package fails there first.

## What is in it

| Part | Where it runs | What it does |
|---|---|---|
| `spineApp(config)` | the app's server | Sign-in (`start`, `finish`, `checkIdToken`), the inbox (`inboxOpen`, `sendVisit`, `send`, `deliver`, `askLink`, `replies`, `openReply`, `appLink`), studies (`startStudy`, `studyState`, `finishStudy`, `dropStudy`), `certificate` for a cabinet's own key, the feed (`events`), `backboneSession`; with an assertion of the app's own key, `depositSession(clinic)` (a drop-box session for a patient the app signed in), `keyShare` and `forgetKeyShare` (Spine's half of a patient's key). |
| `openSealedPart`, `assertion`, `sealEnvelope`, `jwtParts`, `usableEmail` | either | The pieces `spineApp` is made of, for an app that needs one alone: a staff browser sealing a visit signed with a cabinet's key uses `sealEnvelope` with `via`. |
| `newClinic`, `nextVersion`, `newCareFile`, `keyPair`, `sealTo`, `openSealedKey`, `recoveryPair`, `recoveryText`, `recoveryFromText`, `fingerprint`, `sameCode`, `sharedFileId` | the devices of a clinic's people | The clinic backbone's keys. `K`, `F`, private keys and `R` never leave the device. |
| `sealRecord`, `openRecord`, `backboneCall`, `recordReader`, `openLargeRecord`, `deleteFile` | the devices of a clinic's people | Records sealed with the clinic and the file inside, calls with the person's backbone session, a record read in parts (`Range` with `If-Range`), a large record opened a chunk at a time, a file deleted with everything in it (by the owner or an admin). |
| `patientLabel`, `patientHalf`, `patientSeed`, `patientKeyPair` | the app's server | A patient's key for one who signs in with no key of their own: the app's half from its patient key root, Spine's half from `keyShare`, the same key pair every time. The root stays in the app's settings, never in its database, and apart from its signing key. |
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
