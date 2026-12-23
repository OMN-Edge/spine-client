/**
 * @omn-edge/spine-client: an app's side of Spine's guides for clinic apps (`docs/integrations.md`) and for the clinic backbone (`docs/clinic-backbone.md`). Runs in Node 22 and
 * in a browser; the app hands it its own loaded libsodium.
 */
export { toB64, fromB64, type Sodium } from './sodium.js';
export {
  spineApp, clinicsOf, assertion, openSealedPart, sealEnvelope, visitFiles, jwtParts, usableEmail, pageKeyMessage, signPageKey, copyKeyProved, SpineError,
  type SpineApp, type ClinicPlace, type Role, type AppConfig, type SealedPart, type SignedIn, type SpineEvent, type Inbox, type VisitFile,
} from './app.js';
export {
  keyPair, sealTo, openSealedKey, openLinkAddress, recoveryPair, recoveryText, recoveryFromText, fingerprint, sameCode, clinicIdOf, newClinic, checkedRecovery, nextVersion, newCareFile, nextFileVersion, sharedFileId, sealRecord, openRecord,
  backboneCall, setRole, recordReader, openLargeRecord, deleteFile, makeCopy, saveCopy, listCopies, endCopy, type RecoveryKey, type KeyPair, type Access, type BackboneAt,
} from './backbone.js';
export {
  linkVersion, startCheck, isStartCheck, readCheck, invitationText, readInvitation, startMark, fileStart, openClinicKeys, openFileKeys, uncheckedOf, sealToMembers, sealVersionsTo, sealClinicKeysTo,
  UncheckedKeyError, type KeyPlace, type KeyLink, type SealedVersion, type OpenedVersions, type Member, type CheckedKeys,
} from './key-chain.js';
export {
  pageKeyPair, openPageSealed, patientKeyPair, sealCopy, openCopy, readCopy, copyVersions, readCopyVersion, type CopyPlace, type CopyAt,
} from './patient.js';
export {
  CHUNK, START, MAX_BYTES, MAX_STUDY, bigKey, chunkRange, chunksOf, sealedSize, sealHead, sealChunk, openHead, openChunk, openFile, sealFile, sealedSource, studySource, contentHash,
  type Place, type Sps2Header, type SealedSource,
} from './sps2.js';
export { pageKey, dpopProof, startClinicSignIn, codeFromFragment, memberSealedOf, finishClinicSignIn, openBackbone, PageError, type PageKey, type ClinicPage } from './page.js';
export { memberKeySlot, openMemberKeys, memberKeyFor, rekeyBody, newRecovery, fileRecoveryBody, type MemberKey } from './member-keys.js';
export { openChunked, ChunkError, KEEP_CHUNKS, READS_AT_ONCE, type Chunked, type ReadRange } from './chunked.js';
export { sendPieces, heldUpTo, type Upload, type PieceSource, type PieceOptions } from './pieces.js';
export { dropboxKeyMessage, signDropboxKey, dropboxCertified } from './dropbox-key.js';
export {
  setDropbox, depositPlace, sealDepositHeader, startDeposit, depositState, finishDeposit, cancelDeposit, type DepositAt, type DepositPlace, type VouchedDropbox, type DepositHeader, type Deposit,
} from './deposits.js';
