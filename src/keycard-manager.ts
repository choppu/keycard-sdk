import { bytesToHex as toHex, randomBytes } from '@noble/hashes/utils.js';
import { ApplicationInfo } from "./application-info.ts";
import { CardChannel } from "./card-channel.ts";
import { Commandset } from "./commandset.ts";
import { KeycardManagerArgs, KeycardManagerResponse, KeycardManagerResponseData } from "./types/keycard-manager-types.ts";
import { PairingStorage } from './pairing-storage.ts';
import { CryptoUtils } from './crypto-utils.ts';
import { Certificate } from './certificate.ts';
import { CardIOError, UntrustedCAError, WrongPINException } from './apdu-exception.ts';
import { Pairing } from './pairing.ts';
import { ApplicationStatus } from './application-status.ts';
import { Constants } from './constants.ts';
import { BIP32KeyPair } from './bip32key.ts';
import { Mnemonic } from './mnemonic.ts';
import KeycardEventEmitter from './keycard-event-emitter.ts';
import { WhitelistedPubKeysStorage } from './whitelisted-cards-storage.ts';

export const PAIRED = 0;
export const SECURE_CHANNEL_OPENED = 0;
export const LOADED = 1;

export const CardInitializeError = 0xca17;
export const CardPairingError = 0xca61;
export const CardSecureChannelError = 0xca53;
export const CardLoadKeyError = 0xca13;
export const CardAuthenticationError = 0xcaa4;
export const CardUntrustedCAError = 0xcaa5;
export const CardPinVerificationError = 0xca91;
export const CardRequiredStateError = 0xca83;
export const CardCmdExecutionError = 0xc095;


export const defaultPairingPassword = new Uint8Array([
  0x67, 0x5d, 0xea, 0xbb, 0x0d, 0x7c, 0x72, 0x4b,
  0x4a, 0x36, 0xca, 0xad, 0x0e, 0x28, 0x08, 0x26,
  0x15, 0x9e, 0x89, 0x88, 0x6f, 0x70, 0x82, 0x53,
  0x5d, 0x43, 0x1e, 0x92, 0x48, 0x48, 0xbc, 0xf1,
]);

export class KManagerError extends Error {
  errorCode: number;
  cardData: any;

  constructor(message: string, errorCode: number, data: any) {
    super(message);
    this.cardData = data;
    this.errorCode = errorCode;
  }
}

export class KeycardManager  {
  pairingStorage: PairingStorage;
  whitelistedPKStorage: WhitelistedPubKeysStorage | undefined;
  emitter: KeycardEventEmitter;

  constructor(pairingStorage: PairingStorage, whitelistedPKStorage?: WhitelistedPubKeysStorage) {
    this.emitter = new KeycardEventEmitter();
    this.pairingStorage = pairingStorage;

    if(whitelistedPKStorage) {
      this.whitelistedPKStorage = whitelistedPKStorage;
    }
  }

  private generatePIN(): string {
    let hexStr = toHex(randomBytes(8));
    return parseInt(hexStr, 16).toString().substring(0, 6);
  }

  private generatePUK(): string {
    let hexStr = toHex(randomBytes(8));
    return (parseInt(hexStr, 16)).toString().substring(0, 12);
  }

  private async verifyAuthenticity(cmdSet: Commandset, instanceUID: Uint8Array, skipVerificationUID: Uint8Array[], caPublicKeys: Uint8Array[]): Promise<boolean> {
    let cardCaPubKey: Uint8Array | null = null;

    try {
      if (caPublicKeys.length > 0) {
        let rawChallenge = CryptoUtils.getRandomBytes(32);
        let data = (await cmdSet.identifyCard(rawChallenge)).checkOK().data;
        cardCaPubKey = Certificate.verifyIdentity(rawChallenge, data);
      }
    } catch (err: any) {
      if (err instanceof CardIOError) {
        throw err;
      }
    }

    const uidSkipped = skipVerificationUID.some(uid => CryptoUtils.Uint8ArrayEqual(uid, instanceUID));

    if (cardCaPubKey !== null) {
      if (caPublicKeys.some(ca => CryptoUtils.Uint8ArrayEqual(ca, cardCaPubKey!)) || uidSkipped) {
        return true;
      }

      throw new UntrustedCAError(cardCaPubKey);
    }

    return uidSkipped;
  }

  private async tryAutoPair(pairingPassword: string | Uint8Array, cmdSet: Commandset, pairingStorage: PairingStorage, uid: Uint8Array): Promise<{ paired: boolean, pairing: string | null }> {
    try {
      await cmdSet.autoPair(pairingPassword);
      let pairing = cmdSet.getPairing()!.toBase64();

      if (cmdSet.getPairing()!.pairingIndex != 0xFF) {
        await pairingStorage.putPairing(uid, pairing);
      }

      return { paired: true, pairing: pairing }
    } catch (err: any) {
      return { paired: false, pairing: null };
    }
  }

  async runOnSecureChannel(channel: CardChannel, state: number, args: KeycardManagerArgs, cbFunc: (cmdSet: Commandset) => Promise<any>): Promise<KeycardManagerResponse> {
    let sessionPin: string | undefined;
    let initialized: boolean;
    let cardAuthentic: boolean;
    let paired: boolean;
    let keyLoaded: boolean;
    let pinRetry: number;
    let pukRetry: number;
    let pairing: string;

    let sessionPairingPassword: string | Uint8Array = defaultPairingPassword;

    const whitelistedPubKeys = this.whitelistedPKStorage ? (await this.whitelistedPKStorage?.getWhitelistedPubKeys()) : undefined;

    try {
      let cmdSet = new Commandset(channel, args.caPublicKeys, whitelistedPubKeys);
      let respData: KeycardManagerResponseData = {} as KeycardManagerResponseData;
      let applicationInfo!: ApplicationInfo;

      try {
        applicationInfo = new ApplicationInfo((await cmdSet.select()).checkOK().data);
      } catch (err: any) {
        if (err instanceof UntrustedCAError) {
          respData.cardInfo = cmdSet.applicationInfo!;
          respData.untrustedCaPubKey = err.caPubKey;
          throw new KManagerError(`Card certificate verification failed. ${err}`, CardUntrustedCAError, respData);
        }

        throw err;
      }

      initialized = applicationInfo.initializedCard;
      cardAuthentic = true;
      sessionPin = args.pin || args.newPin;

      respData.cardInfo = applicationInfo;

      if (!initialized) {
        if (!sessionPin) {
          respData.type = CardInitializeError;
          respData.message = "Error: Card initialization failed. PIN is missing.";
          return { status: 'error', data: respData }
        }

        let puk = args.newPuk ? args.newPuk : this.generatePUK();
        sessionPairingPassword = args.newPairingPassword ? args.newPairingPassword : sessionPairingPassword;
        let altPin = args.duressPin ? args.duressPin : this.generatePIN();

        try {
          (await cmdSet.init(sessionPin, puk, sessionPairingPassword, altPin)).checkOK();
          applicationInfo = new ApplicationInfo((await cmdSet.select()).checkOK().data);
          initialized = true;
          respData.cardInfo = applicationInfo;
          this.emitter.emit("card-initialized", respData);
        } catch (err: any) {
          throw new KManagerError(`Card initialization error. ${err}.`, CardInitializeError, respData);
        }
      }

      if (applicationInfo.appVersion < 0x0400) {
        paired = await this.pairingStorage.getPairing(applicationInfo.instanceUID) != null;
        respData.paired = paired;

        if (!paired) {
          if (!args.skipVerificationUID || !args.caPublicKeys) {
            respData.type = CardAuthenticationError;
            respData.message = "Error: Card authentication failed. skipVerificationUID and/or cardPublicKeys are missing.";
            return { status: 'error', data: respData };
          }

          try {
            cardAuthentic = await this.verifyAuthenticity(cmdSet, applicationInfo.instanceUID, args.skipVerificationUID!, cmdSet.caPublicKeys);
          } catch (err: any) {
            if (err instanceof UntrustedCAError) {
              respData.cardAuthentic = false;
              respData.untrustedCaPubKey = err.caPubKey;
              throw new KManagerError(`Card is not authentic. ${err}`, CardUntrustedCAError, respData);
            }

            throw err;
          }

          respData.cardAuthentic = cardAuthentic;

          if (!cardAuthentic) {
            throw new KManagerError('Card is not authentic.', CardAuthenticationError, respData);
          }

          this.emitter.emit("card-authentic", respData);

          try {
            sessionPairingPassword = args.pairingPassword ? args.pairingPassword : sessionPairingPassword;
            let r = await this.tryAutoPair(sessionPairingPassword, cmdSet, this.pairingStorage, applicationInfo.instanceUID)

            paired = r.paired;
            respData.paired = paired;

            if (r.pairing) {
              pairing = r.pairing;
            }
            this.emitter.emit("card-paired", respData);
          } catch (err: any) {
            throw new KManagerError(`Card pairing error. ${err}`, CardPairingError, respData);
          }
        }

        try {
          let storedPairing = await this.pairingStorage.getPairing(applicationInfo.instanceUID);

          if (storedPairing) {
            pairing = await this.pairingStorage.getPairing(applicationInfo.instanceUID) as string;
          }

          cmdSet.setPairing(Pairing.fromString(pairing!));
          (await cmdSet.autoOpenSecureChannel());
          this.emitter.emit("secure-channel-opened", respData);
        } catch (err: any) {
          if (!(err instanceof CardIOError)) {
            await this.pairingStorage.deletePairing(applicationInfo.instanceUID);
          }

          if (!args.skipVerificationUID || !args.caPublicKeys) {
            respData.type = CardAuthenticationError;
            respData.message = "Error opening secure channel. Card authentication failed. skipVerificationUID and/or cardPublicKeys are missing.";
            return { status: 'error', data: respData };
          }

          try {
            cardAuthentic = await this.verifyAuthenticity(cmdSet, applicationInfo.instanceUID, args.skipVerificationUID!, cmdSet.caPublicKeys);
          } catch (err: any) {
            if (err instanceof UntrustedCAError) {
              respData.cardAuthentic = false;
              respData.untrustedCaPubKey = err.caPubKey;
              throw new KManagerError(`Error opening secure channel. ${err}`, CardUntrustedCAError, respData);
            }

            throw err;
          }

          if (cardAuthentic) {
            let r = await this.tryAutoPair(sessionPairingPassword, cmdSet, this.pairingStorage, applicationInfo.instanceUID);
            paired = r.paired;

            if (r.pairing) {
              pairing = r.pairing;
            }

            if (paired) {
              cmdSet.setPairing(Pairing.fromString(pairing!));
              (await cmdSet.autoOpenSecureChannel());
            } else {
              throw new KManagerError(`Error opening secure channel. ${err}`, CardPairingError, respData);
            }
          } else {
            throw new KManagerError(`Error opening secure channel. ${err}`, CardPairingError, respData);
          }
        }
      } else {
        try {
          await cmdSet.autoOpenSecureChannel();

          if(this.whitelistedPKStorage) {
            const cert = Certificate.fromTLV(applicationInfo.certificateData);
            respData.whitelistedPubKey = cert.identPub;
            await this.whitelistedPKStorage.addPubKeyToWhitelisted(cert.identPub);
            this.emitter.emit("card-whitelisted", respData);
          }

        } catch(err: any) {
          throw new KManagerError(`Error opening secure channel. ${err}`, CardSecureChannelError, respData);
        }
      }

      if (!sessionPin) {
        respData.type = CardPinVerificationError;
        respData.message = "Error: Pin verification error. PIN is missing.";
        return { status: 'error', data: respData };
      }

      let status = new ApplicationStatus((await cmdSet.getStatus(Constants.GET_STATUS_P1_APPLICATION)).checkOK().data);

      pinRetry = status.pinRetryCount;
      pukRetry = status.pukRetryCount;
      respData.pinRetry = pinRetry;
      respData.pukRetry = pukRetry;

      try {
        (await cmdSet.verifyPIN(sessionPin)).checkAuthOK();
        this.emitter.emit("card-pin-verified", respData);
      } catch (err: any) {
        if (err instanceof WrongPINException) {
          pinRetry--;
          respData.pinRetry = pinRetry;
        }

        throw new KManagerError(`Error verifying PIN. ${err}`, CardPinVerificationError, respData);
      }

      if (state == PAIRED || SECURE_CHANNEL_OPENED) {
        try {
          respData.cbFuncResponse = await cbFunc(cmdSet);
          this.emitter.emit("cmd-executed", respData);
          return { status: 'success', data: respData };
        } catch (err: any) {
          throw new KManagerError(`Error executing callback function. ${err}`, CardCmdExecutionError, respData);
        }
      } else if (state == LOADED) {
        keyLoaded = new ApplicationStatus((await cmdSet.getStatus(Constants.GET_STATUS_P1_APPLICATION)).checkOK().data).hasMasterKey;

        if (!keyLoaded) {
          if (!args.mnemonic || args.mnemonic.length == 0) {
            respData.type = CardLoadKeyError;
            respData.message = "Error: Load key error. Mnemonic is missing.";
            return { status: 'error', data: respData };
          }

          try {
            let keyPair = BIP32KeyPair.fromBinarySeed(Mnemonic.toBinarySeed(args.mnemonic));
            (await cmdSet.loadBIP32KeyPair(keyPair)).checkOK();
            keyLoaded = true;
          } catch (err: any) {
            throw new KManagerError(`Error loading key. ${err}`, CardLoadKeyError, respData);

          }
        }

        try {
          respData.cbFuncResponse = await cbFunc(cmdSet);
          this.emitter.emit("cmd-executed", respData);
          return { status: 'success', data: respData };
        } catch (err: any) {
          throw new KManagerError(`Error executing callback function. ${err}`, CardCmdExecutionError, respData);
        }
      }

      respData.type = CardRequiredStateError;
      respData.message = `Error: Can't execute callback function. Card state must be PAIRED or LOADED. Requested state - ${state}`;
      return { status: 'error', data: respData };
    } catch (err: any) {
      throw (err);
    }
  }
}
