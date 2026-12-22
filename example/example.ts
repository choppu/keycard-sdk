import { Buffer } from "buffer";
import { Keycard } from "../dist/index.js"
import type { RecoverableSignatureProps } from "../dist/types/recoverable-signature-types.js";
import pcsclite from "@nonth/pcsclite";
import process from "process";
import { SIGN_P2_BIP340_SCHNORR } from "../dist/commandset.js";
import { CryptoUtils } from "../dist/crypto-utils.js";
import { GlobalPlatformCommandset } from "../dist/global-platform-commandset.js";
import { GlobalPlatformConstants } from "../dist/global-platform-constants.js";
import { SCP02Keys } from "../dist/scp02-keys.js";
import { CryptoUtils } from "../dist/crypto-utils.js";

const pcsc = pcsclite();

const ownCardManagerKey = new Uint8Array(16).fill(0x11);
const ownCardManagerKeys = new SCP02Keys(ownCardManagerKey, ownCardManagerKey, ownCardManagerKey);
const zerosKey = new Uint8Array(16);
const seqKey = new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]);

const caPubKey = new Uint8Array([
  0x02, 0x58, 0x77, 0x22, 0x0a, 0xaa, 0xe6, 0xe5,
  0x4a, 0x6f, 0x97, 0x46, 0x02, 0xd5, 0x99, 0x5c,
  0x0f, 0xe2, 0x4a, 0x3e, 0xa7, 0xdd, 0xab, 0xd8,
  0x64, 0x4b, 0xec, 0x79, 0x5b, 0x9d, 0xa0, 0x07,
  0x43
]);

const cardPin = "000000";
const cardPuk = "123456123456";

const isdAid = new Uint8Array([0xa0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00]);

const peerPub = new Uint8Array(Buffer.from("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", "hex"));
const eip1581Path = new Keycard.KeyPath("m/43'/60'/1581'/0/0");
const nip44Path = new Keycard.KeyPath("m/44'/1237'/0'/0/0");

function hx(arr: Uint8Array): string {
  return Buffer.from(arr).toString('hex');
}

function createChannel(): any {
  pcsc.on('reader', function (reader: any) {
    reader.on('error', function (err: any) {
      throw new Error(err);
    });

    reader.on('status', function (status: any) {
      let changes = reader.state ^ status.state;

      if (!changes) {
        throw new Error("Error");
      }

      if ((changes & reader.SCARD_STATE_PRESENT) && (status.state & reader.SCARD_STATE_PRESENT)) {
        reader.connect({ share_mode: reader.SCARD_SHARE_EXCLUSIVE }, async function (err: any, protocol: any) {
          if (err) {
            throw new Error(err);
          }

          try {
            let channel = new Keycard.PCSCCardChannel(reader, protocol);
            let cmdSet = new Keycard.Commandset(channel, [caPubKey]) as any;

            if (cmdSet) {
              console.log("Selecting card");
              (await cmdSet.select()).checkOK();

              if (cmdSet.applicationInfo.initializedCard == false) {
                let pairingPass = (cmdSet.applicationInfo.appVersion < 0x0400) ? undefined : "KeycardDefaultPairing";
                (await cmdSet.init(cardPin, cardPuk, pairingPass)).checkOK();
                (await cmdSet.select()).checkOK();
              }

              console.log("Application Info");

              if(cmdSet.applicationInfo.appVersion < 0x0400) {
                console.log("InstanceUID: " + hx(cmdSet.applicationInfo.instanceUID));
                console.log("SecureChannel Public Key: " + hx(cmdSet.applicationInfo.secureChannelPubKey));
                console.log("Free pairing slots: " + cmdSet.applicationInfo.freePairingSlots);
              } else {
                console.log("Certificate: " + hx(cmdSet.applicationInfo.certificateData));
              }

              console.log("App Version: " + cmdSet.applicationInfo.getAppVersionString());

              if (cmdSet.applicationInfo.hasMasterKey()) {
                console.log("Key UID: " + hx(cmdSet.applicationInfo.keyUID));
              } else {
                console.log("The card has no master key");
              }

              console.log("Capabilities: " + cmdSet.applicationInfo.capabilities);
              console.log("Has Secure Channel: " + cmdSet.applicationInfo.hasSecureChannelCapability());
              console.log("Has Key Management: " + cmdSet.applicationInfo.hasKeyManagementCapability());
              console.log("Has Credentials Management: " + cmdSet.applicationInfo.hasCredentialsManagementCapability());
              console.log("Has NDEF capability: " + cmdSet.applicationInfo.hasNDEFCapability());
              console.log("Has Factory Reset capability: " + cmdSet.applicationInfo.hasFactoryResetCapability());

              if (cmdSet.applicationInfo.appVersion < 0x0400) {
                console.log("Pairing");
                await cmdSet.autoPair("KeycardDefaultPairing");

                let pairing = cmdSet.getPairing();
                console.log("Pairing with card is done.");
                console.log("Pairing index: " + pairing.pairingIndex);
                console.log("Pairing key: " + hx(pairing.pairingKey));

                console.log("Open secure channel");
              }

              await cmdSet.autoOpenSecureChannel();

              let status = new Keycard.ApplicationStatus((await cmdSet.getStatus(Keycard.Constants.GET_STATUS_P1_APPLICATION)).checkOK().data);

              console.log("PIN retry counter: " + status.pinRetryCount);
              console.log("PUK retry counter: " + status.pukRetryCount);
              console.log("Has master key: " + status.hasMasterKey);

              let mnemonic = new Keycard.Mnemonic((await cmdSet.generateMnemonic(Keycard.Constants.GENERATE_MNEMONIC_12_WORDS)).checkOK().data);
              mnemonic.fetchBIP39EnglishWordlist();

              console.log("Generated mnemonic phrase: " + mnemonic.toMnemonicPhrase());
              console.log("Binary seed: " + hx(mnemonic.toBinarySeed()));

              console.log("Verify PIN");
              (await cmdSet.verifyPIN(cardPin)).checkAuthOK();

              if (!status.hasMasterKey) {
                (await cmdSet.loadBIP32KeyPair(mnemonic.toBIP32KeyPair())).checkOK();
              }

              let extendedKey = Keycard.BIP32KeyPair.extendedKey((await cmdSet.exportExtendedKey(0, "m/44'/60'/0'/0", false)).checkOK().data);
              console.log("Derived key 0: " + hx(extendedKey.deriveChild(0).publicKey!));
              console.log("Derived key 1: " + hx(extendedKey.deriveChild(1).publicKey!));
              console.log("Derived key 2: " + hx(extendedKey.deriveChild(2).publicKey!));

              if (cmdSet.applicationInfo.appVersion >= 0x0400) {
                const ecdhEip1581PathData = new Uint8Array(65 + eip1581Path.data.length);
                ecdhEip1581PathData.set(peerPub, 0);
                ecdhEip1581PathData.set(eip1581Path.data, 65);

                const ecdhEip1581PatResp = (await cmdSet.ecdh(ecdhEip1581PathData)).checkOK();
                console.log("ECDH with eip1581Path shared x: " + hx(ecdhEip1581PatResp.data));

                const ecdhNip44PathhData = new Uint8Array(65 + nip44Path.data.length);
                ecdhNip44PathhData.set(peerPub, 0);
                ecdhNip44PathhData.set(nip44Path.data, 65);

                const ecdhNip44PathResp = (await cmdSet.ecdh(ecdhNip44PathhData)).checkOK();
                console.log("ECDH with nip44Path shared x: " + hx(ecdhNip44PathResp.data));
              } else {
                console.log("ECDH is not supported by this applet version");
              }

              if (cmdSet.applicationInfo.hasNDEFCapability() && cmdSet.applicationInfo.appVersion >= 0x0302) {
                const ndef = await cmdSet.getNDEF();
                console.log("NDEF: " + hx(ndef));
              } else {
                console.log("NDEF read is not supported by this applet version");
              }

              let hash = Keycard.CryptoUtils.stringToUint8Array("thiscouldbeahashintheorysoitisok");
              let signature = new Keycard.RecoverableSignature({ hash: hash, tlvData: (await cmdSet.signWithPath(hash, "m/44'/60'/0'/0/1", false)).checkOK().data } as RecoverableSignatureProps);

              console.log("Signed hash: " + hx(hash));
              console.log("Recovery ID: " + signature.recId);
              console.log("Rec address: " + hx(signature.getEthereumAddress()));
              console.log("R: " + hx(signature.r!));
              console.log("S: " + hx(signature.s!));

              if (cmdSet.applicationInfo.appVersion >= 0x0400) {
                const schnorrSignature = (await cmdSet.signWithPath(hash, "m/44'/60'/0'/0/1", false, SIGN_P2_BIP340_SCHNORR)).checkOK().data;
                const isValidSig = await CryptoUtils.verifySchnorrSignature(hash, schnorrSignature);

                console.log("Compressed public key - " + hx(CryptoUtils.compressPublicKey(CryptoUtils.extractPublicKeyFromSignature(schnorrSignature))));
                console.log("Signature - " + hx(CryptoUtils.extractSignature(schnorrSignature)));
                console.log(`Is valid schnorr signature - ${isValidSig}`);
              }

              if(cmdSet.applicationInfo.appVersion < 0x0400) {
                console.log("Unpair");
                await cmdSet.autoUnpair();
              }

              console.log("Selecting the card manager by AID");
              let gpCmdSet = new GlobalPlatformCommandset(channel);
              let isdFci = (await gpCmdSet.select(isdAid)).checkOK().data;
              console.log("Card manager FCI: " + hx(isdFci));

              console.log("Reading the card manager's key information template");
              let keyInfo = (await gpCmdSet.getData(GlobalPlatformConstants.GET_DATA_KEY_INFORMATION_TEMPLATE)).checkOK().data;
              console.log("Key information template: " + hx(keyInfo));

              console.log("Opening the card manager's secure channel");
              await gpCmdSet.openSecureChannel(false, [ownCardManagerKeys, new SCP02Keys(zerosKey, zerosKey, zerosKey), new SCP02Keys(seqKey, seqKey, seqKey)]);
              let session = gpCmdSet.scp02Session;
              let matched = "development key";
              if (session.fallbackKeys) {
                matched = "GlobalPlatform default";
              } else if (session.staticKeys === ownCardManagerKeys) {
                matched = "own key";
              } else if (session.staticKeys && CryptoUtils.Uint8ArrayEqual(session.staticKeys.encKey, zerosKey)) {
                matched = "zeros key";
              } else if (session.staticKeys && CryptoUtils.Uint8ArrayEqual(session.staticKeys.encKey, seqKey)) {
                matched = "000102.. key";
              }
              console.log("Card manager key: " + matched);

              console.log("Reading the card manager's status");
              let isdStatus = (await gpCmdSet.getStatus(GlobalPlatformConstants.GET_STATUS_P1_ISD)).checkOK().data;
              console.log("Card manager status: " + hx(isdStatus));

              process.exit(0);
            }
          } catch (err) {
            console.log(err);
          }
        });
      }
    });
  });
}

createChannel();